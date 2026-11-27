using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using NetDx.Core.Model;

namespace NetDx.Core.Dns;

public sealed record DnsAnswerView
{
    public required string Name { get; init; }
    public required string Type { get; init; }
    public required ushort TypeCode { get; init; }
    public required uint Ttl { get; init; }
    public string? Section { get; init; }
    public required IReadOnlyDictionary<string, object?> Decoded { get; init; }
    public string? RawDataBase64 { get; init; }
}

public sealed record DnsQueryReport : DiagnosticResult
{
    public required string Resolver { get; init; }
    public required string ResponseCode { get; init; }
    public required string QueryType { get; init; }
    public required IReadOnlyList<string> CnameChain { get; init; }
    public required IReadOnlyList<DnsAnswerView> AnswerRecords { get; init; }
    public required IReadOnlyList<DnsAnswerView> AuthorityRecords { get; init; }
}

/// <summary>Small UDP DNS client using only the .NET base class library.</summary>
public sealed class DnsQueryClient
{
    public async Task<DnsQueryReport> QueryAsync(string name, DnsRecordType type, IPAddress? resolver = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default, int port = 53)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("A DNS name is required.", nameof(name));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (IPAddress.TryParse(name, out var literal)
            && ((type == DnsRecordType.A && literal.AddressFamily == AddressFamily.InterNetwork)
                || (type == DnsRecordType.AAAA && literal.AddressFamily == AddressFamily.InterNetworkV6)))
        {
            var typeName = type.ToString();
            var answer = new DnsAnswerView
            {
                Name = name, Type = typeName, TypeCode = (ushort)type, Ttl = 0,
                Decoded = new Dictionary<string, object?> { ["address"] = literal.ToString() }, RawDataBase64 = null
            };
            return new DnsQueryReport
            {
                Kind = "dns", Target = name, Verdict = Verdict.Ok, TimestampUtc = DateTimeOffset.UtcNow,
                Duration = TimeSpan.Zero, Summary = $"{name} is already an IPv{(type == DnsRecordType.A ? "4" : "6")} literal; DNS lookup skipped.",
                Findings = [], Data = new Dictionary<string, object?>(), Resolver = "not queried",
                ResponseCode = "NoError", QueryType = typeName, CnameChain = [], AnswerRecords = [answer], AuthorityRecords = []
            };
        }
        if (resolver is null)
            return await QueryWindowsResolverAsync(name, type, timeout ?? TimeSpan.FromSeconds(3), cancellationToken)
                .ConfigureAwait(false);
        var destination = resolver;

        var idBytes = RandomNumberGenerator.GetBytes(2);
        var query = new DnsMessage { Id = (ushort)((idBytes[0] << 8) | idBytes[1]) };
        query.Questions.Add(new DnsQuestion { Name = name, Type = type });
        var wireQuery = query.ToBytes();
        var started = Stopwatch.GetTimestamp();

        using var udp = new UdpClient(destination.AddressFamily);
        udp.Connect(destination, port);
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout ?? TimeSpan.FromSeconds(3));

        byte[] responseBytes;
        try
        {
            await udp.SendAsync(wireQuery, timeoutSource.Token).ConfigureAwait(false);
            var response = await udp.ReceiveAsync(timeoutSource.Token).ConfigureAwait(false);
            responseBytes = response.Buffer;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"DNS resolver {destination} did not answer within {(timeout ?? TimeSpan.FromSeconds(3)).TotalMilliseconds:0} ms.");
        }

        var message = DnsMessage.Parse(responseBytes);
        if (message.Id != query.Id)
            throw new DnsFormatException("DNS response transaction ID does not match the query.");
        if (!message.IsResponse)
            throw new DnsFormatException("Received a DNS message that is not marked as a response.");

        var elapsed = Stopwatch.GetElapsedTime(started);
        var answers = message.Answers.Select(ToView).ToArray();
        var authorities = message.Authorities.Select(ToView).ToArray();
        var chain = BuildCnameChain(name, answers);
        var responseCodeName = Enum.IsDefined(message.ResponseCode)
            ? message.ResponseCode.ToString()
            : $"Unknown({(byte)message.ResponseCode})";
        var verdict = message.ResponseCode == DnsResponseCode.NoError
            ? Verdict.Ok
            : message.ResponseCode == DnsResponseCode.NameError ? Verdict.Failed : Verdict.Inconclusive;
        var findings = message.ResponseCode == DnsResponseCode.NoError
            ? Array.Empty<DiagnosticFinding>()
            : [new DiagnosticFinding
            {
                Code = $"DNS_{responseCodeName.ToUpperInvariant()}",
                Severity = verdict == Verdict.Failed ? Severity.Error : Severity.Warning,
                Message = $"Resolver {destination} returned {responseCodeName} for {name}.",
                Remedy = message.ResponseCode == DnsResponseCode.Refused ? "Try a resolver permitted for this DNS zone." : null,
                Evidence = new Dictionary<string, object?> { ["resolver"] = destination.ToString(), ["rcode"] = responseCodeName }
            }];

        return new DnsQueryReport
        {
            Kind = "dns",
            Target = name,
            Verdict = verdict,
            TimestampUtc = DateTimeOffset.UtcNow - elapsed,
            Duration = elapsed,
            Summary = $"DNS {type} {name}: {responseCodeName}, {answers.Length} answer(s), {elapsed.TotalMilliseconds:0.##} ms",
            Findings = findings,
            Data = new Dictionary<string, object?>(),
            Resolver = destination.ToString(),
            ResponseCode = responseCodeName,
            QueryType = type.ToString(),
            CnameChain = chain,
            AnswerRecords = answers,
            AuthorityRecords = authorities
        };
    }

    private static async Task<DnsQueryReport> QueryWindowsResolverAsync(string name, DnsRecordType type,
        TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The default resolver adapter uses the Windows DNS Client.");

        var powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershell))
            throw new InvalidOperationException("Windows PowerShell is unavailable; provide --server to query a resolver directly.");

        const string script = @"
$ErrorActionPreference = 'Stop'
$name = $env:TBNDX_DNS_NAME
$type = $env:TBNDX_DNS_TYPE
$out = @{ status = 'ok'; records = @(); errorId = $null; message = $null; rcode = $null }
try {
    $rows = @(Resolve-DnsName -Name $name -Type $type -DnsOnly -NoHostsFile | ForEach-Object {
        $record = $_
        $value = switch ($record.Type.ToString()) {
            'A' { $record.IPAddress }
            'AAAA' { $record.IPAddress }
            'CNAME' { $record.NameHost }
            'NS' { $record.NameHost }
            'PTR' { $record.NameHost }
            'MX' { '{0} {1}' -f $record.Preference, $record.NameExchange }
            'SRV' { '{0} {1} {2} {3}' -f $record.Priority, $record.Weight, $record.Port, $record.NameTarget }
            'TXT' { @($record.Strings) -join '' }
            'SOA' { '{0} {1} {2} {3} {4} {5} {6}' -f $record.PrimaryServer, $record.ResponsiblePerson, $record.SerialNumber, $record.RefreshInterval, $record.RetryDelay, $record.ExpireLimit, $record.MinimumTimeToLive }
            'CAA' { '{0} {1} {2}' -f $record.Flags, $record.Tag, $record.Value }
            default { $record.RecordData }
        }
        [pscustomobject]@{ name = $record.Name; type = [string]$record.Type; ttl = [uint32]$record.TTL; value = [string]$value; section = [string]$record.Section }
    })
    $out.records = $rows
} catch {
    $out.status = 'error'
    $out.errorId = [string]$_.FullyQualifiedErrorId
    $out.message = [string]$_.Exception.Message
    $rc = $null
    if ($_.Exception -and $_.Exception.PSObject.Properties['ResponseCode'] -and $_.Exception.ResponseCode) { $rc = [string]$_.Exception.ResponseCode }
    $out.rcode = $rc
}
ConvertTo-Json -InputObject $out -Depth 4 -Compress
";
        var start = Stopwatch.GetTimestamp();
        var startInfo = new ProcessStartInfo(powershell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(script);
        startInfo.Environment["TBNDX_DNS_NAME"] = name;
        startInfo.Environment["TBNDX_DNS_TYPE"] = type.ToString().ToUpperInvariant();

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start()) throw new InvalidOperationException("Could not start the Windows DNS Client adapter.");
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);
        try
        {
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeoutSource.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeoutSource.Token);
            await process.WaitForExitAsync(timeoutSource.Token).ConfigureAwait(false);
            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            if (process.ExitCode != 0)
                throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr)
                    ? $"Windows DNS Client returned exit code {process.ExitCode}."
                    : stderr.Trim());

            var payload = WindowsResolverPayloadParser.Parse(stdout);
            var elapsed = Stopwatch.GetElapsedTime(start);

            if (payload.IsError)
            {
                switch (payload.FailureKind)
                {
                    case DnsFailureKind.NameError:
                        return new DnsQueryReport
                        {
                            Kind = "dns", Target = name, Verdict = Verdict.Failed,
                            TimestampUtc = DateTimeOffset.UtcNow - elapsed, Duration = elapsed,
                            Summary = $"DNS {type} {name}: NameError (the name does not exist), {elapsed.TotalMilliseconds:0.##} ms (Windows resolver)",
                            Findings = [new DiagnosticFinding
                            {
                                Code = "DNS_NAMEERROR", Severity = Severity.Error,
                                Message = $"The Windows DNS Client reports that {name} does not exist.",
                                Remedy = "Check the spelling of the name, the DNS suffix search order, or NRPT/split-DNS rules.",
                                Evidence = new Dictionary<string, object?> { ["resolver"] = "windows-system", ["rcode"] = "NameError" }
                            }],
                            Data = new Dictionary<string, object?>(),
                            Resolver = "Windows DNS Client (NRPT-aware)", ResponseCode = "NameError",
                            QueryType = type.ToString(), CnameChain = [], AnswerRecords = [], AuthorityRecords = []
                        };
                    case DnsFailureKind.Timeout:
                        throw new TimeoutException($"Windows DNS Client did not resolve {name} within {timeout.TotalMilliseconds:0} ms.");
                    default:
                        throw new InvalidOperationException(payload.Message ?? payload.ErrorId
                            ?? "The Windows DNS Client could not complete the query.");
                }
            }

            var authorities = payload.Records.Where(record => record.Section?.Equals("Authority", StringComparison.OrdinalIgnoreCase) == true).ToArray();
            var answers = payload.Records.Where(record => record.Section?.Equals("Authority", StringComparison.OrdinalIgnoreCase) != true).ToArray();
            var chain = BuildTextCnameChain(name, answers);
            return new DnsQueryReport
            {
                Kind = "dns",
                Target = name,
                Verdict = Verdict.Ok,
                TimestampUtc = DateTimeOffset.UtcNow - elapsed,
                Duration = elapsed,
                Summary = $"DNS {type} {name}: {answers.Length} answer(s), {elapsed.TotalMilliseconds:0.##} ms (Windows resolver)",
                Findings = [],
                Data = new Dictionary<string, object?>(),
                Resolver = "Windows DNS Client (NRPT-aware)",
                ResponseCode = "NoError",
                QueryType = type.ToString(),
                CnameChain = chain,
                AnswerRecords = answers,
                AuthorityRecords = authorities
            };
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            if (cancellationToken.IsCancellationRequested) throw;
            throw new TimeoutException($"Windows DNS Client did not resolve {name} within {timeout.TotalMilliseconds:0} ms.");
        }
    }

    private static IReadOnlyList<string> BuildTextCnameChain(string start, IReadOnlyList<DnsAnswerView> answers)
    {
        var chain = new List<string>();
        var current = start.TrimEnd('.');
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var hop = 0; hop < 32 && seen.Add(current); hop++)
        {
            var cname = answers.FirstOrDefault(answer => answer.Type.Equals("CNAME", StringComparison.OrdinalIgnoreCase)
                && answer.Name.TrimEnd('.').Equals(current, StringComparison.OrdinalIgnoreCase));
            if (cname is null || !cname.Decoded.TryGetValue("value", out var value) || value is not string target) break;
            chain.Add(target);
            current = target.TrimEnd('.');
        }
        return chain;
    }

    public static IReadOnlyList<IPAddress> GetSystemResolvers()
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
            .SelectMany(adapter => adapter.GetIPProperties().DnsAddresses)
            .Where(address => !IPAddress.IsLoopback(address))
            .Distinct()
            .ToArray();
    }

    private static DnsAnswerView ToView(DnsRecord record)
    {
        var typeName = Enum.IsDefined(record.Type) ? record.Type.ToString() : $"TYPE{(ushort)record.Type}";
        return new DnsAnswerView
        {
            Name = record.Name,
            Type = typeName,
            TypeCode = (ushort)record.Type,
            Ttl = record.Ttl,
            Decoded = record.Decoded,
            RawDataBase64 = Convert.ToBase64String(record.Data)
        };
    }

    private static IReadOnlyList<string> BuildCnameChain(string start, IReadOnlyList<DnsAnswerView> answers)
    {
        var chain = new List<string>();
        var byOwner = answers
            .Where(answer => answer.TypeCode == (ushort)DnsRecordType.CNAME && answer.Decoded.TryGetValue("name", out _))
            .GroupBy(answer => answer.Name.TrimEnd('.'), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => (string)group.First().Decoded["name"]!, StringComparer.OrdinalIgnoreCase);

        var current = start.TrimEnd('.');
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (byOwner.TryGetValue(current, out var target) && visited.Add(current))
        {
            chain.Add(target);
            current = target.TrimEnd('.');
        }
        return chain;
    }
}
