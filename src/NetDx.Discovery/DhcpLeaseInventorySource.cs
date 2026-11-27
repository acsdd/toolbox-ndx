using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace NetDx.Discovery;

/// <summary>Reads IPv4 leases from one explicitly named Windows DHCP server.</summary>
public sealed class DhcpLeaseInventorySource
{
    private const int MaximumLeases = 50000;
    private const string PowerShellScript = "$server=$env:TBNDX_DHCP_SERVER; $scopes=Get-DhcpServerv4Scope -ComputerName $server -ErrorAction Stop; @($scopes | ForEach-Object { Get-DhcpServerv4Lease -ComputerName $server -ScopeId $_.ScopeId -AllLeases -ErrorAction Stop } | Select-Object IPAddress,ClientId,HostName,AddressState,LeaseExpiryTime,ScopeId | Select-Object -First 50001) | ConvertTo-Json -Compress -Depth 3";

    public async Task<InventorySourceResult> CollectAsync(string server, CancellationToken cancellationToken = default)
    {
        var target = ValidateServer(server);
        if (!OperatingSystem.IsWindows())
            return Partial($"DHCP lease inventory is supported only on Windows (requested server '{target}').");

        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    ArgumentList = { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", PowerShellScript }
                }
            };
            process.StartInfo.Environment["TBNDX_DHCP_SERVER"] = target;
            process.Start();

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            var outputTask = process.StandardOutput.ReadToEndAsync(linked.Token);
            var errorTask = process.StandardError.ReadToEndAsync(linked.Token);
            try
            {
                await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
                var output = await outputTask.ConfigureAwait(false);
                var error = await errorTask.ConfigureAwait(false);
                if (process.ExitCode != 0)
                    return Partial(string.IsNullOrWhiteSpace(error)
                        ? $"DHCP query to '{target}' exited with code {process.ExitCode}. Verify the DHCP Server PowerShell module and read access."
                        : $"DHCP query to '{target}' failed: {error.Trim()}");

                return ParseJson(output, target);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
                if (cancellationToken.IsCancellationRequested) throw;
                return Partial($"DHCP query to '{target}' timed out after 30 seconds.");
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                                   or IOException or UnauthorizedAccessException or JsonException)
        {
            return Partial($"Could not read DHCP leases from '{target}': {ex.Message}");
        }
    }

    public static InventorySourceResult ParseJson(string json, string server = "unspecified")
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            return PartialForServer(server, "DHCP lease output was not an array; no leases were imported.");

        var observations = new List<InventoryObservation>();
        var warnings = new List<string>();
        foreach (var item in document.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                warnings.Add("A non-object DHCP lease entry was ignored.");
                continue;
            }

            var ipText = GetString(item, "IPAddress");
            if (!IPAddress.TryParse(ipText, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork
                || IPAddress.IsLoopback(ip) || IsMulticast(ip))
                continue;

            var clientId = GetString(item, "ClientId");
            var hostName = GetString(item, "HostName");
            var attributes = new Dictionary<string, object?>
            {
                ["addresses"] = new[] { ip.ToString() },
                ["clientId"] = clientId,
                ["hostName"] = string.IsNullOrWhiteSpace(hostName) ? null : hostName.Trim().TrimEnd('.'),
                ["leaseState"] = GetString(item, "AddressState"),
                ["leaseExpiryTime"] = GetString(item, "LeaseExpiryTime"),
                ["scopeId"] = GetString(item, "ScopeId"),
                ["dhcpServer"] = server
            };
            var mac = TryNormalizeMac(clientId);
            if (mac is not null) attributes["mac"] = mac;

            observations.Add(new InventoryObservation
            {
                Kind = ObservationKind.DhcpLease,
                Source = "dhcp",
                Confidence = 0.85,
                Attributes = attributes
            });
        }

        if (observations.Count > MaximumLeases)
        {
            observations.RemoveRange(MaximumLeases, observations.Count - MaximumLeases);
            warnings.Add($"DHCP results from '{server}' were capped at {MaximumLeases:N0} leases.");
        }

        return new InventorySourceResult { Source = "dhcp", Observations = observations, Warnings = warnings };
    }

    public static string ValidateServer(string server)
    {
        var target = server?.Trim();
        if (string.IsNullOrWhiteSpace(target))
            throw new ArgumentException("DHCP inventory requires an explicit --dhcp-server hostname or IP address.", nameof(server));
        if (target.Length > 253 || target.Any(char.IsControl)
            || (!IPAddress.TryParse(target, out _) && Uri.CheckHostName(target) != UriHostNameType.Dns))
            throw new ArgumentException("--dhcp-server must be a hostname or IP address, not a URL or command.", nameof(server));
        return target;
    }

    private static bool IsMulticast(IPAddress address)
    {
        var first = address.GetAddressBytes()[0];
        return first is >= 224 and <= 239;
    }

    private static string? TryNormalizeMac(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var compact = new string(value.Where(Uri.IsHexDigit).ToArray());
        if (compact.Length != 12) return null;
        return string.Join('-', Enumerable.Range(0, 6)
            .Select(index => compact.Substring(index * 2, 2).ToUpperInvariant()));
    }

    private static string? GetString(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static InventorySourceResult Partial(string warning) => new()
    {
        Source = "dhcp", Observations = [], Warnings = [warning]
    };

    private static InventorySourceResult PartialForServer(string server, string warning) => new()
    {
        Source = "dhcp", Observations = [], Warnings = [$"{warning} Server: {server}."]
    };
}
