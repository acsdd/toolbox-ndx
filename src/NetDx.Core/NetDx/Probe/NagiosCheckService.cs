using System.Diagnostics;
using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json.Serialization;
using NetDx.Core.Dns;

namespace NetDx.Core.Probe;

public enum NagiosStatus { Ok = 0, Warning = 1, Critical = 2, Unknown = 3 }

public sealed record NagiosCheckResult
{
    [JsonIgnore]
    public NagiosStatus Status { get; init; }
    public required string Summary { get; init; }
    public IReadOnlyList<string> DetailLines { get; init; } = [];
    public IReadOnlyList<string> Perfdata { get; init; } = [];

    public string FormatStdout()
    {
        var line = Summary;
        if (Perfdata.Count > 0) line += " | " + string.Join(' ', Perfdata);
        return DetailLines.Count == 0 ? line : line + Environment.NewLine + string.Join(Environment.NewLine, DetailLines);
    }

    public int ExitCode => (int)Status;
}

/// <summary>One-target Nagios/Icinga plugin checks. No host list or subnet sweep is performed.</summary>
public sealed class NagiosCheckService
{
    private readonly EndpointProbe _tcp = new();
    private readonly DnsQueryClient _dns = new();

    public async Task<NagiosCheckResult> CheckTcpAsync(string target, int port, TimeSpan timeout,
        double warningMs, double criticalMs, CancellationToken cancellationToken = default)
    {
        ValidateThresholds(warningMs, criticalMs);
        var result = await _tcp.ProbeTcpAsync(target, port, timeout, cancellationToken).ConfigureAwait(false);
        var perf = Perf("time", result.DurationMs, warningMs, criticalMs, "ms");
        return result.State switch
        {
            TcpProbeState.Open when result.DurationMs >= criticalMs => New(NagiosStatus.Critical, $"TCP CRITICAL - {target}:{port} connected in {result.DurationMs:0.##} ms (critical threshold exceeded)", perf),
            TcpProbeState.Open when result.DurationMs >= warningMs => New(NagiosStatus.Warning, $"TCP WARNING - {target}:{port} connected in {result.DurationMs:0.##} ms", perf),
            TcpProbeState.Open => New(NagiosStatus.Ok, $"TCP OK - {target}:{port} connected in {result.DurationMs:0.##} ms", perf),
            TcpProbeState.Refused => New(NagiosStatus.Critical, $"TCP CRITICAL - {target}:{port} refused the connection", perf, result.Detail),
            TcpProbeState.Filtered => New(NagiosStatus.Critical, $"TCP CRITICAL - {target}:{port} timed out (filtered or dropped)", perf, result.Detail),
            TcpProbeState.Unreachable => New(NagiosStatus.Critical, $"TCP CRITICAL - {target}:{port} is unreachable", perf, result.Detail),
            TcpProbeState.DnsFailure => New(NagiosStatus.Unknown, $"TCP UNKNOWN - could not resolve {target}", perf, result.Detail),
            _ => New(NagiosStatus.Unknown, $"TCP UNKNOWN - probe error for {target}:{port}", perf, result.Detail)
        };
    }

    public async Task<NagiosCheckResult> CheckHttpAsync(Uri uri, TimeSpan timeout,
        double warningMs, double criticalMs, CancellationToken cancellationToken = default)
    {
        ValidateThresholds(warningMs, criticalMs);
        if (uri.Scheme is not ("http" or "https"))
            return New(NagiosStatus.Unknown, "HTTP UNKNOWN - URL scheme must be http or https", []);

        using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = true }) { Timeout = timeout };
        var started = Stopwatch.GetTimestamp();
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, uri);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            var perf = Perf("time", elapsed, warningMs, criticalMs, "ms");
            var status = elapsed >= criticalMs ? NagiosStatus.Critical
                : elapsed >= warningMs ? NagiosStatus.Warning
                : response.IsSuccessStatusCode ? NagiosStatus.Ok : NagiosStatus.Critical;
            var label = status.ToString().ToUpperInvariant();
            return New(status, $"HTTP {label} - {(int)response.StatusCode} {response.ReasonPhrase} in {elapsed:0.##} ms", perf,
                $"URL: {uri.GetLeftPart(UriPartial.Path)}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            return New(NagiosStatus.Critical, $"HTTP CRITICAL - request timed out after {elapsed:0.##} ms", Perf("time", elapsed, warningMs, criticalMs, "ms"));
        }
        catch (HttpRequestException ex)
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            return New(NagiosStatus.Critical, $"HTTP CRITICAL - request failed after {elapsed:0.##} ms", Perf("time", elapsed, warningMs, criticalMs, "ms"), ex.Message);
        }
    }

    public async Task<NagiosCheckResult> CheckDnsAsync(string name, DnsRecordType type, TimeSpan timeout,
        double warningMs, double criticalMs, CancellationToken cancellationToken = default)
    {
        ValidateThresholds(warningMs, criticalMs);
        try
        {
            var result = await _dns.QueryAsync(name, type, timeout: timeout, cancellationToken: cancellationToken).ConfigureAwait(false);
            var elapsed = result.Duration.TotalMilliseconds;
            var status = result.ResponseCode switch
            {
                "NoError" when elapsed >= criticalMs => NagiosStatus.Critical,
                "NoError" when elapsed >= warningMs => NagiosStatus.Warning,
                "NoError" => NagiosStatus.Ok,
                "NameError" => NagiosStatus.Critical,
                "Refused" => NagiosStatus.Critical,
                _ => NagiosStatus.Unknown
            };
            return New(status, $"DNS {status.ToString().ToUpperInvariant()} - {name} {type}: {result.AnswerRecords.Count} answer(s) in {elapsed:0.##} ms",
                Perf("time", elapsed, warningMs, criticalMs, "ms"), $"Resolver: {result.Resolver}");
        }
        catch (TimeoutException ex)
        {
            return New(NagiosStatus.Critical, $"DNS CRITICAL - {name} query timed out", Perf("time", timeout.TotalMilliseconds, warningMs, criticalMs, "ms"), ex.Message);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.Sockets.SocketException or System.Text.Json.JsonException)
        {
            return New(NagiosStatus.Unknown, $"DNS UNKNOWN - could not query {name}", [], ex.Message);
        }
    }

    public async Task<NagiosCheckResult> CheckTlsAsync(string host, int port, TimeSpan timeout,
        double warningMs, double criticalMs, CancellationToken cancellationToken = default)
    {
        ValidateThresholds(warningMs, criticalMs);
        var started = Stopwatch.GetTimestamp();
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);
        try
        {
            var addresses = await System.Net.Dns.GetHostAddressesAsync(host, timeoutSource.Token).ConfigureAwait(false);
            if (addresses.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
            using var tcp = new TcpClient(addresses[0].AddressFamily);
            await tcp.ConnectAsync(addresses[0], port, timeoutSource.Token).ConfigureAwait(false);
            await using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            var tlsOptions = new SslClientAuthenticationOptions { TargetHost = host };
            await tls.AuthenticateAsClientAsync(tlsOptions, timeoutSource.Token).ConfigureAwait(false);
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            var status = elapsed >= criticalMs ? NagiosStatus.Critical : elapsed >= warningMs ? NagiosStatus.Warning : NagiosStatus.Ok;
            var expiry = tls.RemoteCertificate?.GetExpirationDateString();
            return New(status, $"TLS {status.ToString().ToUpperInvariant()} - {host}:{port} negotiated {tls.SslProtocol} in {elapsed:0.##} ms",
                Perf("time", elapsed, warningMs, criticalMs, "ms"),
                $"Cipher: {tls.NegotiatedCipherSuite}; certificate expires: {expiry:O}");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            return New(NagiosStatus.Critical, $"TLS CRITICAL - handshake timed out for {host}:{port}", Perf("time", elapsed, warningMs, criticalMs, "ms"));
        }
        catch (Exception ex) when (ex is AuthenticationException or SocketException)
        {
            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            return New(NagiosStatus.Critical, $"TLS CRITICAL - handshake failed for {host}:{port}", Perf("time", elapsed, warningMs, criticalMs, "ms"), ex.Message);
        }
    }

    private static NagiosCheckResult New(NagiosStatus status, string summary, IReadOnlyList<string> perfdata, string? detail = null)
        => new() { Status = status, Summary = summary, Perfdata = perfdata, DetailLines = detail is null ? [] : [detail] };

    private static IReadOnlyList<string> Perf(string label, double value, double warning, double critical, string unit)
    {
        // Nagios perfdata defines time in seconds, not milliseconds.
        if (unit == "ms")
        {
            value /= 1000;
            warning /= 1000;
            critical /= 1000;
            unit = "s";
        }
        return [$"{label}={value.ToString("0.####", CultureInfo.InvariantCulture)}{unit};{warning.ToString("0.####", CultureInfo.InvariantCulture)};{critical.ToString("0.####", CultureInfo.InvariantCulture)};0;"];
    }

    private static void ValidateThresholds(double warning, double critical)
    {
        if (warning < 0 || critical <= 0 || warning >= critical)
            throw new ArgumentException("Thresholds must satisfy 0 <= warning < critical.");
    }
}
