using System.Diagnostics;
using System.Net;
using NetDx.Core.Dns;
using NetDx.Core.Model;
using NetDx.Core.Probe;

namespace NetDx.Core.Network;

public record LayeredDiagnosisReport : DiagnosticResult
{
    public required string Url { get; init; }
    public required string Scope { get; init; }
    public string? ResolvedAddress { get; init; }
    public string? FirstFailingLayer { get; init; }
    public required IReadOnlyList<LayerTimelineEntry> Timeline { get; init; }
    public required bool SystemProxyUsed { get; init; }
}

/// <summary>Runs one scoped request through local interface, DNS, route, TCP, TLS and HTTP layers.</summary>
public sealed class LayeredDiagnosisService
{
    private readonly WindowsNetworkInventory _network;
    private readonly DnsQueryClient _dns;
    private readonly EndpointProbe _probe;
    private readonly TlsInspectionService _tls;
    private readonly HttpTimingService _http;

    public LayeredDiagnosisService(WindowsNetworkInventory? network = null, DnsQueryClient? dns = null,
        EndpointProbe? probe = null, TlsInspectionService? tls = null, HttpTimingService? http = null)
    {
        _network = network ?? new WindowsNetworkInventory();
        _dns = dns ?? new DnsQueryClient();
        _probe = probe ?? new EndpointProbe();
        _tls = tls ?? new TlsInspectionService();
        _http = http ?? new HttpTimingService();
    }

    public async Task<LayeredDiagnosisReport> DiagnoseAsync(Uri uri, string scope, TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (uri.Scheme is not ("http" or "https")) throw new ArgumentException("Diagnosis target must use http or https.", nameof(uri));
        if (!uri.Host.Equals(scope, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("For diagnose, --scope must exactly match the URL host; ranges and pivots are not supported.", nameof(scope));

        var started = DateTimeOffset.UtcNow;
        var timeline = new List<LayerTimelineEntry>();
        var findings = new List<DiagnosticFinding>();
        var firstFailure = (string?)null;
        var resolvedAddress = (IPAddress?)null;
        var systemProxyUsed = false;
        var https = uri.Scheme == Uri.UriSchemeHttps;
        var port = uri.IsDefaultPort ? (https ? 443 : 80) : uri.Port;

        void Add(string layer, Verdict verdict, TimeSpan duration, string detail)
        {
            timeline.Add(new LayerTimelineEntry { Layer = layer, Verdict = verdict, Duration = duration, Detail = detail });
            if (firstFailure is null && verdict is Verdict.Failed or Verdict.Warning or Verdict.Inconclusive)
                firstFailure = layer;
        }

        var stopwatch = Stopwatch.StartNew();
        var adapters = _network.GetAdapters();
        var activeAddresses = adapters.Where(adapter => adapter.Status == "Up").Sum(adapter => adapter.Addresses.Count);
        var interfaceVerdict = activeAddresses > 0 ? Verdict.Ok : Verdict.Failed;
        Add("interface", interfaceVerdict, stopwatch.Elapsed, $"{activeAddresses} unicast address(es) on operational adapters.");
        if (interfaceVerdict != Verdict.Ok)
            findings.Add(new DiagnosticFinding { Code = "DIAG_NO_ACTIVE_INTERFACE", Severity = Severity.Error, Message = "No operational network adapter has a usable unicast address." });

        if (firstFailure is null)
        {
            stopwatch.Restart();
            DnsQueryReport dnsResult;
            try
            {
                dnsResult = await _dns.QueryAsync(uri.DnsSafeHost, DnsRecordType.A, timeout: timeout, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.Net.Sockets.SocketException or System.Text.Json.JsonException)
            {
                Add("dns", Verdict.Failed, stopwatch.Elapsed, ex.Message);
                findings.Add(new DiagnosticFinding { Code = "DIAG_DNS_FAILED", Severity = Severity.Error, Message = ex.Message, Remedy = "Check Windows DNS, NRPT and split-DNS settings." });
                dnsResult = null!;
            }

            if (firstFailure is null)
            {
                resolvedAddress = dnsResult.AnswerRecords
                    .Where(answer => answer.TypeCode == (ushort)DnsRecordType.A && answer.Decoded.TryGetValue("address", out _))
                    .Select(answer => IPAddress.TryParse((string?)answer.Decoded["address"], out var parsed) ? parsed : null)
                    .FirstOrDefault(address => address is not null);
                if (resolvedAddress is null)
                {
                    try
                    {
                        var aaaa = await _dns.QueryAsync(uri.DnsSafeHost, DnsRecordType.AAAA, timeout: timeout, cancellationToken: cancellationToken).ConfigureAwait(false);
                        resolvedAddress = aaaa.AnswerRecords
                            .Where(answer => answer.TypeCode == (ushort)DnsRecordType.AAAA && answer.Decoded.TryGetValue("address", out _))
                            .Select(answer => IPAddress.TryParse((string?)answer.Decoded["address"], out var parsed) ? parsed : null)
                            .FirstOrDefault(address => address is not null);
                    }
                    catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.Net.Sockets.SocketException or System.Text.Json.JsonException)
                    {
                        findings.Add(new DiagnosticFinding { Code = "DIAG_DNS_AAAA_FAILED", Severity = Severity.Warning, Message = ex.Message });
                    }
                }
                var dnsVerdict = resolvedAddress is null ? Verdict.Failed : Verdict.Ok;
                Add("dns", dnsVerdict, stopwatch.Elapsed, resolvedAddress is null
                    ? $"No A/AAAA address found for {uri.DnsSafeHost}."
                    : $"{uri.DnsSafeHost} resolved to {resolvedAddress} via {dnsResult.Resolver}.");
                if (dnsVerdict != Verdict.Ok)
                    findings.Add(new DiagnosticFinding { Code = "DIAG_DNS_NO_ADDRESS", Severity = Severity.Error, Message = $"No A/AAAA address found for {uri.DnsSafeHost}." });
            }
        }

        if (firstFailure is null && resolvedAddress is not null)
        {
            stopwatch.Restart();
            try
            {
                var route = await _network.FindRouteAsync(resolvedAddress.ToString(), timeout, cancellationToken).ConfigureAwait(false);
                Add("route", Verdict.Ok, stopwatch.Elapsed, $"{route.InterfaceAlias}: source {route.SourceAddress}, next hop {route.NextHop}, prefix {route.DestinationPrefix}.");
            }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception or System.Text.Json.JsonException)
            {
                Add("route", Verdict.Inconclusive, stopwatch.Elapsed, ex.Message);
                findings.Add(new DiagnosticFinding { Code = "DIAG_ROUTE_UNAVAILABLE", Severity = Severity.Warning, Message = ex.Message });
            }
        }

        if (firstFailure is null && resolvedAddress is not null)
        {
            stopwatch.Restart();
            var tcp = await _probe.ProbeTcpAsync(resolvedAddress.ToString(), port, timeout, cancellationToken).ConfigureAwait(false);
            var tcpVerdict = tcp.State == TcpProbeState.Open ? Verdict.Ok : Verdict.Failed;
            Add("port", tcpVerdict, stopwatch.Elapsed, $"{resolvedAddress}:{port} {tcp.State} ({tcp.DurationMs:0.##} ms).");
            if (tcpVerdict != Verdict.Ok)
                findings.Add(new DiagnosticFinding { Code = $"DIAG_TCP_{tcp.State.ToString().ToUpperInvariant()}", Severity = Severity.Error, Message = $"TCP connect to {resolvedAddress}:{port} was {tcp.State}.", Evidence = new Dictionary<string, object?> { ["detail"] = tcp.Detail } });
        }

        if (firstFailure is null && https)
        {
            stopwatch.Restart();
            try
            {
                var tls = await _tls.InspectAsync(uri.DnsSafeHost, port, uri.DnsSafeHost, timeout, cancellationToken).ConfigureAwait(false);
                var tlsVerdict = tls.ChainValid == false ? Verdict.Warning : Verdict.Ok;
                Add("tls", tlsVerdict, stopwatch.Elapsed, $"{tls.Protocol} / {tls.CipherSuite}; certificate {tls.ChainValid switch { true => "valid", false => "policy errors", _ => "not evaluated" }}.");
                findings.AddRange(tls.Findings);
            }
            catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException)
            {
                Add("tls", Verdict.Failed, stopwatch.Elapsed, ex.Message);
                findings.Add(new DiagnosticFinding { Code = "DIAG_TLS_FAILED", Severity = Severity.Error, Message = ex.Message });
            }
        }
        else if (firstFailure is null)
        {
            Add("tls", Verdict.Skipped, TimeSpan.Zero, "Skipped for an HTTP URL.");
        }

        if (firstFailure is null || (timeline.LastOrDefault()?.Layer == "tls" && timeline.Last().Verdict == Verdict.Warning))
        {
            stopwatch.Restart();
            try
            {
                var http = await _http.MeasureAsync(uri, "HEAD", timeout, cancellationToken).ConfigureAwait(false);
                systemProxyUsed = http.SystemProxyUsed;
                var httpVerdict = http.Verdict;
                Add("http", httpVerdict, stopwatch.Elapsed, $"{http.StatusCode?.ToString() ?? "no status"}; total {http.TotalMs:0.##} ms; system proxy used={http.SystemProxyUsed}.");
                findings.AddRange(http.Findings);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException)
            {
                Add("http", Verdict.Failed, stopwatch.Elapsed, ex.Message);
                findings.Add(new DiagnosticFinding { Code = "DIAG_HTTP_FAILED", Severity = Severity.Error, Message = ex.Message });
            }
        }

        var expectedLayers = https ? new[] { "interface", "route", "dns", "port", "tls", "http" } : new[] { "interface", "route", "dns", "port", "tls", "http" };
        foreach (var layer in expectedLayers.Skip(timeline.Count))
            timeline.Add(new LayerTimelineEntry { Layer = layer, Verdict = Verdict.Skipped, Duration = TimeSpan.Zero, Detail = $"Skipped after failure at {firstFailure ?? "a prerequisite"}." });

        var duration = DateTimeOffset.UtcNow - started;
        var firstFailureVerdict = firstFailure is null ? Verdict.Ok : timeline.First(entry => entry.Layer == firstFailure).Verdict;
        var overall = firstFailure is null ? (findings.Count > 0 ? Verdict.Warning : Verdict.Ok)
            : firstFailureVerdict == Verdict.Failed ? Verdict.Failed
            : firstFailureVerdict == Verdict.Warning ? Verdict.Warning
            : Verdict.Inconclusive;
        return new LayeredDiagnosisReport
        {
            Kind = "diagnosis", Target = uri.ToString(), Verdict = overall, TimestampUtc = started, Duration = duration,
            Summary = firstFailure is null ? $"Diagnosis completed through HTTP for {uri.Host}." : $"Diagnosis first stopped at {firstFailure} for {uri.Host}.",
            Findings = findings, Data = new Dictionary<string, object?>(), Url = uri.GetLeftPart(UriPartial.Path),
            Scope = uri.Host, FirstFailingLayer = firstFailure, ResolvedAddress = resolvedAddress?.ToString(),
            Timeline = timeline, SystemProxyUsed = systemProxyUsed
        };
    }
}
