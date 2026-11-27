using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using NetDx.Core.Model;

namespace NetDx.Core.Network;

public record HttpTimingResult : DiagnosticResult
{
    public required string Url { get; init; }
    public required string Method { get; init; }
    public required double DnsMs { get; init; }
    public required double ConnectMs { get; init; }
    public required double TlsMs { get; init; }
    public required double ServerWaitMs { get; init; }
    public required double TotalMs { get; init; }
    public int? StatusCode { get; init; }
    public string? ReasonPhrase { get; init; }
    public string? HttpVersion { get; init; }
    public string? ResolvedAddress { get; init; }
    public string? CertificateSubject { get; init; }
    public string? CertificateIssuer { get; init; }
    public DateTimeOffset? CertificateNotAfterUtc { get; init; }
    public bool? CertificateValid { get; init; }
    public string? CertificateErrors { get; init; }
    public bool SystemProxyUsed { get; init; }
    public string? RedirectLocation { get; init; }
}

/// <summary>
/// Measures a safe HEAD request by phases. DNS is measured with the Windows resolver;
/// the HTTP request itself follows the configured .NET/system proxy behavior.
/// </summary>
public sealed class HttpTimingService
{
    public async Task<HttpTimingResult> MeasureAsync(Uri uri, string method = "HEAD", TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (uri.Scheme is not ("http" or "https")) throw new ArgumentException("Only http and https URLs are supported.", nameof(uri));
        if (method is not ("HEAD" or "GET")) throw new ArgumentException("Only HEAD and GET are supported.", nameof(method));
        var requestTimeout = timeout ?? TimeSpan.FromSeconds(10);
        if (requestTimeout <= TimeSpan.Zero || requestTimeout > TimeSpan.FromSeconds(60))
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be between 0 and 60 seconds.");

        var overallStart = Stopwatch.GetTimestamp();
        var dnsMs = 0d;
        IPAddress[] preResolved = [];
        var dnsStart = Stopwatch.GetTimestamp();
        if (!IPAddress.TryParse(uri.DnsSafeHost, out var literal))
        {
            try
            {
                preResolved = await System.Net.Dns.GetHostAddressesAsync(uri.DnsSafeHost, cancellationToken).ConfigureAwait(false);
                dnsMs = Stopwatch.GetElapsedTime(dnsStart).TotalMilliseconds;
                if (preResolved.Length == 0) throw new InvalidOperationException($"Windows DNS returned no addresses for {uri.DnsSafeHost}.");
            }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or InvalidOperationException)
            {
                var elapsed = Stopwatch.GetElapsedTime(overallStart);
                var finding = new DiagnosticFinding
                {
                    Code = "HTTP_DNS_FAILED", Severity = Severity.Error,
                    Message = $"DNS resolution failed for {uri.DnsSafeHost}: {ex.Message}",
                    Remedy = "Check the configured resolver and NRPT/split-DNS policy.",
                    Evidence = new Dictionary<string, object?> { ["host"] = uri.DnsSafeHost }
                };
                return Failure(uri, method, dnsMs, elapsed, finding);
            }
        }
        else
        {
            preResolved = [literal];
        }

        var connectTicks = 0L;
        var connectedAtTicks = 0L;
        var tlsMs = 0d;
        string? resolvedAddress = null;
        string? certSubject = null;
        string? certIssuer = null;
        DateTimeOffset? certNotAfter = null;
        string? certErrors = null;
        bool? certValid = null;

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = requestTimeout,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (context, token) =>
            {
                var connectStart = Stopwatch.GetTimestamp();
                var endpoint = context.DnsEndPoint;
                var ips = endpoint.Host.Equals(uri.DnsSafeHost, StringComparison.OrdinalIgnoreCase)
                    ? preResolved
                    : await System.Net.Dns.GetHostAddressesAsync(endpoint.Host, token).ConfigureAwait(false);
                Exception? lastException = null;
                foreach (var ip in ips)
                {
                    var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(ip, endpoint.Port), token).ConfigureAwait(false);
                        Interlocked.Exchange(ref connectTicks, (long)(Stopwatch.GetElapsedTime(connectStart).TotalMilliseconds * TimeSpan.TicksPerMillisecond));
                        Interlocked.Exchange(ref connectedAtTicks, Stopwatch.GetTimestamp());
                        resolvedAddress = ip.ToString();
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception ex) when (ex is SocketException or OperationCanceledException)
                    {
                        lastException = ex;
                        socket.Dispose();
                        if (ex is OperationCanceledException) throw;
                    }
                }
                throw new HttpRequestException($"Could not connect to {endpoint.Host}:{endpoint.Port}.", lastException);
            }
        };

        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                {
                    var connectedAt = Interlocked.Read(ref connectedAtTicks);
                    if (connectedAt != 0) tlsMs = Stopwatch.GetElapsedTime(connectedAt).TotalMilliseconds;
                    if (certificate is not null)
                    {
                        var cert = certificate as X509Certificate2 ?? new X509Certificate2(certificate);
                        certSubject = cert.Subject;
                        certIssuer = cert.Issuer;
                        certNotAfter = cert.NotAfter.ToUniversalTime();
                    }
                    certErrors = errors == SslPolicyErrors.None ? null : errors.ToString();
                    certValid = errors == SslPolicyErrors.None;
                    return certValid.Value; // Preserve normal TLS validation; never accept an invalid certificate.
                }
            };
        }

        using var client = new HttpClient(handler) { Timeout = requestTimeout };
        using var request = new HttpRequestMessage(new HttpMethod(method), uri);
        request.Headers.UserAgent.ParseAdd("Toolbox-NetDx/tbndx");
        var requestStart = Stopwatch.GetTimestamp();
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var totalMs = Stopwatch.GetElapsedTime(overallStart).TotalMilliseconds;
            var connectMs = Interlocked.Read(ref connectTicks) / (double)TimeSpan.TicksPerMillisecond;
            var serverWait = Math.Max(0, totalMs - dnsMs - connectMs - tlsMs);
            var verdict = response.IsSuccessStatusCode || (int)response.StatusCode is >= 300 and < 400 ? Verdict.Ok : Verdict.Warning;
            var findings = verdict == Verdict.Ok ? Array.Empty<DiagnosticFinding>() :
            [
                new DiagnosticFinding
                {
                    Code = "HTTP_STATUS_NON_SUCCESS", Severity = Severity.Warning,
                    Message = $"HTTP endpoint returned status {(int)response.StatusCode} {response.ReasonPhrase}.",
                    Evidence = new Dictionary<string, object?> { ["statusCode"] = (int)response.StatusCode }
                }
            ];
            var redirect = response.Headers.Location?.IsAbsoluteUri == true
                ? response.Headers.Location.AbsoluteUri
                : response.Headers.Location is null ? null : new Uri(uri, response.Headers.Location).AbsoluteUri;
            return new HttpTimingResult
            {
                Kind = "http", Target = uri.Host, Verdict = verdict, TimestampUtc = DateTimeOffset.UtcNow - Stopwatch.GetElapsedTime(overallStart),
                Duration = Stopwatch.GetElapsedTime(overallStart), Summary = $"HTTP {(int)response.StatusCode} {response.ReasonPhrase} in {totalMs:0.##} ms",
                Findings = findings, Data = new Dictionary<string, object?>(), Url = uri.GetLeftPart(UriPartial.Path), Method = method,
                DnsMs = dnsMs, ConnectMs = connectMs, TlsMs = tlsMs, ServerWaitMs = serverWait, TotalMs = totalMs,
                StatusCode = (int)response.StatusCode, ReasonPhrase = response.ReasonPhrase, HttpVersion = response.Version.ToString(),
                ResolvedAddress = resolvedAddress, CertificateSubject = certSubject, CertificateIssuer = certIssuer,
                CertificateNotAfterUtc = certNotAfter, CertificateValid = certValid, CertificateErrors = certErrors,
                SystemProxyUsed = !HttpClient.DefaultProxy.IsBypassed(uri), RedirectLocation = redirect
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or AuthenticationException or SocketException)
        {
            var totalMs = Stopwatch.GetElapsedTime(overallStart).TotalMilliseconds;
            var connectMs = Interlocked.Read(ref connectTicks) / (double)TimeSpan.TicksPerMillisecond;
            var finding = new DiagnosticFinding
            {
                Code = "HTTP_REQUEST_FAILED", Severity = Severity.Error,
                Message = ex.Message,
                Remedy = "Compare DNS, route, TCP, proxy, and TLS phases; use tbndx tls for certificate details.",
                Evidence = new Dictionary<string, object?> { ["host"] = uri.Host, ["phaseConnectMs"] = connectMs, ["phaseTlsMs"] = tlsMs }
            };
            return Failure(uri, method, dnsMs, Stopwatch.GetElapsedTime(overallStart), finding,
                connectMs, tlsMs, resolvedAddress, certSubject, certIssuer, certNotAfter, certValid, certErrors);
        }
        finally
        {
            _ = requestStart;
        }
    }

    private static HttpTimingResult Failure(Uri uri, string method, double dnsMs, TimeSpan duration, DiagnosticFinding finding,
        double connectMs = 0, double tlsMs = 0, string? resolvedAddress = null, string? subject = null, string? issuer = null,
        DateTimeOffset? notAfter = null, bool? certValid = null, string? certErrors = null)
    {
        var totalMs = duration.TotalMilliseconds;
        return new HttpTimingResult
        {
            Kind = "http", Target = uri.Host, Verdict = Verdict.Failed, TimestampUtc = DateTimeOffset.UtcNow - duration,
            Duration = duration, Summary = $"HTTP request to {uri.Host} failed after {totalMs:0.##} ms", Findings = [finding],
            Data = new Dictionary<string, object?>(), Url = uri.GetLeftPart(UriPartial.Path), Method = method,
            DnsMs = dnsMs, ConnectMs = connectMs, TlsMs = tlsMs, ServerWaitMs = Math.Max(0, totalMs - dnsMs - connectMs - tlsMs),
            TotalMs = totalMs, ResolvedAddress = resolvedAddress, CertificateSubject = subject, CertificateIssuer = issuer,
            CertificateNotAfterUtc = notAfter, CertificateValid = certValid, CertificateErrors = certErrors,
            SystemProxyUsed = !HttpClient.DefaultProxy.IsBypassed(uri)
        };
    }
}
