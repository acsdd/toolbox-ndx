using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetDx.Core.Model;

namespace NetDx.Core.Network;

public record TlsInspectionResult : DiagnosticResult
{
    public required string Host { get; init; }
    public required int Port { get; init; }
    public required string Sni { get; init; }
    public required string Protocol { get; init; }
    public required string CipherSuite { get; init; }
    public string? Alpn { get; init; }
    public string? CertificateSubject { get; init; }
    public string? CertificateIssuer { get; init; }
    public DateTimeOffset? CertificateNotBeforeUtc { get; init; }
    public DateTimeOffset? CertificateNotAfterUtc { get; init; }
    public IReadOnlyList<string> SubjectAlternativeNames { get; init; } = [];
    public bool? ChainValid { get; init; }
    public bool RevocationChecked { get; init; }
    public string? PolicyErrors { get; init; }
    public IReadOnlyList<string> ChainErrors { get; init; } = [];
}

/// <summary>Inspects a TLS handshake and certificate without sending application data.</summary>
public sealed class TlsInspectionService
{
    public async Task<TlsInspectionResult> InspectAsync(string host, int port = 443, string? sni = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("Host is required.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        var targetSni = string.IsNullOrWhiteSpace(sni) ? host : sni;
        var deadline = timeout ?? TimeSpan.FromSeconds(6);
        if (deadline <= TimeSpan.Zero || deadline > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(timeout), "TLS inspection timeout must be from 1 to 30 seconds.");

        var started = DateTimeOffset.UtcNow;
        var watch = Stopwatch.StartNew();
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(deadline);
        Exception? lastError = null;
        foreach (var address in await ResolveAsync(host, timeoutSource.Token).ConfigureAwait(false))
        {
            using var tcp = new TcpClient(address.AddressFamily);
            try
            {
                await tcp.ConnectAsync(address, port, timeoutSource.Token).ConfigureAwait(false);
                X509Certificate? remoteCertificate = null;
                SslPolicyErrors policyErrors = SslPolicyErrors.None;
                string[] chainErrors = [];
                await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                    userCertificateValidationCallback: (_, certificate, chain, errors) =>
                    {
                        remoteCertificate = certificate;
                        policyErrors = errors;
                        chainErrors = chain?.ChainStatus.Select(status => status.StatusInformation.Trim())
                            .Where(text => !string.IsNullOrWhiteSpace(text)).Distinct(StringComparer.Ordinal).ToArray() ?? [];
                        // This command sends no HTTP/application data. Completing the handshake
                        // lets operators inspect an invalid chain without changing system trust.
                        return true;
                    });

                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = targetSni,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, timeoutSource.Token).ConfigureAwait(false);

                var elapsed = watch.Elapsed;
                using var parsedCertificate = TryLoadCertificate(remoteCertificate);
                var subjectNames = GetSubjectAlternativeNames(parsedCertificate);
                var findings = new List<DiagnosticFinding>();
                if (remoteCertificate is null)
                {
                    findings.Add(new DiagnosticFinding
                    {
                        Code = "TLS_NO_CERTIFICATE", Severity = Severity.Error,
                        Message = "The TLS handshake completed without a peer certificate."
                    });
                }
                if (policyErrors != SslPolicyErrors.None)
                {
                    findings.Add(new DiagnosticFinding
                    {
                        Code = "TLS_CERTIFICATE_INVALID", Severity = Severity.Warning,
                        Message = $"Certificate policy errors: {policyErrors}.",
                        Remedy = "Inspect the chain, hostname, validity period, and machine trust store.",
                        Evidence = new Dictionary<string, object?> { ["chainErrors"] = chainErrors }
                    });
                }

                return new TlsInspectionResult
                {
                    Kind = "tls", Target = $"{host}:{port}", Verdict = findings.Count == 0 ? Verdict.Ok : Verdict.Warning,
                    TimestampUtc = started, Duration = elapsed,
                    Summary = $"TLS {ssl.SslProtocol} / {ssl.NegotiatedCipherSuite} to {host}:{port}; certificate {(policyErrors == SslPolicyErrors.None ? "valid" : "has policy errors")}.",
                    Findings = findings, Data = new Dictionary<string, object?>(),
                    Host = host, Port = port, Sni = targetSni,
                    Protocol = ssl.SslProtocol.ToString(), CipherSuite = ssl.NegotiatedCipherSuite.ToString(),
                    Alpn = ssl.NegotiatedApplicationProtocol.Protocol.IsEmpty ? null : System.Text.Encoding.ASCII.GetString(ssl.NegotiatedApplicationProtocol.Protocol.Span),
                    CertificateSubject = parsedCertificate?.Subject,
                    CertificateIssuer = parsedCertificate?.Issuer,
                    CertificateNotBeforeUtc = parsedCertificate?.NotBefore.ToUniversalTime(),
                    CertificateNotAfterUtc = parsedCertificate?.NotAfter.ToUniversalTime(),
                    SubjectAlternativeNames = subjectNames,
                    ChainValid = policyErrors == SslPolicyErrors.None,
                    RevocationChecked = false,
                    PolicyErrors = policyErrors == SslPolicyErrors.None ? null : policyErrors.ToString(),
                    ChainErrors = chainErrors
                };
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is AuthenticationException or SocketException or IOException or OperationCanceledException)
            {
                lastError = ex;
            }
        }

        throw new InvalidOperationException($"TLS inspection failed for {host}:{port}: {lastError?.Message ?? "no address could be reached"}", lastError);
    }

    private static async Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        if (IPAddress.TryParse(host, out var address)) return [address];
        var addresses = await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        if (addresses.Length == 0) throw new InvalidOperationException($"Windows DNS returned no addresses for {host}.");
        return addresses;
    }

    private static X509Certificate2? TryLoadCertificate(X509Certificate? certificate)
    {
        if (certificate is null) return null;
        try { return X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert)); }
        catch (CryptographicException) { return null; }
    }

    private static IReadOnlyList<string> GetSubjectAlternativeNames(X509Certificate2? certificate)
    {
        if (certificate is null) return [];
        var san = certificate.Extensions.Cast<X509Extension>().FirstOrDefault(extension => extension.Oid?.Value == "2.5.29.17");
        if (san is null) return [];
        return san.Format(multiLine: true).Split([Environment.NewLine], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }
}
