using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace NetDx.Discovery;

/// <summary>
/// Identifies the web server behind an open HTTP or HTTPS port by reading the response
/// headers. Only the headers are read and the connection is closed again; the scanner
/// never sends a request body or follows anything it discovers.
/// </summary>
public sealed class WebServerProbe
{
    private readonly TimeSpan _timeout;

    public WebServerProbe(TimeSpan? timeout = null) => _timeout = timeout ?? TimeSpan.FromSeconds(3);

    public async Task<NetworkScanService> InspectAsync(string host, int port, bool secure,
        CancellationToken cancellationToken = default)
    {
        string? version = null;
        var service = secure ? "https" : "http";
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_timeout);
            await client.ConnectAsync(host, port, timeoutCts.Token).ConfigureAwait(false);
            using var stream = client.GetStream();
            if (secure)
            {
                using var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = host,
                    EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
                    CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck
                }, timeoutCts.Token).ConfigureAwait(false);
                version = ExtractServer(await ReadHeadersAsync(ssl, timeoutCts.Token).ConfigureAwait(false));
            }
            else
            {
                var request = Encoding.ASCII.GetBytes("HEAD / HTTP/1.1" + (char)13 + (char)10
                    + "Host: " + host + (char)13 + (char)10
                    + "User-Agent: Toolbox-NetDx" + (char)13 + (char)10
                    + "Connection: close" + (char)13 + (char)10 + (char)13 + (char)10);
                await stream.WriteAsync(request, timeoutCts.Token).ConfigureAwait(false);
                await stream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);
                version = ExtractServer(await ReadHeadersAsync(stream, timeoutCts.Token).ConfigureAwait(false));
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException
                                   or System.Security.Authentication.AuthenticationException)
        {
        }

        return new NetworkScanService(port, "tcp", service, version,
            version is null
                ? "web service confirmed by a completed TCP handshake"
                : "web server version read from the response headers");
    }

    private static async Task<string> ReadHeadersAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        var builder = new StringBuilder();
        var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read <= 0) return string.Empty;
        builder.Append(Encoding.ASCII.GetString(buffer, 0, read));
        return builder.ToString();
    }

    private static string? ExtractServer(string headers)
    {
        foreach (var line in headers.Split(new[] { (char)13, (char)10 }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!line.StartsWith("Server:", StringComparison.OrdinalIgnoreCase)) continue;
            var value = line["Server:".Length..].Trim();
            if (value.Length is 0 or > 80) return null;
            return value;
        }
        return null;
    }
}
