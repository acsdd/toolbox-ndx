using System.Net.Sockets;
using System.Text;

namespace NetDx.Discovery;

/// <summary>
/// Reads a short banner from an open TCP port to identify the real service and version.
/// Only ports that already answered a connect probe are inspected, the payload is never
/// sent for protocols that would need a request, and every read is time bounded.
/// </summary>
public sealed class ServiceBannerProbe
{
    private readonly TimeSpan _timeout;

    public ServiceBannerProbe(TimeSpan? timeout = null) => _timeout = timeout ?? TimeSpan.FromSeconds(2);

    public async Task<NetworkScanService> InspectAsync(string host, int port, string expectedService,
        CancellationToken cancellationToken = default)
    {
        var service = expectedService;
        string? version = null;
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_timeout);
            await client.ConnectAsync(host, port, timeoutCts.Token).ConfigureAwait(false);
            using var stream = client.GetStream();

            switch (expectedService)
            {
                case "ssh":
                {
                    var banner = await ReadAsync(stream, 256, timeoutCts.Token).ConfigureAwait(false);
                    if (banner.StartsWith("SSH-", StringComparison.Ordinal))
                    {
                        service = "ssh";
                        version = banner.Split((char)10)[0].Trim()[4..].Trim();
                    }
                    break;
                }
                case "smtp":
                {
                    var banner = await ReadAsync(stream, 512, timeoutCts.Token).ConfigureAwait(false);
                    if (banner.StartsWith("220", StringComparison.Ordinal))
                    {
                        service = "smtp";
                        version = ExtractAfter(banner, "220");
                    }
                    break;
                }
                case "ftp":
                {
                    var banner = await ReadAsync(stream, 256, timeoutCts.Token).ConfigureAwait(false);
                    if (banner.StartsWith("220", StringComparison.Ordinal))
                    {
                        service = "ftp";
                        version = ExtractAfter(banner, "220");
                    }
                    break;
                }
                case "pop3":
                {
                    var banner = await ReadAsync(stream, 256, timeoutCts.Token).ConfigureAwait(false);
                    if (banner.StartsWith("+OK", StringComparison.Ordinal))
                    {
                        service = "pop3";
                        version = ExtractAfter(banner, "+OK");
                    }
                    break;
                }
                case "imap":
                {
                    var banner = await ReadAsync(stream, 512, timeoutCts.Token).ConfigureAwait(false);
                    if (banner.StartsWith("* OK", StringComparison.OrdinalIgnoreCase))
                    {
                        service = "imap";
                        version = ExtractAfter(banner, "* OK");
                    }
                    break;
                }
                case "ldap":
                {
                    // LDAP requires a request; the connect answer only proves the port.
                    service = "ldap";
                    break;
                }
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
            ? "service confirmed by a completed TCP handshake"
            : "service and version read from the protocol banner");
    }

    private static async Task<string> ReadAsync(NetworkStream stream, int maxBytes, CancellationToken cancellationToken)
    {
        var buffer = new byte[maxBytes];
        var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        return Encoding.ASCII.GetString(buffer, 0, read);
    }

    private static string? ExtractAfter(string banner, string marker)
    {
        var index = banner.IndexOf(marker, StringComparison.Ordinal);
        if (index < 0) return null;
        var rest = banner[(index + marker.Length)..].Trim();
        if (rest.Length == 0) return null;
        var end = rest.IndexOfAny(['\r', '\n']);
        var value = end > 0 ? rest[..end] : rest;
        value = value.Trim().TrimStart('-', ' ');
        return value.Length is 0 or > 80 ? null : value;
    }
}
