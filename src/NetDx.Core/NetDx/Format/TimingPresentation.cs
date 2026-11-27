using System.Net;
using System.Globalization;
using NetDx.Core.Network;

namespace NetDx.Core.Format;

/// <summary>Renders HTTP phase measurements and certificate dates for human-readable output.</summary>
public static class TimingPresentation
{
    /// <summary>Builds the phase timeline lines. Missing phases are explained, never shown as zeros.</summary>
    public static IReadOnlyList<string> HttpPhases(HttpTimingResult result)
    {
        var isHttps = result.Url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        var host = HostOf(result.Url);
        var lines = new List<string>
        {
            IPAddress.TryParse(host, out _)
                ? Phase("DNS", null, "literal address; no lookup was needed")
                : result.DnsMs > 0
                    ? Phase("DNS", result.DnsMs, "resolved through the configured resolver")
                    : Phase("DNS", null, "not reached; the request failed before any lookup"),
            result.ConnectMs > 0
                ? Phase("TCP connect", result.ConnectMs, result.ResolvedAddress is null
                    ? "connected"
                    : $"connected to {result.ResolvedAddress}")
                : Phase("TCP connect", null, "not reached; no TCP connection was established"),
            !isHttps
                ? Phase("TLS", null, "not applicable; the URL is plain http without a TLS phase")
                : result.TlsMs > 0
                    ? Phase("TLS", result.TlsMs, "handshake completed")
                    : Phase("TLS", null, "not reached; the TLS handshake did not complete"),
            result.StatusCode is not null
                ? Phase("Server wait", result.ServerWaitMs, $"response headers arrived with status {result.StatusCode}")
                : Phase("Server wait", null, "not reached; no response headers arrived"),
            Phase("Total", result.TotalMs, "whole request")
        };
        return lines;
    }

    /// <summary>Formats an instant as UTC with the local time alongside, for exports and reports.</summary>
    public static string UtcWithLocal(DateTimeOffset value, TimeZoneInfo? zone = null)
    {
        var local = TimeZoneInfo.ConvertTime(value, zone ?? TimeZoneInfo.Local);
        return $"{value.ToUniversalTime():yyyy-MM-dd HH:mm:ss 'UTC'} (local {local:yyyy-MM-dd HH:mm:ss} {local:zzz})";
    }

    private static string Phase(string label, double? milliseconds, string note)
    {
        var duration = milliseconds is null ? "—" : milliseconds.Value.ToString("0.##", CultureInfo.InvariantCulture) + " ms";
        return $"{label,-12} {duration,12}  {note}";
    }

    private static string HostOf(string url)
    {
        return Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : url;
    }
}
