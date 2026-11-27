using NetDx.Core.Model;

namespace NetDx.Core.Capabilities;

/// <summary>
/// What the current host and process can actually do. These are honest flags:
/// they describe reality, not intent. A capability that is unavailable is
/// reported as unavailable rather than silently degrading the result.
/// </summary>
public static class CapabilityFlags
{
    /// <summary>Packet capture is available. Wave 1: requires the broker service.</summary>
    public static bool SupportsCapture { get; } = false;

    /// <summary>The privileged broker service is installed and reachable.</summary>
    public static bool SupportsBroker { get; } = false;

    /// <summary>ETW trace sessions can be started. Wave 1: requires the broker service.</summary>
    public static bool SupportsEtw { get; } = false;

    /// <summary>Sockets belonging to other users can be attributed to a process.</summary>
    public static bool SupportsPerUserSocketAttribution { get; } = false;

    /// <summary>DNS-over-HTTPS is available. Pure managed code, so it always works.</summary>
    public static bool SupportsDoh { get; } = true;

    /// <summary>HTTP/3 (QUIC) is available.</summary>
    public static bool SupportsHttp3 { get; } = false;

    /// <summary>Describes the capabilities for the <c>capabilities</c> block of an envelope.</summary>
    public static CapabilityInfo Describe() => new(
        SupportsCapture ? "available" : "unavailable",
        SupportsBroker ? "installed" : "unavailable",
        SupportsEtw ? "available" : "unavailable");
}
