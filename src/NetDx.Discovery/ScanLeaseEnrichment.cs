using System.Net;

namespace NetDx.Discovery;

/// <summary>Adds DHCP lease evidence to the hosts a scan discovered.</summary>
public static class ScanLeaseEnrichment
{
    public static IReadOnlyList<NetworkScanHost> Apply(IReadOnlyList<NetworkScanHost> hosts,
        IReadOnlyList<InventoryObservation> leases)
    {
        if (leases.Count == 0) return hosts;
        var byAddress = new Dictionary<string, InventoryObservation>(StringComparer.OrdinalIgnoreCase);
        var byMac = new Dictionary<string, InventoryObservation>(StringComparer.OrdinalIgnoreCase);
        foreach (var lease in leases)
        {
            if (lease.Attributes.TryGetValue("addresses", out var addresses) && addresses is IEnumerable<string> list)
                foreach (var address in list)
                    if (IPAddress.TryParse(address, out _)) byAddress.TryAdd(address, lease);
            if (lease.Attributes.TryGetValue("mac", out var macValue) && macValue is string mac && !string.IsNullOrWhiteSpace(mac))
                byMac.TryAdd(mac, lease);
        }

        return hosts.Select(host =>
        {
            InventoryObservation? lease = null;
            if (byAddress.TryGetValue(host.IpAddress, out var byIp)) lease = byIp;
            else if (host.MacAddress is not null && byMac.TryGetValue(host.MacAddress, out var byMacLease)) lease = byMacLease;
            if (lease is null) return host;
            return host with
            {
                DhcpHostName = Read(lease, "hostName"),
                DhcpLeaseState = Read(lease, "leaseState"),
                DhcpLeaseExpiry = Read(lease, "leaseExpiryTime")
            };
        }).ToArray();
    }

    private static string? Read(InventoryObservation observation, string key)
        => observation.Attributes.TryGetValue(key, out var value) ? value as string : null;
}
