using System.Net;

namespace NetDx.Discovery;

/// <summary>Adds Active Directory identity evidence to the hosts a scan discovered.</summary>
public static class ScanDirectoryEnrichment
{
    public static IReadOnlyList<NetworkScanHost> Apply(IReadOnlyList<NetworkScanHost> hosts,
        IReadOnlyList<InventoryObservation> computers)
    {
        if (computers.Count == 0) return hosts;
        var byAddress = new Dictionary<string, InventoryObservation>(StringComparer.OrdinalIgnoreCase);
        var byName = new Dictionary<string, InventoryObservation>(StringComparer.OrdinalIgnoreCase);
        foreach (var computer in computers)
        {
            if (computer.Attributes.TryGetValue("ipv4Address", out var address) && address is string addressText
                && IPAddress.TryParse(addressText, out _)) byAddress.TryAdd(addressText, computer);
            foreach (var key in new[] { "dnsHostName", "netbiosName" })
            {
                if (computer.Attributes.TryGetValue(key, out var value) && value is string name && !string.IsNullOrWhiteSpace(name))
                    byName.TryAdd(name.TrimEnd('.'), computer);
            }
        }

        return hosts.Select(host =>
        {
            InventoryObservation? computer = null;
            if (byAddress.TryGetValue(host.IpAddress, out var byIp)) computer = byIp;
            else if (!string.IsNullOrWhiteSpace(host.HostName) && byName.TryGetValue(host.HostName.TrimEnd('.'), out var byNameMatch))
                computer = byNameMatch;
            if (computer is null) return host;
            return host with
            {
                AdHostName = Read(computer, "dnsHostName"),
                AdNetbiosName = Read(computer, "netbiosName"),
                AdOperatingSystem = Read(computer, "operatingSystem"),
                AdOuPath = Read(computer, "ouPath"),
                AdManagedBy = Read(computer, "managedBy")
            };
        }).ToArray();
    }

    private static string? Read(InventoryObservation observation, string key)
        => observation.Attributes.TryGetValue(key, out var value) ? value as string : null;
}
