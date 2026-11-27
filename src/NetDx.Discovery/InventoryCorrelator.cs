using System.Net;
using System.Numerics;
using NetDx.Core.Model;

namespace NetDx.Discovery;

/// <summary>Correlates passive identity observations without probing any host.</summary>
public sealed class InventoryCorrelator
{
    public IReadOnlyList<InventoryDevice> Correlate(IReadOnlyList<InventoryObservation> observations)
    {
        var count = observations.Count;
        var parent = Enumerable.Range(0, count).ToArray();
        var rank = new byte[count];
        var confidence = Enumerable.Repeat(0.60, count).ToArray();
        var strongKeys = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var shortNames = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        var ipKeys = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        int Find(int item)
        {
            if (parent[item] != item) parent[item] = Find(parent[item]);
            return parent[item];
        }

        void Union(int left, int right, double linkConfidence)
        {
            var a = Find(left);
            var b = Find(right);
            if (a == b) { confidence[a] = Math.Max(confidence[a], linkConfidence); return; }
            if (rank[a] < rank[b]) (a, b) = (b, a);
            parent[b] = a;
            if (rank[a] == rank[b]) rank[a]++;
            confidence[a] = Math.Max(Math.Max(confidence[a], confidence[b]), linkConfidence);
        }

        for (var i = 0; i < count; i++)
        {
            var attributes = observations[i].Attributes;
            foreach (var fqdn in GetFqdns(observations[i])) AddKey(strongKeys, "fqdn:" + NormalizeName(fqdn), i, 0.98);
            foreach (var address in GetAddresses(attributes)) AddKey(ipKeys, "ip:" + address, i, 0.96);
            foreach (var shortName in GetShortNames(observations[i]))
            {
                if (!shortNames.TryGetValue(shortName, out var matches)) shortNames[shortName] = matches = [];
                matches.Add(i);
            }
        }

        void AddKey(Dictionary<string, int> index, string key, int item, double linkConfidence)
        {
            if (index.TryGetValue(key, out var existing)) Union(existing, item, linkConfidence);
            else index[key] = item;
        }

        // A short/NetBIOS name is weak evidence: only merge across sources when
        // it is unique among AD computer observations and unique among tailnet peers.
        foreach (var (shortName, items) in shortNames)
        {
            var adItems = items.Where(i => observations[i].Kind == ObservationKind.AdComputer).Distinct().ToArray();
            var tailscaleItems = items.Where(i => observations[i].Kind == ObservationKind.TailscalePeer).Distinct().ToArray();
            if (adItems.Length == 1 && tailscaleItems.Length == 1)
                Union(adItems[0], tailscaleItems[0], 0.88);
            else if (items.Count > 1 && adItems.Length > 1)
                foreach (var item in adItems) confidence[item] = Math.Min(confidence[item], 0.55);
        }

        var groups = Enumerable.Range(0, count).GroupBy(Find).ToArray();
        var duplicateNames = FindDuplicateNetbiosNames(observations);
        var overlapPairs = FindOverlappingSubnetRoutes(observations);
        var devices = new List<InventoryDevice>(groups.Length);

        foreach (var group in groups)
        {
            var items = group.Select(i => observations[i]).ToArray();
            var deviceConfidence = Math.Max(0.6, confidence[Find(group.First())]);
            var primaryName = ChoosePrimaryName(items);
            var addresses = BuildAddresses(items);
            var claims = BuildIdentityClaims(items);
            var findings = new List<DiagnosticFinding>();

            foreach (var duplicate in duplicateNames)
            {
                if (items.Any(item => string.Equals(GetString(item.Attributes, "netbiosName"), duplicate.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    findings.Add(new DiagnosticFinding
                    {
                        Code = "AD_DUPLICATE_NETBIOS_NAME",
                        Severity = Severity.Warning,
                        Message = $"NetBIOS name '{duplicate.Name}' appears in multiple AD organizational units.",
                        Remedy = "Rename one computer or remove the stale AD object after confirming ownership.",
                        Evidence = new Dictionary<string, object?> { ["netbiosName"] = duplicate.Name, ["ouPaths"] = duplicate.OuPaths }
                    });
                }
            }

            foreach (var overlap in overlapPairs)
            {
                if (items.Any(item => string.Equals(GetString(item.Attributes, "hostName"), overlap.Left, StringComparison.OrdinalIgnoreCase)
                                      || string.Equals(GetString(item.Attributes, "hostName"), overlap.Right, StringComparison.OrdinalIgnoreCase)))
                {
                    findings.Add(new DiagnosticFinding
                    {
                        Code = "TAILSCALE_OVERLAPPING_SUBNET_ROUTES",
                        Severity = Severity.Warning,
                        Message = $"Tailscale subnet routers '{overlap.Left}' and '{overlap.Right}' advertise overlapping routes.",
                        Remedy = "Review subnet-router advertisements and route precedence in the tailnet.",
                        Evidence = new Dictionary<string, object?> { ["leftRoute"] = overlap.LeftRoute, ["rightRoute"] = overlap.RightRoute }
                    });
                }
            }

            AddConflictingOwnerFinding(items, findings);
            var stableKey = GetStableKey(items, addresses, primaryName);
            devices.Add(new InventoryDevice
            {
                Id = stableKey,
                PrimaryName = primaryName,
                Classification = Classify(items, primaryName),
                Confidence = Math.Clamp(deviceConfidence, 0, 1),
                Observations = items,
                Addresses = addresses,
                Identity = claims,
                Findings = findings
            });
        }

        return devices.OrderBy(device => device.PrimaryName ?? device.Id, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static IEnumerable<string> GetFqdns(InventoryObservation observation)
    {
        var attrs = observation.Attributes;
        var dnsHost = GetString(attrs, "dnsHostName");
        if (dnsHost is not null) yield return dnsHost;
        var dnsName = GetString(attrs, "dnsName");
        if (dnsName is not null) yield return dnsName;
        var target = GetString(attrs, "target");
        if (target is not null)
        {
            var tokens = target.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            yield return tokens.LastOrDefault() ?? target;
        }
    }

    private static IEnumerable<string> GetShortNames(InventoryObservation observation)
    {
        var attrs = observation.Attributes;
        var name = GetString(attrs, "hostName") ?? GetString(attrs, "netbiosName")
            ?? GetString(attrs, "dnsHostName") ?? GetString(attrs, "dnsName");
        if (name is not null) yield return NormalizeName(name).Split('.')[0];
        var target = GetString(attrs, "target");
        if (target is not null)
        {
            var last = target.Split(' ', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
            if (last is not null) yield return NormalizeName(last).Split('.')[0];
        }
    }

    private static IEnumerable<string> GetAddresses(IReadOnlyDictionary<string, object?> attributes)
    {
        if (attributes.TryGetValue("ipv4Address", out var ipv4) && ipv4 is string address && IPAddress.TryParse(address, out _))
            yield return address;
        if (attributes.TryGetValue("addresses", out var list) && list is IEnumerable<string> addresses)
            foreach (var item in addresses.Where(value => IPAddress.TryParse(value, out _))) yield return item;
    }

    private static string? ChoosePrimaryName(IReadOnlyList<InventoryObservation> items)
        => items.Select(item => GetString(item.Attributes, "dnsHostName"))
            .FirstOrDefault(name => !string.IsNullOrWhiteSpace(name))
            ?? items.Select(item => GetString(item.Attributes, "dnsName")).FirstOrDefault(name => !string.IsNullOrWhiteSpace(name))
            ?? items.Select(item => GetString(item.Attributes, "hostName")).FirstOrDefault(name => !string.IsNullOrWhiteSpace(name))
            ?? items.Select(item => GetString(item.Attributes, "netbiosName")).FirstOrDefault(name => !string.IsNullOrWhiteSpace(name))
            ?? items.SelectMany(item => GetAddresses(item.Attributes)).FirstOrDefault();

    private static IReadOnlyList<DeviceAddress> BuildAddresses(IReadOnlyList<InventoryObservation> items)
    {
        var result = new Dictionary<string, DeviceAddress>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            foreach (var address in GetAddresses(item.Attributes))
            {
                if (!IPAddress.TryParse(address, out var parsed)) continue;
                var key = parsed.ToString();
                var mac = GetString(item.Attributes, "mac");
                if (result.TryGetValue(key, out var existing))
                {
                    if (existing.Mac is null && mac is not null) result[key] = existing with { Mac = mac };
                    continue;
                }
                result.Add(key, new DeviceAddress
                {
                    Address = key,
                    Family = parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "ipv4" : "ipv6",
                    Mac = mac,
                    Scope = item.Source == "tailscale" ? "tailscale" : "lan",
                    IsTailnet = item.Source == "tailscale"
                });
            }
        }
        return result.Values.ToArray();
    }

    private static IReadOnlyList<IdentityClaim> BuildIdentityClaims(IReadOnlyList<InventoryObservation> items)
    {
        var claims = new List<IdentityClaim>();
        foreach (var item in items)
        {
            AddClaim("owner", GetString(item.Attributes, "owner"), item.Source, 0.98);
            AddClaim("managedBy", GetString(item.Attributes, "managedBy"), item.Source, 0.95);
            AddClaim("ou", GetString(item.Attributes, "ouPath"), item.Source, 0.96);
            AddClaim("domain", GetString(item.Attributes, "dnsHostName")?.Split('.', 2).Skip(1).FirstOrDefault(), item.Source, 0.9);
            if (item.Attributes.TryGetValue("tags", out var tags) && tags is IEnumerable<string> tagList)
                foreach (var tag in tagList) AddClaim("tag", tag, item.Source, 0.98);
        }
        return claims.DistinctBy(claim => (claim.Type, claim.Value, claim.Source), StringTupleComparer.Instance).ToArray();

        void AddClaim(string type, string? value, string source, double score)
        {
            if (!string.IsNullOrWhiteSpace(value)) claims.Add(new IdentityClaim { Type = type, Value = value, Source = source, Confidence = score });
        }
    }

    private static DeviceClassification Classify(IReadOnlyList<InventoryObservation> items, string? name)
    {
        var os = string.Join(" ", items.Select(item => GetString(item.Attributes, "operatingSystem") ?? GetString(item.Attributes, "os")));
        var text = ((name ?? string.Empty) + " " + os).ToLowerInvariant();
        if (text.Contains("printer") || text.Contains("print")) return DeviceClassification.Printer;
        if (text.Contains("nas") || text.Contains("synology") || text.Contains("qnap")) return DeviceClassification.Nas;
        if (text.Contains("hyper-v") || text.Contains("vmware") || text.Contains("proxmox") || text.Contains("hypervisor")) return DeviceClassification.Hypervisor;
        if (text.Contains("server") || text.Contains("windows server") || text.Contains("linux")) return DeviceClassification.Server;
        if (text.Contains("router") || text.Contains("gateway")) return DeviceClassification.Router;
        if (text.Contains("firewall")) return DeviceClassification.Firewall;
        if (text.Contains("iot")) return DeviceClassification.IotDevice;
        if (text.Contains("workstation") || text.Contains("windows 10") || text.Contains("windows 11")
            || text.Contains("microsoft windows nt") || text.Contains("android") || text.Contains("macos")) return DeviceClassification.Workstation;
        if (items.Any(item => item.Kind == ObservationKind.AdServiceRecord)) return DeviceClassification.Server;
        return DeviceClassification.Unknown;
    }

    private static string GetStableKey(IReadOnlyList<InventoryObservation> items, IReadOnlyList<DeviceAddress> addresses, string? name)
    {
        var key = items.SelectMany(GetFqdns).Select(NormalizeName).FirstOrDefault()
            ?? addresses.Select(address => address.Address).FirstOrDefault()
            ?? NormalizeName(name ?? "unknown");
        var bytes = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key));
        return Convert.ToHexString(bytes.AsSpan(0, 8)).ToLowerInvariant();
    }

    private static void AddConflictingOwnerFinding(IReadOnlyList<InventoryObservation> items, ICollection<DiagnosticFinding> findings)
    {
        var owners = items.Select(item => GetString(item.Attributes, "owner"))
            .Where(value => !string.IsNullOrWhiteSpace(value)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (owners.Length > 1)
            findings.Add(new DiagnosticFinding
            {
                Code = "INVENTORY_OWNER_CONFLICT",
                Severity = Severity.Warning,
                Message = "Identity sources disagree about the device owner.",
                Remedy = "Review the source records; Toolbox-NetDx preserves both claims instead of choosing one.",
                Evidence = new Dictionary<string, object?> { ["owners"] = owners }
            });
    }

    private static IReadOnlyList<(string Name, IReadOnlyList<string> OuPaths)> FindDuplicateNetbiosNames(IReadOnlyList<InventoryObservation> items)
    {
        return items.Where(item => item.Kind == ObservationKind.AdComputer)
            .Select(item => (Name: GetString(item.Attributes, "netbiosName"), Ou: GetString(item.Attributes, "ouPath")))
            .Where(item => !string.IsNullOrWhiteSpace(item.Name))
            .GroupBy(item => item.Name!, StringComparer.OrdinalIgnoreCase)
            .Select(group => (group.Key, (IReadOnlyList<string>)group.Select(item => item.Ou ?? "(OU unknown)").Distinct(StringComparer.OrdinalIgnoreCase).ToArray()))
            .Where(item => item.Item2.Count > 1)
            .Select(item => (item.Key, item.Item2))
            .ToArray();
    }

    private static IReadOnlyList<(string Left, string Right, string LeftRoute, string RightRoute)> FindOverlappingSubnetRoutes(IReadOnlyList<InventoryObservation> items)
    {
        var routers = items.Where(item => item.Kind == ObservationKind.TailscalePeer).ToArray();
        var routes = new List<(string Host, IpRange Range, string Cidr)>();
        foreach (var router in routers)
        {
            var host = GetString(router.Attributes, "hostName") ?? "unknown";
            if (!router.Attributes.TryGetValue("advertisedRoutes", out var value) || value is not IEnumerable<string> advertised) continue;
            foreach (var cidr in advertised)
                if (IpRange.TryParse(cidr, out var range)) routes.Add((host, range, cidr));
        }

        var overlaps = new List<(string, string, string, string)>();
        for (var left = 0; left < routes.Count; left++)
        for (var right = left + 1; right < routes.Count; right++)
        {
            if (string.Equals(routes[left].Host, routes[right].Host, StringComparison.OrdinalIgnoreCase)) continue;
            if (routes[left].Range.Overlaps(routes[right].Range))
                overlaps.Add((routes[left].Host, routes[right].Host, routes[left].Cidr, routes[right].Cidr));
        }
        return overlaps;
    }

    private static string NormalizeName(string value) => value.Trim().TrimEnd('.').ToLowerInvariant();
    private static string? GetString(IReadOnlyDictionary<string, object?> attributes, string key)
        => attributes.TryGetValue(key, out var value) ? value as string : null;

    private sealed class StringTupleComparer : IEqualityComparer<(string Type, string Value, string Source)>
    {
        public static StringTupleComparer Instance { get; } = new();
        public bool Equals((string Type, string Value, string Source) x, (string Type, string Value, string Source) y)
            => StringComparer.OrdinalIgnoreCase.Equals(x.Type, y.Type)
                && StringComparer.OrdinalIgnoreCase.Equals(x.Value, y.Value)
                && StringComparer.OrdinalIgnoreCase.Equals(x.Source, y.Source);
        public int GetHashCode((string Type, string Value, string Source) value)
            => HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(value.Type),
                StringComparer.OrdinalIgnoreCase.GetHashCode(value.Value), StringComparer.OrdinalIgnoreCase.GetHashCode(value.Source));
    }

    private readonly record struct IpRange(BigInteger Start, BigInteger End, AddressFamily Family)
    {
        public bool Overlaps(IpRange other) => Family == other.Family && Start <= other.End && other.Start <= End;

        public static bool TryParse(string text, out IpRange range)
        {
            range = default;
            var parts = text.Split('/', 2);
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address)
                || !int.TryParse(parts[1], out var prefix)) return false;
            var bytes = address.GetAddressBytes();
            var bits = bytes.Length * 8;
            if (prefix < 0 || prefix > bits) return false;
            var value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            var hostBits = bits - prefix;
            var start = hostBits == bits ? BigInteger.Zero : (value >> hostBits) << hostBits;
            var end = hostBits == 0 ? start : start + ((BigInteger.One << hostBits) - BigInteger.One);
            range = new IpRange(start, end, bytes.Length == 4 ? AddressFamily.IPv4 : AddressFamily.IPv6);
            return true;
        }
    }

    private enum AddressFamily { IPv4, IPv6 }
}
