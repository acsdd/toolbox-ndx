using NetDx.Core.Network;

namespace NetDx.Core.Format;

/// <summary>Human-readable descriptions for environment, adapter and route inspection results.</summary>
public static class EnvironmentPresentation
{
    /// <summary>Component states with the consequence of each unavailable state; no invented values.</summary>
    public static IReadOnlyList<string> ComponentLines(IReadOnlyDictionary<string, string> components)
    {
        return components.Select(pair => $"{ComponentLabel(pair.Key)}: {pair.Value}{ComponentConsequence(pair.Key, pair.Value)}")
            .ToArray();
    }

    /// <summary>One status note per adapter: activity, gateways and address-family shape.</summary>
    public static string AdapterNote(NetworkAdapterInfo adapter)
    {
        var notes = new List<string>();
        var up = adapter.Status.Equals("Up", StringComparison.OrdinalIgnoreCase);
        if (up && adapter.Gateways.Count > 0) notes.Add("active candidate (gateway present)");
        else if (up) notes.Add("up without a gateway (link-local or static-only)");
        else notes.Add($"not operational ({adapter.Status})");
        if (adapter.Addresses.Count > 0 && adapter.Addresses.All(address => address.Address.Contains(':')))
            notes.Add("IPv6-only addressing");
        return string.Join("; ", notes);
    }

    /// <summary>The route choice sentence for an effective-route lookup.</summary>
    public static string RouteChoiceLine(EffectiveRouteInfo route)
    {
        var family = string.IsNullOrWhiteSpace(route.AddressFamily) ? string.Empty : $" ({route.AddressFamily})";
        return $"Windows routes {route.Destination}{family} through {route.InterfaceAlias ?? "an unknown interface"}"
            + (route.RouteMetric is null ? string.Empty : $" (route metric {route.RouteMetric})")
            + $", next hop {route.NextHop ?? "on-link"}"
            + (route.SourceAddress is null ? string.Empty : $", source address {route.SourceAddress}")
            + ".";
    }

    private static string ComponentLabel(string key) => key switch
    {
        "npcap" => "Npcap (packet capture)",
        "windivert-bundled" => "WinDivert (bundled)",
        "broker" => "Toolbox broker",
        _ => key
    };

    private static string ComponentConsequence(string key, string state)
    {
        var available = state.Equals("installed", StringComparison.OrdinalIgnoreCase)
            || state.Equals("running", StringComparison.OrdinalIgnoreCase)
            || state.Equals("available", StringComparison.OrdinalIgnoreCase)
            || state.Equals("ok", StringComparison.OrdinalIgnoreCase);
        if (available) return string.Empty;
        return key switch
        {
            "npcap" => " — capture features stay disabled; passive diagnostics and checks still work",
            "windivert-bundled" => " — WinDivert-based capture stays disabled; passive diagnostics and checks still work",
            "broker" => " — broker-backed features stay disabled; standalone diagnostics still work",
            _ => string.Empty
        };
    }
}
