using NetDx.Core.Model;

namespace NetDx.Discovery;

public enum DeviceClassification
{
    Unknown, Server, Workstation, Printer, Nas, Hypervisor, LoadBalancer, Router, Firewall, IotDevice, ContainerHost
}

public enum ObservationKind
{
    TailscalePeer, AdComputer, AdServiceRecord, DnsPtr, ArpNeighbor, DhcpLease, PortScan, LocalHost
}

public sealed record InventoryObservation
{
    public required ObservationKind Kind { get; init; }
    public required string Source { get; init; }
    public required double Confidence { get; init; }
    public required IReadOnlyDictionary<string, object?> Attributes { get; init; }
}

public sealed record DeviceAddress
{
    public required string Address { get; init; }
    public required string Family { get; init; }
    public string? Mac { get; init; }
    public string? Scope { get; init; }
    public bool IsTailnet { get; init; }
}

public sealed record IdentityClaim
{
    public required string Type { get; init; }
    public required string Value { get; init; }
    public required string Source { get; init; }
    public required double Confidence { get; init; }
}

public sealed record InventoryDevice
{
    public required string Id { get; init; }
    public string? PrimaryName { get; init; }
    public required DeviceClassification Classification { get; init; }
    public required double Confidence { get; init; }
    public required IReadOnlyList<InventoryObservation> Observations { get; init; }
    public required IReadOnlyList<DeviceAddress> Addresses { get; init; }
    public required IReadOnlyList<IdentityClaim> Identity { get; init; }
    public required IReadOnlyList<DiagnosticFinding> Findings { get; init; }
}

public sealed record InventoryDocument
{
    public required IReadOnlyList<InventoryDevice> Devices { get; init; }
    public required DateTimeOffset GeneratedAtUtc { get; init; }
    public required IReadOnlyList<string> Sources { get; init; }
    public required IReadOnlyList<string> SourceWarnings { get; init; }
}

/// <summary>Execution metadata kept outside the inventory result payload.</summary>
public sealed record InventoryReport
{
    public required InventoryDocument Document { get; init; }
    public required Verdict Verdict { get; init; }
    public required IReadOnlyList<DiagnosticFinding> Findings { get; init; }
    public required TimeSpan Duration { get; init; }
    public required string Summary { get; init; }
}

public sealed record InventorySourceResult
{
    public required string Source { get; init; }
    public required IReadOnlyList<InventoryObservation> Observations { get; init; }
    public required IReadOnlyList<string> Warnings { get; init; }
}
