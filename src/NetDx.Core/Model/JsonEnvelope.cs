namespace NetDx.Core.Model;

/// <summary>Name and version of the running tool.</summary>
public sealed record ToolInfo(string Name, string Version);

/// <summary>Which privileged capabilities are available for this run.</summary>
public sealed record CapabilityInfo(string Capture, string Broker, string Etw);

/// <summary>Which redaction rules were applied to the output.</summary>
public sealed record RedactionInfo(bool Applied, IReadOnlyList<string> Rules);

/// <summary>
/// The wrapper every <c>--json</c> output is wrapped in. One shape for every command,
/// so a consumer never has to special-case a result.
/// </summary>
public sealed record JsonEnvelope
{
    /// <summary>Version of the envelope contract, not of the tool.</summary>
    public required string SchemaVersion { get; init; }

    public required ToolInfo Tool { get; init; }

    public required string Command { get; init; }

    public required DateTimeOffset TimestampUtc { get; init; }

    public required Verdict Verdict { get; init; }

    public required long DurationMs { get; init; }

    /// <summary>The command-specific result object.</summary>
    public required object Result { get; init; }

    public IReadOnlyList<DiagnosticFinding> Findings { get; init; } = [];

    /// <summary>States exactly which capabilities were available for this run.</summary>
    public required CapabilityInfo Capabilities { get; init; }

    public required RedactionInfo Redaction { get; init; }
}
