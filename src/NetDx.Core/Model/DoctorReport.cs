namespace NetDx.Core.Model;

/// <summary>Host environment facts reported by <c>tbndx doctor</c>.</summary>
public sealed record DoctorEnvironment
{
    public required string Os { get; init; }

    public required string OsArchitecture { get; init; }

    public required string ProcessArchitecture { get; init; }

    public required string Framework { get; init; }
}

/// <summary>Result of <c>tbndx doctor</c>.</summary>
public sealed record DoctorReport : DiagnosticResult
{
    public required DoctorEnvironment Environment { get; init; }

    /// <summary>Driver and service detection, keyed by component name.</summary>
    public required IReadOnlyDictionary<string, string> Drivers { get; init; }
}
