namespace NetDx.Core.Model;

/// <summary>A single observation that explains or qualifies a result.</summary>
public sealed record DiagnosticFinding
{
    /// <summary>Stable, machine-readable code such as <c>DNS_NO_RESPONSE</c>.</summary>
    public required string Code { get; init; }

    public required Severity Severity { get; init; }

    public required string Message { get; init; }

    /// <summary>What the user should do about it, when we can say.</summary>
    public string? Remedy { get; init; }

    /// <summary>Supporting data. Shape is specific to <see cref="Code"/>.</summary>
    public IReadOnlyDictionary<string, object?> Evidence { get; init; } = new Dictionary<string, object?>();
}

/// <summary>Base type for every diagnostic the engine can produce.</summary>
public abstract record DiagnosticResult
{
    /// <summary>Discriminator, for example <c>dns</c>, <c>http</c>, <c>doctor</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>What was inspected, for example <c>example.com:443</c>.</summary>
    public required string Target { get; init; }

    public required Verdict Verdict { get; init; }

    public required DateTimeOffset TimestampUtc { get; init; }

    public required TimeSpan Duration { get; init; }

    /// <summary>One-line human summary.</summary>
    public string? Summary { get; init; }

    public IReadOnlyList<DiagnosticFinding> Findings { get; init; } = [];

    /// <summary>Kind-specific payload.</summary>
    public IReadOnlyDictionary<string, object?> Data { get; init; } = new Dictionary<string, object?>();
}

/// <summary>One step of the layered diagnosis timeline.</summary>
public sealed record LayerTimelineEntry
{
    /// <summary>One of <c>interface</c>, <c>route</c>, <c>dns</c>, <c>port</c>, <c>tls</c>, <c>http</c>.</summary>
    public required string Layer { get; init; }

    public required Verdict Verdict { get; init; }

    public required TimeSpan Duration { get; init; }

    public string? Detail { get; init; }
}
