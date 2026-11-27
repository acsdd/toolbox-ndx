namespace NetDx.Core.Model;

/// <summary>Overall outcome of a diagnostic.</summary>
public enum Verdict
{
    /// <summary>The check passed.</summary>
    Ok,

    /// <summary>The check passed but something looks worth attention.</summary>
    Warning,

    /// <summary>The check failed.</summary>
    Failed,

    /// <summary>The check could not produce a trustworthy answer.</summary>
    Inconclusive,

    /// <summary>The check was deliberately not run.</summary>
    Skipped,

    /// <summary>The check is not possible on this platform or host.</summary>
    Unsupported
}

/// <summary>Severity of an individual finding.</summary>
public enum Severity
{
    Info,
    Warning,
    Error
}
