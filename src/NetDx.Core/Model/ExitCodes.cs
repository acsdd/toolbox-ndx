namespace NetDx.Core.Model;

/// <summary>
/// Process exit codes used by every command except <c>tbndx check</c>, which uses
/// the Nagios/Icinga mapping instead (0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN).
/// </summary>
public static class ExitCodes
{
    /// <summary>Success, and no problem found.</summary>
    public const int Ok = 0;

    /// <summary>The thing that was checked is broken.</summary>
    public const int DiagnosticFailure = 1;

    /// <summary>The command line could not be understood.</summary>
    public const int UsageError = 2;

    /// <summary>A partial result; something needed was unavailable.</summary>
    public const int Inconclusive = 3;

    /// <summary>Toolbox-NetDx itself failed.</summary>
    public const int InternalError = 4;
}
