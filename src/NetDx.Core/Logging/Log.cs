namespace NetDx.Core.Logging;

public enum LogLevel
{
    Trace,
    Debug,
    Info,
    Warn,
    Error
}

/// <summary>Diagnostics sink. Deliberately separate from the result stream.</summary>
public interface IDiagnosticLog
{
    void Write(LogLevel level, string message, IReadOnlyDictionary<string, object?>? data = null);
}

/// <summary>
/// Writes log output to standard error. Standard output is reserved for the
/// machine-readable result, so that <c>tbndx ... --json | jq</c> always works.
/// </summary>
public sealed class ConsoleDiagnosticLog : IDiagnosticLog
{
    private readonly LogLevel _minimum;

    public ConsoleDiagnosticLog(LogLevel minimum = LogLevel.Warn) => _minimum = minimum;

    public void Write(LogLevel level, string message, IReadOnlyDictionary<string, object?>? data = null)
    {
        if (level < _minimum)
        {
            return;
        }

        Console.Error.WriteLine($"[{level}] {message}");

        if (data is { Count: > 0 })
        {
            var rendered = string.Join(", ", data.Select(pair => $"{pair.Key}={pair.Value}"));
            Console.Error.WriteLine($"    {rendered}");
        }
    }
}
