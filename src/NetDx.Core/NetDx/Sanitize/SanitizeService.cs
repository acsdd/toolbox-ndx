using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using NetDx.Core.Model;

namespace NetDx.Core.Sanitize;

/// <summary>Overrides for the identifying values detected on this machine; tests pass fixture values.</summary>
public sealed record SanitizeOptions
{
    public string? UserName { get; init; }
    public string? HostName { get; init; }
}

public sealed record SanitizeCategory
{
    public required string Name { get; init; }
    public required int Occurrences { get; init; }
    public required IReadOnlyList<string> Placeholders { get; init; }
    public required IReadOnlyList<string> Examples { get; init; }
}

public record SanitizeReport : DiagnosticResult
{
    public required string SourceFile { get; init; }
    public required string? OutputFile { get; init; }
    public required bool Written { get; init; }
    public required IReadOnlyList<SanitizeCategory> Categories { get; init; }
}

/// <summary>
/// Previews the identifying context in a saved tbndx envelope — the local username, the
/// machine name and Windows paths — and writes a shareable copy with every occurrence
/// replaced by a stable placeholder. The source file is never modified; the redacted
/// copy is the only artifact meant for another reader.
/// </summary>
public sealed partial class SanitizeService
{
    private const int MaxExamples = 3;

    public SanitizeReport Sanitize(string path, string? outputPath, SanitizeOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var resolvedOutput = string.IsNullOrWhiteSpace(outputPath) ? null : outputPath;

        if (resolvedOutput is not null &&
            string.Equals(Path.GetFullPath(path), Path.GetFullPath(resolvedOutput), StringComparison.OrdinalIgnoreCase))
        {
            return Failure(path, resolvedOutput, "The redacted copy must be written to a different file than the source report.");
        }

        var root = LoadJson(path, out var loadFailure);
        if (loadFailure is not null)
        {
            return Failure(path, resolvedOutput, loadFailure);
        }

        options ??= new SanitizeOptions();
        var effective = options with
        {
            UserName = string.IsNullOrWhiteSpace(options.UserName) ? Environment.UserName : options.UserName,
            HostName = string.IsNullOrWhiteSpace(options.HostName) ? Environment.MachineName : options.HostName
        };
        var walker = new SanitizeWalker(effective);
        walker.Visit(root!);

        var written = false;
        if (resolvedOutput is not null)
        {
            try
            {
                File.WriteAllText(resolvedOutput, root!.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                written = true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Failure(path, resolvedOutput, $"Could not write the redacted copy to '{resolvedOutput}': {ex.Message}");
            }
        }

        var categories = walker.Categories();
        var total = categories.Sum(category => category.Occurrences);
        var summary = total == 0
            ? "No identifying context found; the file can be shared as is."
            : written
                ? $"{total} identifying occurrence(s) redacted; copy written to '{resolvedOutput}'. The original file was not modified."
                : $"{total} identifying occurrence(s) found. Use --out <file> to save a redacted copy.";

        return new SanitizeReport
        {
            Kind = "sanitize",
            Target = Path.GetFileName(path),
            Verdict = Verdict.Ok,
            TimestampUtc = DateTimeOffset.UtcNow,
            Duration = TimeSpan.Zero,
            Summary = summary,
            Findings = [],
            Data = new Dictionary<string, object?>(),
            SourceFile = path,
            OutputFile = resolvedOutput,
            Written = written,
            Categories = categories
        };
    }

    private static SanitizeReport Failure(string path, string? outputPath, string explanation) => new()
    {
        Kind = "sanitize",
        Target = Path.GetFileName(path),
        Verdict = Verdict.Failed,
        TimestampUtc = DateTimeOffset.UtcNow,
        Duration = TimeSpan.Zero,
        Summary = explanation,
        Findings = [],
        Data = new Dictionary<string, object?>(),
        SourceFile = path,
        OutputFile = outputPath,
        Written = false,
        Categories = []
    };

    private static JsonNode? LoadJson(string path, out string? failure)
    {
        failure = null;
        string json;
        try
        {
            json = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException
            or IOException or UnauthorizedAccessException)
        {
            failure = $"Could not read '{path}': {ex.Message}";
            return null;
        }

        JsonNode? root;
        try
        {
            root = JsonNode.Parse(json);
        }
        catch (JsonException ex)
        {
            failure = $"'{path}' is not valid JSON: {ex.Message}";
            return null;
        }

        if (root is not JsonObject obj || !obj.ContainsKey("result"))
        {
            failure = $"'{path}' does not look like a tbndx envelope (missing the result field). Save reports with tbndx --json.";
            return null;
        }

        return root;
    }

    private sealed partial class SanitizeWalker(SanitizeOptions options)
    {
        private readonly string? _username = string.IsNullOrWhiteSpace(options.UserName) ? null : options.UserName.Trim();
        private readonly string? _hostname = string.IsNullOrWhiteSpace(options.HostName) ? null : options.HostName.Trim();
        private readonly Regex? _usernameRegex = string.IsNullOrWhiteSpace(options.UserName) ? null : TokenRegex(options.UserName.Trim());
        private readonly Regex? _hostnameRegex = string.IsNullOrWhiteSpace(options.HostName) ? null : TokenRegex(options.HostName.Trim());
        private readonly Dictionary<string, string> _pathPlaceholders = new(StringComparer.Ordinal);
        private int _usernameCount;
        private int _hostnameCount;
        private int _pathCount;

        public void Visit(JsonNode? node)
        {
            switch (node)
            {
                case JsonObject obj:
                    foreach (var key in obj.Select(pair => pair.Key).ToArray())
                    {
                        if (obj[key] is JsonValue value && value.TryGetValue<string>(out var text) && text is not null)
                        {
                            obj[key] = JsonValue.Create(SanitizeValue(text));
                        }
                        else
                        {
                            Visit(obj[key]);
                        }
                    }

                    break;
                case JsonArray array:
                    for (var index = 0; index < array.Count; index++)
                    {
                        if (array[index] is JsonValue value && value.TryGetValue<string>(out var text) && text is not null)
                        {
                            array[index] = JsonValue.Create(SanitizeValue(text));
                        }
                        else
                        {
                            Visit(array[index]);
                        }
                    }

                    break;
            }
        }

        public IReadOnlyList<SanitizeCategory> Categories()
        {
            var list = new List<SanitizeCategory>();
            if (_usernameCount > 0)
            {
                list.Add(new SanitizeCategory
                {
                    Name = "username", Occurrences = _usernameCount,
                    Placeholders = ["[username]"], Examples = [_username!]
                });
            }

            if (_hostnameCount > 0)
            {
                list.Add(new SanitizeCategory
                {
                    Name = "hostname", Occurrences = _hostnameCount,
                    Placeholders = ["[hostname]"], Examples = [_hostname!]
                });
            }

            if (_pathCount > 0)
            {
                list.Add(new SanitizeCategory
                {
                    Name = "local path", Occurrences = _pathCount,
                    Placeholders = [.. _pathPlaceholders.Values],
                    Examples = [.. _pathPlaceholders.Keys.Take(MaxExamples)]
                });
            }

            return list;
        }

        private string SanitizeValue(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return value;
            }

            var result = PathRegex().Replace(value, match =>
            {
                if (!_pathPlaceholders.TryGetValue(match.Value, out var placeholder))
                {
                    placeholder = $"[path{_pathPlaceholders.Count + 1}]";
                    _pathPlaceholders.Add(match.Value, placeholder);
                }

                _pathCount++;
                return placeholder;
            });

            if (_usernameRegex is not null)
            {
                var (text, count) = ReplaceCounted(_usernameRegex, result, "[username]");
                if (count > 0)
                {
                    _usernameCount += count;
                    result = text;
                }
            }

            if (_hostnameRegex is not null)
            {
                var (text, count) = ReplaceCounted(_hostnameRegex, result, "[hostname]");
                if (count > 0)
                {
                    _hostnameCount += count;
                    result = text;
                }
            }

            return result;
        }

        private static (string Text, int Count) ReplaceCounted(Regex pattern, string input, string placeholder)
        {
            var count = 0;
            var text = pattern.Replace(input, _ =>
            {
                count++;
                return placeholder;
            });
            return (text, count);
        }

        private static Regex TokenRegex(string token)
            => new($@"(?i)(?<![\w]){Regex.Escape(token)}(?![\w])", RegexOptions.CultureInvariant);

        // Windows paths without whitespace: drive-letter or UNC prefix, then non-whitespace
        // segments. Paths containing spaces are redacted only up to the first space, and the
        // preview example shows exactly what will be replaced.
        [GeneratedRegex("""(?i)(?:[a-z]:\\|\\\\)(?:[^\s"]*\\)*[^\s"]*""")]
        private static partial Regex PathRegex();
    }
}
