using System.Globalization;
using System.Text.Json;
using NetDx.Core.Model;

namespace NetDx.Core.Compare;

public sealed record ReportFactDifference
{
    public required string Fact { get; init; }
    public required string? Baseline { get; init; }
    public required string? Current { get; init; }
}

public record ReportCompareReport : DiagnosticResult
{
    public required string BaselineFile { get; init; }
    public required string CurrentFile { get; init; }
    public required string Command { get; init; }
    public required string SchemaVersion { get; init; }
    public required string? BaselineToolVersion { get; init; }
    public required string? CurrentToolVersion { get; init; }
    public required DateTimeOffset? BaselineTimestampUtc { get; init; }
    public required DateTimeOffset? CurrentTimestampUtc { get; init; }
    public required IReadOnlyList<ReportFactDifference> Differences { get; init; }
}

/// <summary>
/// Compares two saved tbndx JSON envelopes of the same command and reports the facts that
/// changed. Key order is irrelevant; timestamps and wall-clock durations of the runs are
/// reported in the header rather than as differences. Incompatible schemas or different
/// commands produce a readable explanation instead of a diff.
/// </summary>
public sealed class ReportCompareService
{
    public ReportCompareReport Compare(string baselinePath, string currentPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baselinePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(currentPath);

        var baseline = LoadEnvelope(baselinePath);
        var current = LoadEnvelope(currentPath);
        if (baseline.Failure is not null || current.Failure is not null)
        {
            var failure = baseline.Failure ?? current.Failure;
            return Uncomparable(baselinePath, currentPath, baseline.ToolVersion, current.ToolVersion,
                baseline.TimestampUtc, current.TimestampUtc, "unknown", "unknown", failure!);
        }

        var schema = RequireText(baseline.Document!.RootElement, "schemaVersion");
        var currentSchema = RequireText(current.Document!.RootElement, "schemaVersion");
        if (schema is null || currentSchema is null)
            return Uncomparable(baselinePath, currentPath, baseline.ToolVersion, current.ToolVersion,
                baseline.TimestampUtc, current.TimestampUtc, schema ?? "unknown", "unknown",
                "One of the files is missing the schemaVersion envelope field, so it may not be a tbndx report.");
        if (!string.Equals(schema, currentSchema, StringComparison.Ordinal))
            return Uncomparable(baselinePath, currentPath, baseline.ToolVersion, current.ToolVersion,
                baseline.TimestampUtc, current.TimestampUtc, schema, "unknown",
                $"Cannot compare: the baseline uses schema version {schema} while the current report uses schema version {currentSchema}. Re-run both reports with the same tbndx version.");

        var toolName = RequireSubText(baseline.Document!.RootElement, "tool", "name");
        if (!string.Equals(toolName, "tbndx", StringComparison.OrdinalIgnoreCase))
            return Uncomparable(baselinePath, currentPath, baseline.ToolVersion, current.ToolVersion,
                baseline.TimestampUtc, current.TimestampUtc, schema, "unknown",
                $"Cannot compare: the baseline was produced by '{toolName ?? "an unknown tool"}', not tbndx.");

        var command = RequireText(baseline.Document!.RootElement, "command");
        var currentCommand = RequireText(current.Document!.RootElement, "command");
        if (command is null || currentCommand is null)
            return Uncomparable(baselinePath, currentPath, baseline.ToolVersion, current.ToolVersion,
                baseline.TimestampUtc, current.TimestampUtc, schema, "unknown",
                "One of the files is missing the command envelope field, so it may not be a tbndx report.");
        if (!string.Equals(command, currentCommand, StringComparison.OrdinalIgnoreCase))
            return Uncomparable(baselinePath, currentPath, baseline.ToolVersion, current.ToolVersion,
                baseline.TimestampUtc, current.TimestampUtc, schema, command,
                $"Cannot compare: the baseline is a '{command}' report while the current file is a '{currentCommand}' report. Compare saved reports of the same command.");

        var differences = ExtractAndDiff(command, baseline.Document!.RootElement.GetProperty("result"),
            current.Document!.RootElement.GetProperty("result"));
        return new ReportCompareReport
        {
            Kind = "compare",
            Target = $"{Path.GetFileName(baselinePath)} vs {Path.GetFileName(currentPath)}",
            Verdict = differences.Count == 0 ? Verdict.Ok : Verdict.Warning,
            TimestampUtc = DateTimeOffset.UtcNow,
            Duration = TimeSpan.Zero,
            Summary = differences.Count == 0
                ? $"No changes between the two {command} reports."
                : $"{differences.Count} fact(s) differ between the two {command} reports.",
            Findings = [],
            Data = new Dictionary<string, object?>(),
            BaselineFile = baselinePath,
            CurrentFile = currentPath,
            Command = command,
            SchemaVersion = schema,
            BaselineToolVersion = baseline.ToolVersion,
            CurrentToolVersion = current.ToolVersion,
            BaselineTimestampUtc = baseline.TimestampUtc,
            CurrentTimestampUtc = current.TimestampUtc,
            Differences = differences
        };
    }

    private static ReportCompareReport Uncomparable(string baselinePath, string currentPath,
        string? baselineVersion, string? currentVersion, DateTimeOffset? baselineTimestamp,
        DateTimeOffset? currentTimestamp, string schema, string command, string explanation)
        => new()
        {
            Kind = "compare", Target = $"{Path.GetFileName(baselinePath)} vs {Path.GetFileName(currentPath)}",
            Verdict = Verdict.Failed, TimestampUtc = DateTimeOffset.UtcNow, Duration = TimeSpan.Zero,
            Summary = explanation, Findings = [], Data = new Dictionary<string, object?>(),
            BaselineFile = baselinePath, CurrentFile = currentPath, Command = command, SchemaVersion = schema,
            BaselineToolVersion = baselineVersion, CurrentToolVersion = currentVersion,
            BaselineTimestampUtc = baselineTimestamp, CurrentTimestampUtc = currentTimestamp, Differences = []
        };

    private static List<ReportFactDifference> ExtractAndDiff(string command, JsonElement baselineResult,
        JsonElement currentResult)
    {
        var baselineFacts = ExtractFacts(command, baselineResult);
        var currentFacts = ExtractFacts(command, currentResult);
        var differences = new List<ReportFactDifference>();
        foreach (var key in baselineFacts.Keys.Union(currentFacts.Keys, StringComparer.Ordinal))
        {
            baselineFacts.TryGetValue(key, out var before);
            currentFacts.TryGetValue(key, out var after);
            if (!string.Equals(before, after, StringComparison.Ordinal))
                differences.Add(new ReportFactDifference { Fact = key, Baseline = before, Current = after });
        }
        return differences;
    }

    private static Dictionary<string, string?> ExtractFacts(string command, JsonElement result)
    {
        return command.ToLowerInvariant() switch
        {
            "report" when result.TryGetProperty("diagnosis", out _) => DiagnosisFacts(result.GetProperty("diagnosis")),
            "diagnose" => DiagnosisFacts(result),
            "dns" => DnsFacts(result),
            "http" => HttpFacts(result),
            "tls" => TlsFacts(result),
            _ => GenericFacts(result)
        };
    }

    private static Dictionary<string, string?> DiagnosisFacts(JsonElement diagnosis)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["overall verdict"] = Text(diagnosis, "verdict"),
            ["url"] = Text(diagnosis, "url"),
            ["scope"] = Text(diagnosis, "scope"),
            ["resolved address"] = Text(diagnosis, "resolvedAddress"),
            ["first failing layer"] = Text(diagnosis, "firstFailingLayer"),
            ["system proxy used"] = Text(diagnosis, "systemProxyUsed")
        };
        if (diagnosis.TryGetProperty("timeline", out var timeline) && timeline.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var entry in timeline.EnumerateArray())
            {
                var layer = Text(entry, "layer") ?? $"[{index}]";
                var verdict = Text(entry, "verdict");
                var duration = DurationMsText(entry, "duration");
                facts[$"layer {layer}"] = verdict is null && duration is null ? null : $"{verdict ?? "?"} ({duration ?? "?"} ms)";
                if (layer.Equals("http", StringComparison.OrdinalIgnoreCase) && Text(entry, "detail") is { } detail)
                {
                    var status = System.Text.RegularExpressions.Regex.Match(detail, "^(\\d{3});");
                    if (status.Success) facts["http status"] = status.Groups[1].Value;
                }
                index++;
            }
        }
        if (diagnosis.TryGetProperty("findings", out var findings) && findings.ValueKind == JsonValueKind.Array)
            facts["findings"] = FindingCodes(findings);
        return facts;
    }

    private static Dictionary<string, string?> DnsFacts(JsonElement result)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["overall verdict"] = Text(result, "verdict"),
            ["resolver"] = Text(result, "resolver"),
            ["response code"] = Text(result, "responseCode"),
            ["query type"] = Text(result, "queryType")
        };
        if (result.TryGetProperty("cnameChain", out var chain) && chain.ValueKind == JsonValueKind.Array)
            facts["cname chain"] = chain.GetArrayLength() == 0
                ? null : string.Join(" -> ", chain.EnumerateArray().Select(item => item.ToString()));
        if (result.TryGetProperty("answerRecords", out var answers) && answers.ValueKind == JsonValueKind.Array)
        {
            facts["answer count"] = answers.GetArrayLength().ToString(CultureInfo.InvariantCulture);
            var index = 0;
            foreach (var answer in answers.EnumerateArray())
            {
                var type = Text(answer, "type") ?? "?";
                var value = PrimaryValue(answer);
                var ttl = Text(answer, "ttl");
                facts[$"answer [{index}]"] = $"{type} {value ?? "?"} (ttl {ttl ?? "?"})";
                index++;
            }
        }
        if (result.TryGetProperty("findings", out var findings) && findings.ValueKind == JsonValueKind.Array)
            facts["findings"] = FindingCodes(findings);
        return facts;
    }

    private static Dictionary<string, string?> HttpFacts(JsonElement result)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["overall verdict"] = Text(result, "verdict"),
            ["url"] = Text(result, "url"),
            ["method"] = Text(result, "method"),
            ["http status"] = Text(result, "statusCode"),
            ["http version"] = Text(result, "httpVersion"),
            ["resolved address"] = Text(result, "resolvedAddress"),
            ["system proxy used"] = Text(result, "systemProxyUsed"),
            ["redirect location"] = Text(result, "redirectLocation")
        };
        foreach (var (name, property) in new[] { ("dns phase", "dnsMs"), ("connect phase", "connectMs"),
                     ("tls phase", "tlsMs"), ("server wait", "serverWaitMs"), ("total", "totalMs") })
        {
            if (result.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.Number
                && value.TryGetDouble(out var milliseconds))
                facts[name] = $"{Math.Round(milliseconds):0} ms";
        }
        foreach (var (name, property) in new[] { ("certificate subject", "certificateSubject"),
                     ("certificate issuer", "certificateIssuer"), ("certificate valid until", "certificateNotAfterUtc"),
                     ("certificate valid", "certificateValid"), ("certificate errors", "certificateErrors") })
            facts[name] = Text(result, property);
        if (result.TryGetProperty("findings", out var findings) && findings.ValueKind == JsonValueKind.Array)
            facts["findings"] = FindingCodes(findings);
        return facts;
    }

    private static Dictionary<string, string?> TlsFacts(JsonElement result)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["overall verdict"] = Text(result, "verdict"),
            ["host"] = Text(result, "host"),
            ["port"] = Text(result, "port"),
            ["protocol"] = Text(result, "protocol"),
            ["cipher suite"] = Text(result, "cipherSuite"),
            ["alpn"] = Text(result, "alpn"),
            ["certificate subject"] = Text(result, "certificateSubject"),
            ["certificate issuer"] = Text(result, "certificateIssuer"),
            ["certificate valid until"] = Text(result, "certificateNotAfterUtc"),
            ["chain valid"] = Text(result, "chainValid"),
            ["policy errors"] = Text(result, "policyErrors")
        };
        if (result.TryGetProperty("subjectAlternativeNames", out var names) && names.ValueKind == JsonValueKind.Array)
            facts["subject alternative names"] = names.GetArrayLength() == 0
                ? null : string.Join(", ", names.EnumerateArray().Select(item => item.ToString()));
        if (result.TryGetProperty("chainErrors", out var errors) && errors.ValueKind == JsonValueKind.Array)
            facts["chain errors"] = errors.GetArrayLength() == 0
                ? null : string.Join("; ", errors.EnumerateArray().Select(item => item.ToString()));
        if (result.TryGetProperty("findings", out var findings) && findings.ValueKind == JsonValueKind.Array)
            facts["findings"] = FindingCodes(findings);
        return facts;
    }

    private static Dictionary<string, string?> GenericFacts(JsonElement result)
    {
        var facts = new Dictionary<string, string?>(StringComparer.Ordinal);
        CollectLeaves(result, "result", facts);
        return facts;
    }

    private static void CollectLeaves(JsonElement element, string path, Dictionary<string, string?> facts)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                    CollectLeaves(property.Value, $"{path}.{property.Name}", facts);
                break;
            case JsonValueKind.Array:
                var index = 0;
                foreach (var item in element.EnumerateArray())
                    CollectLeaves(item, $"{path}[{index++}]", facts);
                break;
            case JsonValueKind.String:
                facts[path] = element.GetString();
                break;
            case JsonValueKind.Number:
            case JsonValueKind.True:
            case JsonValueKind.False:
                facts[path] = element.ToString();
                break;
        }
    }

    private static string? PrimaryValue(JsonElement answer)
    {
        foreach (var key in new[] { "decoded", "value" })
        {
            if (!answer.TryGetProperty(key, out var decoded)) continue;
            if (decoded.ValueKind == JsonValueKind.Object)
            {
                foreach (var candidate in new[] { "address", "name", "value" })
                    if (decoded.TryGetProperty(candidate, out var found) && found.ValueKind == JsonValueKind.String)
                        return found.GetString();
            }
            else if (decoded.ValueKind == JsonValueKind.String)
            {
                return decoded.GetString();
            }
        }
        return null;
    }

    private static string? FindingCodes(JsonElement findings)
    {
        var codes = findings.EnumerateArray()
            .Select(finding => Text(finding, "code"))
            .Where(code => code is not null)
            .Select(code => code!)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(code => code, StringComparer.Ordinal)
            .ToList();
        return codes.Count == 0 ? null : string.Join(", ", codes);
    }

    private static string? Text(JsonElement element, string property)
        => element.TryGetProperty(property, out var value) && value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() is { Length: > 0 },
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => true,
            _ => false
        }
            ? value.ToString()
            : null;

    private static string? DurationMsText(JsonElement element, string property)
    {
        if (!element.TryGetProperty(property, out var value) || value.ValueKind != JsonValueKind.String)
            return null;
        var text = value.GetString();
        if (text is null) return null;
        try
        {
            return Math.Round(System.Xml.XmlConvert.ToTimeSpan(text).TotalMilliseconds)
                .ToString("0", CultureInfo.InvariantCulture);
        }
        catch (FormatException)
        {
            return text;
        }
    }

    private static string? RequireText(JsonElement root, string property)
        => Text(root, property);

    private static string? RequireSubText(JsonElement root, string container, string property)
        => root.TryGetProperty(container, out var value) && value.ValueKind == JsonValueKind.Object
            ? Text(value, property) : null;

    private EnvelopeLoad LoadEnvelope(string path)
    {
        string json;
        try
        {
            json = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException
            or IOException or UnauthorizedAccessException)
        {
            return new EnvelopeLoad(null, null, null,
                $"Could not read '{path}': {ex.Message}");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                CommentHandling = JsonCommentHandling.Skip
            });
        }
        catch (JsonException ex)
        {
            return new EnvelopeLoad(null, null, null,
                $"'{path}' is not valid JSON: {ex.Message}");
        }

        if (!document.RootElement.TryGetProperty("result", out _) || document.RootElement.ValueKind != JsonValueKind.Object)
        {
            document.Dispose();
            return new EnvelopeLoad(null, null, null,
                $"'{path}' does not look like a tbndx envelope (missing the result field). Save reports with tbndx --json.");
        }

        var toolVersion = document.RootElement.TryGetProperty("tool", out var tool)
            && tool.ValueKind == JsonValueKind.Object
            && tool.TryGetProperty("version", out var version)
            && version.ValueKind == JsonValueKind.String ? version.GetString() : null;
        var timestamp = document.RootElement.TryGetProperty("timestampUtc", out var stamp)
            && stamp.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(stamp.GetString(), CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind, out var parsed) ? (DateTimeOffset?)parsed : null;
        return new EnvelopeLoad(document, toolVersion, timestamp, null);
    }

    private sealed record EnvelopeLoad(JsonDocument? Document, string? ToolVersion,
        DateTimeOffset? TimestampUtc, string? Failure);
}
