using NetDx.Core.Compare;

namespace NetDx.Core.Format;

/// <summary>Renders a report comparison for text and Markdown output.</summary>
public static class ComparePresentation
{
    public static IReadOnlyList<string> HeaderLines(ReportCompareReport report)
    {
        var lines = new List<string>
        {
            $"Command: {report.Command}   Schema: {report.SchemaVersion}",
            $"Baseline: {FormatTimestamp(report.BaselineTimestampUtc)}   tbndx {report.BaselineToolVersion ?? "unknown version"}   {report.BaselineFile}",
            $"Current:  {FormatTimestamp(report.CurrentTimestampUtc)}   tbndx {report.CurrentToolVersion ?? "unknown version"}   {report.CurrentFile}"
        };
        return lines;
    }

    public static IReadOnlyList<string> DifferenceLines(ReportCompareReport report)
    {
        if (report.Differences.Count == 0)
            return [report.Summary ?? "No differences."];
        var lines = new List<string> { $"{report.Differences.Count} fact(s) differ:" };
        foreach (var difference in report.Differences)
            lines.Add($"  {difference.Fact,-26} {Format(difference.Baseline),-30} ->  {Format(difference.Current)}");
        return lines;
    }

    public static IReadOnlyList<string> MarkdownLines(ReportCompareReport report)
    {
        var lines = new List<string>
        {
            "# tbndx report comparison",
            "",
            $"- **Command:** {report.Command}",
            $"- **Schema version:** {report.SchemaVersion}",
            $"- **Baseline:** {FormatTimestamp(report.BaselineTimestampUtc)} (tbndx {report.BaselineToolVersion ?? "unknown"}) — `{report.BaselineFile}`",
            $"- **Current:** {FormatTimestamp(report.CurrentTimestampUtc)} (tbndx {report.CurrentToolVersion ?? "unknown"}) — `{report.CurrentFile}`",
            "",
        };
        lines.AddRange(report.Differences.Count == 0
            ? ["No changes between the two reports."]
            :
            [
                "| Fact | Baseline | Current |",
                "|---|---|---|",
                .. report.Differences.Select(difference =>
                    $"| {difference.Fact} | {Format(difference.Baseline)} | {Format(difference.Current)} |")
            ]);
        return lines;
    }

    private static string Format(string? value) => value ?? "(absent)";

    private static string FormatTimestamp(DateTimeOffset? value)
        => value is null ? "(unknown time)" : $"{value.Value.ToUniversalTime():yyyy-MM-dd HH:mm:ss 'UTC'}";
}
