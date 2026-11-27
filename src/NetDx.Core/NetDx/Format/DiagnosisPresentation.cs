using NetDx.Core.Network;

namespace NetDx.Core.Format;

/// <summary>Renders layered diagnosis output so the first failing layer leads the report.</summary>
public static class DiagnosisPresentation
{
    /// <summary>The lead lines naming the first failing layer and its concrete error, or none on success.</summary>
    public static IReadOnlyList<string> LeadLines(LayeredDiagnosisReport report)
    {
        if (report.FirstFailingLayer is null) return [];
        var entry = report.Timeline.FirstOrDefault(line => line.Layer == report.FirstFailingLayer);
        var verdict = entry is null ? "unknown" : entry.Verdict.ToString().ToUpperInvariant();
        return entry is null
            ? [$"First failing layer: {report.FirstFailingLayer} ({verdict})"]
            : [$"First failing layer: {report.FirstFailingLayer} ({verdict})", $"  {entry.Detail}"];
    }

    /// <summary>Timeline rows in reading order, aligned; completed and skipped layers stay visible.</summary>
    public static IReadOnlyList<string> TimelineLines(LayeredDiagnosisReport report)
    {
        return report.Timeline.Select(entry =>
            $"{entry.Verdict.ToString().ToUpperInvariant(),-13} {entry.Layer,-10} {entry.Duration.TotalMilliseconds,8:0.##} ms  {entry.Detail ?? string.Empty}").ToArray();
    }
}
