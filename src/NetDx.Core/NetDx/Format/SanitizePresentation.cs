using NetDx.Core.Model;
using NetDx.Core.Sanitize;

namespace NetDx.Core.Format;

/// <summary>Renders the support-bundle review preview shown by tbndx sanitize.</summary>
public static class SanitizePresentation
{
    public static IReadOnlyList<string> PreviewLines(SanitizeReport report)
    {
        var lines = new List<string> { $"Support bundle review: {Path.GetFileName(report.SourceFile)}" };

        if (report.Verdict == Verdict.Failed)
        {
            lines.Add(report.Summary ?? "The report could not be reviewed.");
            return lines;
        }

        var total = report.Categories.Sum(category => category.Occurrences);
        if (total == 0)
        {
            lines.Add("No identifying context found; the file can be shared as is.");
        }
        else
        {
            lines.Add($"{total} identifying occurrence(s) will be replaced:");
            foreach (var category in report.Categories)
            {
                var placeholders = string.Join(", ", category.Placeholders);
                var example = category.Examples.Count > 0 ? $" (example: {category.Examples[0]})" : string.Empty;
                lines.Add($"  {category.Name,-12}{category.Occurrences,4}  ->  {placeholders}{example}");
            }
        }

        lines.Add(report.Written
            ? $"Redacted copy: {report.OutputFile} (the original file was not modified)"
            : "No copy written. Use --out <file> to save a shareable redacted copy.");
        return lines;
    }
}
