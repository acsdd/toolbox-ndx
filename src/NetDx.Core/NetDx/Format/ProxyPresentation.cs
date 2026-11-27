using NetDx.Core.Proxy;

namespace NetDx.Core.Format;

/// <summary>Renders the proxy inspection shown by tbndx proxy.</summary>
public static class ProxyPresentation
{
    public static IReadOnlyList<string> EffectiveLines(ProxyInspectionReport report)
    {
        var lines = new List<string> { $"Proxy settings — effective mode: {report.EffectiveMode}" };
        foreach (var source in report.Sources)
        {
            lines.Add($"{source.Source}: {source.Mode}");
            foreach (var detail in source.Details)
            {
                lines.Add($"  {detail}");
            }
        }

        lines.Add("No request was sent and no configuration script was downloaded or executed.");
        return lines;
    }
}
