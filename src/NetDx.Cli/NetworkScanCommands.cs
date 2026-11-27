using NetDx.Core.Model;
using NetDx.Discovery;

namespace NetDx.Cli;

internal static partial class Program
{
    private static int RunTemplates(CliArguments options)
    {
        if (options.Positionals.Count == 0)
            throw new ArgumentException("Usage: tbndx templates list | import <file.json> | export <name> --out <file.json>");

        var store = new NetworkScanTemplateStore();
        var action = options.Positionals[0].ToLowerInvariant();
        var started = DateTimeOffset.UtcNow;
        string summary;
        IReadOnlyList<string> names;
        string? filePath = null;

        switch (action)
        {
            case "list" when options.Positionals.Count == 1:
                names = store.ListNames();
                summary = names.Count + " template(s) available.";
                break;
            case "import" when options.Positionals.Count == 2:
            {
                var template = store.Import(options.Positionals[1]);
                names = [template.Name];
                summary = "Imported scan template '" + template.Name + "'.";
                filePath = Path.Combine(store.DirectoryPath, template.Name + ".json");
                break;
            }
            case "export" when options.Positionals.Count == 2:
            {
                var destination = options.GetValue("out") ?? throw new ArgumentException("--out is required for template export.");
                filePath = store.Export(options.Positionals[1], destination);
                names = [options.Positionals[1]];
                summary = "Exported scan template '" + options.Positionals[1] + "'.";
                break;
            }
            default:
                throw new ArgumentException("Usage: tbndx templates list | import <file.json> | export <name> --out <file.json>");
        }

        var duration = DateTimeOffset.UtcNow - started;
        var result = new TemplateCommandReport
        {
            Kind = "templates", Target = store.DirectoryPath, Verdict = Verdict.Ok,
            TimestampUtc = started, Duration = duration, Summary = summary, Findings = [],
            Data = new Dictionary<string, object?>(), Directory = store.DirectoryPath, TemplateNames = names, FilePath = filePath
        };
        if (options.Json) WriteJson(CreateEnvelope("templates", result, result.Verdict, result.Findings, started, duration));
        else
        {
            Console.Out.WriteLine(summary);
            Console.Out.WriteLine("Template folder: " + store.DirectoryPath);
            foreach (var name in names) Console.Out.WriteLine("  " + name);
            if (filePath is not null) Console.Out.WriteLine("File: " + Path.GetFullPath(filePath));
        }
        return ExitCodes.Ok;
    }

    private sealed record TemplateCommandReport : DiagnosticResult
    {
        public required string Directory { get; init; }
        public required IReadOnlyList<string> TemplateNames { get; init; }
        public string? FilePath { get; init; }
    }
}
