using NetDx.Core.Format;
using NetDx.Core.Model;
using NetDx.Core.Sanitize;
using Xunit;

namespace NetDx.Tests;

/// <summary>
/// Support-bundle review: the preview must name every identifying category before export,
/// the written copy must replace every occurrence, and the source file must survive intact.
/// </summary>
public sealed class SanitizeTests : IDisposable
{
    private const string EnvelopeJson = """
        {
          "schemaVersion": "1.0",
          "tool": { "name": "tbndx", "version": "1.1.0" },
          "command": "doctor",
          "timestampUtc": "2026-11-27T18:00:00.0000000Z",
          "verdict": "ok",
          "result": {
            "summary": "Environment inspection completed by jdoe on WORKSTATION-42.",
            "notes": [
              "Report written to C:\\Temp\\tbndx\\doctor.md",
              "Logs collected under D:\\logs\\runtime and copied by jdoe"
            ],
            "runtime": { "framework": ".NET 10", "machine": "WORKSTATION-42" }
          }
        }
        """;

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tbndx-sanitize-" + Guid.NewGuid().ToString("N"));

    public SanitizeTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        try { Directory.Delete(_directory, true); }
        catch (IOException) { }
    }

    private string Save(string fileName, string json)
    {
        var path = Path.Combine(_directory, fileName);
        File.WriteAllText(path, json);
        return path;
    }

    private static SanitizeOptions Options => new() { UserName = "jdoe", HostName = "WORKSTATION-42" };

    [Fact]
    public void Preview_lists_every_identifying_category_with_document_order_placeholders()
    {
        var report = new SanitizeService().Sanitize(Save("envelope.json", EnvelopeJson), null, Options);

        Assert.Equal(Verdict.Ok, report.Verdict);
        Assert.False(report.Written);
        Assert.Equal(3, report.Categories.Count);

        var username = report.Categories.Single(category => category.Name == "username");
        Assert.Equal(2, username.Occurrences);
        Assert.Equal(["[username]"], username.Placeholders);
        Assert.Equal(["jdoe"], username.Examples);

        var hostname = report.Categories.Single(category => category.Name == "hostname");
        Assert.Equal(2, hostname.Occurrences);
        Assert.Equal(["[hostname]"], hostname.Placeholders);

        var paths = report.Categories.Single(category => category.Name == "local path");
        Assert.Equal(2, paths.Occurrences);
        Assert.Equal(["[path1]", "[path2]"], paths.Placeholders);
        Assert.Equal(@"C:\Temp\tbndx\doctor.md", paths.Examples[0]);
        Assert.Equal(@"D:\logs\runtime", paths.Examples[1]);
    }

    [Fact]
    public void Redacted_copy_replaces_every_occurrence_and_keeps_the_source_intact()
    {
        var source = Save("envelope.json", EnvelopeJson);
        var before = File.ReadAllText(source);
        var output = Path.Combine(_directory, "shareable.json");

        var report = new SanitizeService().Sanitize(source, output, Options);

        Assert.Equal(Verdict.Ok, report.Verdict);
        Assert.True(report.Written);
        var redacted = File.ReadAllText(output);
        Assert.Contains("[username]", redacted);
        Assert.Contains("[hostname]", redacted);
        Assert.Contains("[path1]", redacted);
        Assert.Contains("[path2]", redacted);
        Assert.DoesNotContain("jdoe", redacted);
        Assert.DoesNotContain("WORKSTATION-42", redacted);
        Assert.DoesNotContain("Temp", redacted);
        Assert.DoesNotContain("logs", redacted);
        Assert.Equal(before, File.ReadAllText(source));
    }

    [Fact]
    public void Writing_over_the_source_file_is_refused()
    {
        var source = Save("envelope.json", EnvelopeJson);

        var report = new SanitizeService().Sanitize(source, source, Options);

        Assert.Equal(Verdict.Failed, report.Verdict);
        Assert.Contains("different file", report.Summary);
        Assert.False(report.Written);
    }

    [Fact]
    public void Missing_malformed_and_non_envelope_inputs_explain_themselves()
    {
        var service = new SanitizeService();

        Assert.Equal(Verdict.Failed, service.Sanitize(Path.Combine(_directory, "absent.json"), null, Options).Verdict);
        Assert.Contains("Could not read", service.Sanitize(Path.Combine(_directory, "absent.json"), null, Options).Summary);

        var malformed = service.Sanitize(Save("malformed.json", "{ \"tool\": "), null, Options);
        Assert.Equal(Verdict.Failed, malformed.Verdict);
        Assert.Contains("is not valid JSON", malformed.Summary);

        var nonEnvelope = service.Sanitize(Save("plain.json", "{ \"anything\": 1 }"), null, Options);
        Assert.Equal(Verdict.Failed, nonEnvelope.Verdict);
        Assert.Contains("does not look like a tbndx envelope", nonEnvelope.Summary);
    }

    [Fact]
    public void Preview_lines_show_placeholders_and_the_untouched_source_note()
    {
        var output = Path.Combine(_directory, "shareable.json");
        var report = new SanitizeService().Sanitize(Save("envelope.json", EnvelopeJson), output, Options);

        var lines = SanitizePresentation.PreviewLines(report);
        var text = string.Join('\n', lines);

        Assert.Contains("Support bundle review: envelope.json", text);
        Assert.Contains("->  [username] (example: jdoe)", text);
        Assert.Contains("->  [path1], [path2]", text);
        Assert.Contains($"Redacted copy: {output} (the original file was not modified)", text);
    }
}
