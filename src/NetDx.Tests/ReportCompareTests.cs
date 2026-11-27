using NetDx.Core.Compare;
using NetDx.Core.Format;
using NetDx.Core.Model;
using Xunit;

namespace NetDx.Tests;

public sealed class ReportCompareTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"tbndx-compare-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }

    private string Save(string fileName, string json)
    {
        Directory.CreateDirectory(_directory);
        var path = Path.Combine(_directory, fileName);
        File.WriteAllText(path, json);
        return path;
    }

    private static string ReportEnvelope(string schemaVersion, string resolvedAddress, string dnsDetail,
        string portDetail, string httpDetail, string httpStatus) => """
        {"schemaVersion":"__SCHEMA__","tool":{"name":"tbndx","version":"1.0.3"},"command":"report",
         "timestampUtc":"2026-11-27T18:56:02.5184576+00:00","verdict":"Ok","durationMs":1909,
         "result":{"diagnosis":{"url":"http://example.com/","scope":"example.com","resolvedAddress":"__RESOLVED__",
           "firstFailingLayer":null,"systemProxyUsed":true,
           "timeline":[
             {"layer":"interface","verdict":"Ok","duration":"PT0.074S","detail":"8 unicast address(es) on operational adapters."},
             {"layer":"dns","verdict":"Ok","duration":"PT0.439S","detail":"__DNSDETAIL__"},
             {"layer":"route","verdict":"Ok","duration":"PT0.6S","detail":"Ethernet: source 192.168.100.66, next hop 192.168.100.1, prefix 0.0.0.0/0."},
             {"layer":"port","verdict":"Ok","duration":"PT0.019S","detail":"__PORTDETAIL__"},
             {"layer":"tls","verdict":"Skipped","duration":"PT0S","detail":"Skipped for an HTTP URL."},
             {"layer":"http","verdict":"Ok","duration":"PT0.071S","detail":"__HTTPDETAIL__"}],
           "systemProxyUsed":true,"kind":"diagnosis","target":"http://example.com/","verdict":"Ok",
           "timestampUtc":"2026-11-27T18:56:03.2204879+00:00","duration":"PT1.207S",
           "summary":"Diagnosis completed through HTTP for example.com.","findings":[],"data":{}},
         "scope":"example.com","authorizationAcknowledged":true,"authorizedBy":"vrm","kind":"report",
         "target":"http://example.com/","verdict":"Ok","timestampUtc":"2026-11-27T18:56:02.5184576+00:00",
         "duration":"PT1.909S","summary":"Network report for example.com: Ok through layered diagnosis.",
         "findings":[],"data":{"adapterCount":66}},
         "findings":[],"capabilities":{"capture":"unavailable"},"redaction":{"applied":true,"rules":["header.authorization"]}}
        """
        .Replace("__SCHEMA__", schemaVersion)
        .Replace("__RESOLVED__", resolvedAddress)
        .Replace("__DNSDETAIL__", dnsDetail)
        .Replace("__PORTDETAIL__", portDetail)
        .Replace("__HTTPDETAIL__", httpDetail)
        .Replace("__HTTPSTATUS__", httpStatus);

    private static ReportCompareReport Compare(string baselinePath, string currentPath)
        => new ReportCompareService().Compare(baselinePath, currentPath);

    private const string HttpEnvelope = """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"http","timestampUtc":"__TIME__+00:00","durationMs":10,"verdict":"Ok","result":{"url":"https://example.test/","method":"HEAD","statusCode":200,"httpVersion":"1.1","resolvedAddress":"93.184.216.34","systemProxyUsed":false,"redirectLocation":null,"dnsMs":12.3,"connectMs":20.1,"tlsMs":33.4,"serverWaitMs":40.9,"totalMs":106.7,"certificateSubject":"CN=example.test","certificateIssuer":"CN=R3","certificateNotAfterUtc":"__NOTAFTER__+00:00","certificateValid":true,"certificateErrors":null,"findings":[]}}""";

    [Fact]
    public void Identical_reports_with_reordered_keys_produce_no_differences()
    {
        const string first = """{"schemaVersion":"1.0","command":"http","tool":{"name":"tbndx","version":"1.0.3"},"timestampUtc":"2026-11-27T18:00:00+00:00","durationMs":100,"verdict":"Ok","result":{"url":"https://example.test/","statusCode":200,"totalMs":50.5},"findings":[]}""";
        const string second = """{"result":{"totalMs":50.5,"statusCode":200,"url":"https://example.test/"},"verdict":"Ok","durationMs":100,"timestampUtc":"2026-11-27T19:00:00+00:00","tool":{"version":"1.0.3","name":"tbndx"},"command":"http","schemaVersion":"1.0"}""";
        var baseline = Save("baseline.json", first);
        var current = Save("current.json", second);

        var report = Compare(baseline, current);

        Assert.Equal(Verdict.Ok, report.Verdict);
        Assert.Empty(report.Differences);
        Assert.Equal("http", report.Command);
        Assert.Equal("1.0.3", report.BaselineToolVersion);
    }

    [Fact]
    public void Changed_resolver_is_visible_exactly_once()
    {
        var baseline = Save("baseline.json", ReportEnvelope("1.0", "104.20.23.154",
            "example.com resolved to 104.20.23.154 via Windows DNS Client (NRPT-aware).",
            "104.20.23.154:80 Open (15.97 ms).", "200; total 66.46 ms; system proxy used=True.", "200"));
        var current = Save("current.json", ReportEnvelope("1.0", "172.66.147.243",
            "example.com resolved to 172.66.147.243 via Windows DNS Client (NRPT-aware).",
            "172.66.147.243:80 Open (15.97 ms).", "200; total 71.02 ms; system proxy used=True.", "200"));

        var report = Compare(baseline, current);

        Assert.Equal(Verdict.Warning, report.Verdict);
        var addressDifference = Assert.Single(report.Differences, difference => difference.Fact == "resolved address");
        Assert.Equal("104.20.23.154", addressDifference.Baseline);
        Assert.Equal("172.66.147.243", addressDifference.Current);
        Assert.DoesNotContain(report.Differences, difference => difference.Fact.Contains("detail", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Http_status_changes_are_reported()
    {
        var baseline = Save("baseline.json", ReportEnvelope("1.0", "104.20.23.154",
            "example.com resolved to 104.20.23.154 via Windows DNS Client (NRPT-aware).",
            "104.20.23.154:80 Open (15.97 ms).", "200; total 66.46 ms; system proxy used=True.", "200"));
        var current = Save("current.json", ReportEnvelope("1.0", "104.20.23.154",
            "example.com resolved to 104.20.23.154 via Windows DNS Client (NRPT-aware).",
            "104.20.23.154:80 Open (15.97 ms).", "301; total 80.0 ms; system proxy used=True.", "301"));

        var report = Compare(baseline, current);

        var status = Assert.Single(report.Differences, difference => difference.Fact == "http status");
        Assert.Equal("200", status.Baseline);
        Assert.Equal("301", status.Current);
    }

    [Fact]
    public void Incompatible_schema_versions_get_a_readable_explanation()
    {
        var baseline = Save("baseline.json", ReportEnvelope("1.0", "104.20.23.154",
            "example.com resolved to 104.20.23.154 via Windows DNS Client (NRPT-aware).",
            "104.20.23.154:80 Open (15.97 ms).", "200; total 66.46 ms; system proxy used=True.", "200"));
        var current = Save("current.json", ReportEnvelope("2.0", "104.20.23.154",
            "example.com resolved to 104.20.23.154 via Windows DNS Client (NRPT-aware).",
            "104.20.23.154:80 Open (15.97 ms).", "200; total 66.46 ms; system proxy used=True.", "200"));

        var report = Compare(baseline, current);

        Assert.Equal(Verdict.Failed, report.Verdict);
        Assert.Empty(report.Differences);
        Assert.Contains("1.0", report.Summary);
        Assert.Contains("2.0", report.Summary);
        Assert.Contains("schema version", report.Summary);
    }

    [Fact]
    public void Different_commands_get_a_readable_explanation()
    {
        var baseline = Save("baseline.json", """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"report","timestampUtc":"2026-11-27T18:00:00+00:00","durationMs":10,"verdict":"Ok","result":{},"findings":[]}""");
        var current = Save("current.json", """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"http","timestampUtc":"2026-11-27T19:00:00+00:00","durationMs":10,"verdict":"Ok","result":{},"findings":[]}""");

        var report = Compare(baseline, current);

        Assert.Equal(Verdict.Failed, report.Verdict);
        Assert.Contains("'report'", report.Summary);
        Assert.Contains("'http'", report.Summary);
    }

    [Fact]
    public void Missing_file_and_malformed_json_get_readable_explanations()
    {
        var missing = Compare(Path.Combine(_directory, "nothing.json"), Path.Combine(_directory, "nothing2.json"));
        Assert.Equal(Verdict.Failed, missing.Verdict);
        Assert.Contains("Could not read", missing.Summary);

        var malformed = Compare(Save("bad.json", "{not json"), Save("good.json", """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"http","timestampUtc":"2026-11-27T18:00:00+00:00","durationMs":1,"verdict":"Ok","result":{},"findings":[]}"""));
        Assert.Equal(Verdict.Failed, malformed.Verdict);
        Assert.Contains("not valid JSON", malformed.Summary);
    }

    [Fact]
    public void Dns_report_facts_diff_resolver_response_code_and_answers()
    {
        const string baseline = """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"dns","timestampUtc":"2026-11-27T18:00:00+00:00","durationMs":10,"verdict":"Ok","result":{"resolver":"192.0.2.53","responseCode":"NoError","queryType":"A","cnameChain":["cdn.example.test"],"answerRecords":[{"name":"unit.test","type":"A","ttl":30,"decoded":{"address":"192.0.2.44"}}],"findings":[]}}""";
        const string current = """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"dns","timestampUtc":"2026-11-27T19:00:00+00:00","durationMs":10,"verdict":"Warning","result":{"resolver":"198.51.100.53","responseCode":"ServFail","queryType":"A","cnameChain":["cdn.example.test"],"answerRecords":[],"findings":[{"code":"DNS_SERVFAIL","severity":"Warning","message":"x"}]}}""";

        var report = Compare(Save("dns-baseline.json", baseline), Save("dns-current.json", current));

        Assert.Contains(report.Differences, difference => difference.Fact == "resolver" && difference.Baseline == "192.0.2.53" && difference.Current == "198.51.100.53");
        Assert.Contains(report.Differences, difference => difference.Fact == "response code" && difference.Current == "ServFail");
        Assert.Contains(report.Differences, difference => difference.Fact == "answer count" && difference.Baseline == "1" && difference.Current == "0");
        Assert.Contains(report.Differences, difference => difference.Fact == "findings" && (difference.Current ?? "").Contains("DNS_SERVFAIL"));
        Assert.DoesNotContain(report.Differences, difference => difference.Fact == "cname chain");
    }

    [Fact]
    public void Http_report_facts_diff_certificate_dates_but_stable_millisecond_rounding()
    {
        var baseline = Save("http-baseline.json", HttpEnvelope
            .Replace("__TIME__", "2026-11-27T18:00:00").Replace("__NOTAFTER__", "2027-01-01T00:00:00"));
        var current = Save("http-current.json", HttpEnvelope
            .Replace("__TIME__", "2026-11-27T19:00:00").Replace("__NOTAFTER__", "2027-02-01T00:00:00"));

        var report = Compare(baseline, current);

        Assert.Contains(report.Differences, difference => difference.Fact == "certificate valid until"
            && (difference.Baseline ?? "").StartsWith("2027-01-01") && (difference.Current ?? "").StartsWith("2027-02-01"));
        Assert.DoesNotContain(report.Differences, difference => difference.Fact == "total");
        Assert.DoesNotContain(report.Differences, difference => difference.Fact == "dns phase");
    }

    [Fact]
    public void Unknown_kinds_fall_back_to_order_insensitive_leaf_diff()
    {
        const string baseline = """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"adapters","timestampUtc":"2026-11-27T18:00:00+00:00","durationMs":50,"verdict":"Ok","result":{"adapters":[{"name":"Ethernet","status":"Up","macAddress":"08BFB81E53E2"},{"name":"Wi-Fi","status":"Down","macAddress":"00E04C239987"}]},"findings":[]}""";
        const string current = """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"adapters","timestampUtc":"2026-11-27T19:00:00+00:00","durationMs":55,"verdict":"Ok","result":{"adapters":[{"name":"Ethernet","status":"Up","macAddress":"0900FB81E53E2"},{"name":"Wi-Fi","status":"Down","macAddress":"00E04C239987"}]},"findings":[]}""";

        var report = Compare(Save("adapters-baseline.json", baseline), Save("adapters-current.json", current));

        var mac = Assert.Single(report.Differences);
        Assert.Equal("result.adapters[0].macAddress", mac.Fact);
        Assert.Equal("08BFB81E53E2", mac.Baseline);
        Assert.Equal("0900FB81E53E2", mac.Current);
    }

    [Fact]
    public void Non_tbndx_tool_gets_readable_explanation()
    {
        var baseline = Save("baseline.json", """{"schemaVersion":"1.0","tool":{"name":"other-tool","version":"9.9"},"command":"http","timestampUtc":"2026-11-27T18:00:00+00:00","durationMs":1,"verdict":"Ok","result":{},"findings":[]}""");
        var current = Save("current.json", """{"schemaVersion":"1.0","tool":{"name":"tbndx","version":"1.0.3"},"command":"http","timestampUtc":"2026-11-27T19:00:00+00:00","durationMs":1,"verdict":"Ok","result":{},"findings":[]}""");

        var report = Compare(baseline, current);

        Assert.Equal(Verdict.Failed, report.Verdict);
        Assert.Contains("other-tool", report.Summary);
    }

    [Fact]
    public void Presentation_renders_header_and_difference_lines()
    {
        var baseline = Save("baseline.json", ReportEnvelope("1.0", "104.20.23.154",
            "example.com resolved to 104.20.23.154 via Windows DNS Client (NRPT-aware).",
            "104.20.23.154:80 Open (15.97 ms).", "200; total 66.46 ms; system proxy used=True.", "200"));
        var current = Save("current.json", ReportEnvelope("1.0", "172.66.147.243",
            "example.com resolved to 172.66.147.243 via Windows DNS Client (NRPT-aware).",
            "172.66.147.243:80 Open (15.97 ms).", "200; total 71.02 ms; system proxy used=True.", "200"));

        var report = Compare(baseline, current);
        var header = ComparePresentation.HeaderLines(report);
        var differences = ComparePresentation.DifferenceLines(report);

        Assert.Contains(header, line => line.Contains("Command: report"));
        Assert.Contains(header, line => line.Contains("2026-11-27 18:56:02 UTC"));
        Assert.Contains(differences, line => line.Contains("resolved address") && line.Contains("104.20.23.154") && line.Contains("->") && line.Contains("172.66.147.243"));
        var markdown = ComparePresentation.MarkdownLines(report);
        Assert.Contains(markdown, line => line.StartsWith("| resolved address |"));
    }
}
