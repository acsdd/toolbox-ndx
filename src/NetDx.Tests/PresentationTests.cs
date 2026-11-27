using NetDx.Core.Format;
using NetDx.Core.Model;
using NetDx.Core.Network;
using Xunit;

namespace NetDx.Tests;

public sealed class HttpPresentationTests
{
    private static HttpTimingResult Result(Func<HttpTimingResult, HttpTimingResult>? customize = null)
    {
        var result = new HttpTimingResult
        {
            Kind = "http", Target = "example.test", Verdict = Verdict.Ok, TimestampUtc = DateTimeOffset.UtcNow,
            Duration = TimeSpan.FromMilliseconds(80), Summary = "HTTP 200 OK in 80 ms", Findings = [],
            Data = new Dictionary<string, object?>(), Url = "https://example.test/", Method = "HEAD",
            DnsMs = 12.4, ConnectMs = 8.1, TlsMs = 45.2, ServerWaitMs = 14.3, TotalMs = 80,
            StatusCode = 200, ReasonPhrase = "OK", HttpVersion = "1.1"
        };
        return customize?.Invoke(result) ?? result;
    }

    [Fact]
    public void Successful_https_request_shows_every_phase_with_its_value()
    {
        var lines = TimingPresentation.HttpPhases(Result());

        Assert.Equal(5, lines.Count);
        Assert.Contains(lines, line => line.StartsWith("DNS") && line.Contains("12.4 ms"));
        Assert.Contains(lines, line => line.StartsWith("TCP connect") && line.Contains("8.1 ms"));
        Assert.Contains(lines, line => line.StartsWith("TLS") && line.Contains("45.2 ms") && line.Contains("handshake completed"));
        Assert.Contains(lines, line => line.StartsWith("Server wait") && line.Contains("status 200"));
        Assert.Contains(lines, line => line.StartsWith("Total") && line.Contains("80 ms"));
    }

    [Fact]
    public void Plain_http_url_explains_that_tls_does_not_apply()
    {
        var lines = TimingPresentation.HttpPhases(Result(result => result with { Url = "http://example.test/" }));

        var tls = Assert.Single(lines, line => line.StartsWith("TLS"));
        Assert.Contains("not applicable", tls);
        Assert.Contains("plain http", tls);
    }

    [Fact]
    public void Failed_handshake_identifies_the_tls_and_server_wait_phases_as_not_reached()
    {
        var lines = TimingPresentation.HttpPhases(Result(result => result with
        {
            Verdict = Verdict.Failed,
            TlsMs = 0,
            StatusCode = null,
            ServerWaitMs = 0
        }));

        var tls = Assert.Single(lines, line => line.StartsWith("TLS"));
        Assert.Contains("not reached", tls);
        Assert.Contains("handshake did not complete", tls);
        Assert.Contains(lines, line => line.StartsWith("Server wait") && line.Contains("not reached"));
        Assert.Contains(lines, line => line.StartsWith("TCP connect") && line.Contains("connected"));
    }

    [Fact]
    public void Failed_resolution_identifies_the_dns_phase_as_not_reached()
    {
        var lines = TimingPresentation.HttpPhases(Result(result => result with
        {
            Verdict = Verdict.Failed,
            DnsMs = 0,
            ConnectMs = 0,
            TlsMs = 0,
            StatusCode = null,
            ServerWaitMs = 0
        }));

        var dns = Assert.Single(lines, line => line.StartsWith("DNS"));
        Assert.Contains("not reached", dns);
        Assert.Contains(lines, line => line.StartsWith("TCP connect") && line.Contains("not reached"));
        Assert.DoesNotContain(lines, line => line.StartsWith("TCP connect") && line.Contains("0 ms"));
    }

    [Fact]
    public void Literal_address_skips_the_dns_phase_without_a_zero_value()
    {
        var lines = TimingPresentation.HttpPhases(Result(result => result with
        {
            Url = "http://127.0.0.1:8080/",
            DnsMs = 0
        }));

        Assert.Contains(lines, line => line.StartsWith("DNS") && line.Contains("literal address") && !line.Contains("0 ms"));
    }

    [Fact]
    public void Long_server_wait_is_named_with_its_duration()
    {
        var lines = TimingPresentation.HttpPhases(Result(result => result with
        {
            ServerWaitMs = 4000,
            TotalMs = 4060
        }));

        Assert.Contains(lines, line => line.StartsWith("Server wait") && line.Contains("4000 ms"));
    }

    [Fact]
    public void Certificate_dates_render_utc_with_local_time()
    {
        var zone = TimeZoneInfo.CreateCustomTimeZone("TEST", TimeSpan.FromHours(2), "Test", "Test");
        var rendered = TimingPresentation.UtcWithLocal(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero), zone);

        Assert.Matches(@"2026-06-15 12:00:00 UTC \(local 2026-06-15 14:00:00 \+02:00\)", rendered);
    }
}

public sealed class DiagnosisPresentationTests
{
    private static LayeredDiagnosisReport Report(params LayerTimelineEntry[] timeline)
    {
        return new LayeredDiagnosisReport
        {
            Kind = "diagnosis", Target = "https://api.test/", Verdict = Verdict.Ok, TimestampUtc = DateTimeOffset.UtcNow,
            Duration = TimeSpan.FromMilliseconds(100), Summary = "Diagnosis completed through HTTP for api.test.",
            Findings = [], Data = new Dictionary<string, object?>(), Url = "https://api.test/", Scope = "api.test",
            FirstFailingLayer = null, ResolvedAddress = "192.0.2.10", Timeline = timeline, SystemProxyUsed = false
        };
    }

    private static LayerTimelineEntry Entry(string layer, Verdict verdict, string detail) =>
        new() { Layer = layer, Verdict = verdict, Duration = TimeSpan.FromMilliseconds(5), Detail = detail };

    [Fact]
    public void Successful_diagnosis_has_no_lead_and_lists_every_layer()
    {
        var report = Report(
            Entry("interface", Verdict.Ok, "ok"),
            Entry("dns", Verdict.Ok, "resolved"),
            Entry("port", Verdict.Ok, "open"),
            Entry("tls", Verdict.Ok, "valid"),
            Entry("http", Verdict.Ok, "status 200"));

        Assert.Empty(DiagnosisPresentation.LeadLines(report));
        Assert.Equal(5, DiagnosisPresentation.TimelineLines(report).Count);
    }

    [Fact]
    public void Dns_failure_leads_with_the_dns_layer_and_marks_later_layers_skipped()
    {
        var report = Report(
            Entry("interface", Verdict.Ok, "2 unicast address(es) on operational adapters."),
            Entry("route", Verdict.Ok, "Ethernet: source 192.0.2.5, next hop 192.0.2.1."),
            Entry("dns", Verdict.Failed, "No A/AAAA address found for api.test."),
            Entry("port", Verdict.Skipped, "Skipped after failure at dns."),
            Entry("tls", Verdict.Skipped, "Skipped after failure at dns."),
            Entry("http", Verdict.Skipped, "Skipped after failure at dns."));
        report = report with { FirstFailingLayer = "dns", Verdict = Verdict.Failed };

        var lead = DiagnosisPresentation.LeadLines(report);
        Assert.Equal(2, lead.Count);
        Assert.Contains("dns", lead[0]);
        Assert.Contains("FAILED", lead[0]);
        Assert.Equal("  No A/AAAA address found for api.test.", lead[1]);

        var lines = DiagnosisPresentation.TimelineLines(report);
        Assert.Equal(3, lines.Count(line => line.Contains("SKIPPED", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("port", "TCP connect to 192.0.2.10:443 was filtered.")]
    [InlineData("tls", "TLS handshake to 192.0.2.10:443 failed: connection dropped.")]
    [InlineData("http", "The server returned status 503.")]
    public void Each_failure_layer_is_named_by_the_lead(string layer, string detail)
    {
        var report = Report(
            Entry("interface", Verdict.Ok, "ok"),
            Entry("dns", Verdict.Ok, "resolved"),
            Entry("port", Verdict.Ok, "open"),
            Entry("tls", Verdict.Ok, "valid"),
            Entry("http", Verdict.Ok, "status 200"));
        report = report with { FirstFailingLayer = layer };
        report = report with { Timeline = report.Timeline.Select(entry =>
            entry.Layer == layer ? new LayerTimelineEntry { Layer = layer, Verdict = Verdict.Failed, Duration = entry.Duration, Detail = detail } : entry).ToArray() };

        var lead = DiagnosisPresentation.LeadLines(report);
        Assert.Contains($"First failing layer: {layer}", lead[0]);
        Assert.Contains(detail, lead[1]);
    }
}

public sealed class EnvironmentPresentationTests
{
    [Fact]
    public void Unavailable_components_explain_their_consequence()
    {
        var lines = EnvironmentPresentation.ComponentLines(new Dictionary<string, string>
        {
            ["npcap"] = "not-installed",
            ["windivert-bundled"] = "not-installed",
            ["broker"] = "not-running"
        });

        Assert.All(lines, line => Assert.Contains("—", line));
        Assert.Contains(lines, line => line.StartsWith("Npcap (packet capture): not-installed") && line.Contains("passive diagnostics and checks still work"));
        Assert.Contains(lines, line => line.StartsWith("Toolbox broker: not-running") && line.Contains("standalone diagnostics still work"));
    }

    [Fact]
    public void Available_components_render_without_a_consequence_note()
    {
        var lines = EnvironmentPresentation.ComponentLines(new Dictionary<string, string>
        {
            ["npcap"] = "installed",
            ["custom-thing"] = "ready"
        });

        Assert.Contains(lines, line => line == "Npcap (packet capture): installed");
        Assert.Contains(lines, line => line == "custom-thing: ready");
    }

    private static NetworkAdapterInfo Adapter(string status, string[] gateways, string[] addresses) =>
        new("Ethernet", "Real Adapter", status, "AA-BB-CC-DD-EE-FF", 1_000_000_000, 1500, 1500,
            addresses.Select(address => new NetworkAddressInfo(address, 24, "family", false, true)).ToArray(),
            gateways, ["192.0.2.53"]);

    [Fact]
    public void Connected_adapter_with_gateway_is_an_active_candidate()
    {
        var note = EnvironmentPresentation.AdapterNote(Adapter("Up", ["192.0.2.1"], ["192.0.2.5"]));

        Assert.Contains("active candidate (gateway present)", note);
        Assert.DoesNotContain("IPv6-only", note);
    }

    [Fact]
    public void Up_adapter_without_gateway_is_marked_link_local_or_static()
    {
        var note = EnvironmentPresentation.AdapterNote(Adapter("Up", [], ["192.0.2.5"]));

        Assert.Contains("up without a gateway (link-local or static-only)", note);
    }

    [Fact]
    public void Disconnected_adapter_states_its_condition_without_inventing_a_speed()
    {
        var note = EnvironmentPresentation.AdapterNote(Adapter("Down", [], []));

        Assert.Contains("not operational (Down)", note);
    }

    [Fact]
    public void Ipv6_only_adapter_is_flagged()
    {
        var note = EnvironmentPresentation.AdapterNote(Adapter("Up", ["fe80::1"], ["fe80::5%12"]));

        Assert.Contains("IPv6-only addressing", note);
    }

    [Fact]
    public void Route_choice_sentence_names_interface_metric_and_next_hop()
    {
        var line = EnvironmentPresentation.RouteChoiceLine(new EffectiveRouteInfo
        {
            Destination = "192.0.2.10", SourceAddress = "192.0.2.5", DestinationPrefix = "0.0.0.0/0",
            InterfaceAlias = "Ethernet", InterfaceIndex = 12, NextHop = "192.0.2.1", RouteMetric = 25,
            AddressFamily = "IPv4"
        });

        Assert.Contains("Windows routes 192.0.2.10 (IPv4) through Ethernet (route metric 25), next hop 192.0.2.1, source address 192.0.2.5.", line);
    }

    [Fact]
    public void Route_without_next_hop_reports_on_link_and_without_metric_omits_the_phrase()
    {
        var line = EnvironmentPresentation.RouteChoiceLine(new EffectiveRouteInfo
        {
            Destination = "192.0.2.10", InterfaceAlias = "Loopback", NextHop = null
        });

        Assert.Contains("next hop on-link", line);
        Assert.DoesNotContain("route metric", line);
    }
}
