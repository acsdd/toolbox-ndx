using NetDx.UI;
using Xunit;

namespace NetDx.Tests;

/// <summary>
/// Release gate for the workbench command forms: the argument vector every catalog entry
/// produces is compared against a literal fixture without running any active operation.
/// </summary>
public sealed class WorkbenchArgumentsTests
{
    private static IReadOnlyList<string> Build(string title, Action<Dictionary<string, string>>? values = null,
        Action<Dictionary<string, bool>>? toggles = null, bool json = false, bool acknowledged = false)
    {
        var tool = ToolCatalog.All.Single(item => item.Title == title);
        var valueMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var toggleMap = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        values?.Invoke(valueMap);
        toggles?.Invoke(toggleMap);
        return ArgumentBuilder.Build(tool, new WorkbenchFieldValues(valueMap, toggleMap), json, acknowledged);
    }

    [Fact]
    public void Doctor_and_adapters_produce_their_bare_command_vectors()
    {
        Assert.Equal(["doctor"], Build("Environment doctor"));
        Assert.Equal(["adapters"], Build("Adapter inventory"));
        Assert.Equal(["proxy"], Build("Proxy settings inspector"));
        Assert.Equal(["doctor", "--json"], Build("Environment doctor", json: true));
    }

    [Fact]
    public void Dns_query_matches_the_cli_fixture()
    {
        Assert.Equal(
            ["dns", "example.com", "--type", "AAAA", "--server", "9.9.9.9", "--timeout-ms", "3000"],
            Build("DNS query", values =>
            {
                values["name"] = "example.com";
                values["type"] = "AAAA";
                values["server"] = "9.9.9.9";
                values["timeout-ms"] = "3000";
            }));
        Assert.Equal(["dns", "example.test"], Build("DNS query", values => { values["name"] = " example.test "; }));
    }

    [Fact]
    public void Route_lookup_inserts_the_get_verb()
    {
        Assert.Equal(["route", "get", "192.168.1.10"],
            Build("Route lookup", values => { values["address"] = "192.168.1.10"; }));
    }

    [Fact]
    public void Http_timing_matches_the_cli_fixture()
    {
        Assert.Equal(
            ["http", "https://host.test/", "--method", "GET", "--timeout-ms", "10000"],
            Build("HTTP timing", values =>
            {
                values["url"] = "https://host.test/";
                values["method"] = "GET";
                values["timeout-ms"] = "10000";
            }));
    }

    [Fact]
    public void Tls_inspection_omits_empty_optional_values()
    {
        Assert.Equal(["tls", "host.test", "--port", "8443"],
            Build("TLS inspection", values => { values["host"] = "host.test"; values["port"] = "8443"; values["sni"] = "  "; }));
    }

    [Fact]
    public void Gated_tools_forward_the_acknowledgement_only_when_given()
    {
        const string withAck = "diagnose https://host.test/ --scope host.test --ack-authorized";
        var arguments = Build("Layered diagnosis",
            values => { values["url"] = "https://host.test/"; values["scope"] = "host.test"; }, acknowledged: true);
        Assert.Equal(withAck.Split(' '), arguments);
        Assert.DoesNotContain("--ack-authorized",
            Build("Layered diagnosis", values => { values["url"] = "https://host.test/"; values["scope"] = "host.test"; }));

        Assert.Equal(
            ["probe", "--target", "nas-01", "--scope", "nas-01", "--ports", "22,443", "--ack-authorized"],
            Build("Active host probe",
                values => { values["target"] = "nas-01"; values["scope"] = "nas-01"; values["ports"] = "22,443"; },
                acknowledged: true));

        Assert.Equal(
            ["report", "https://host.test/", "--scope", "host.test", "--out", "D:\\Temp\\report.md", "--ack-authorized"],
            Build("Live URL report",
                values => { values["url"] = "https://host.test/"; values["scope"] = "host.test"; values["out"] = "D:\\Temp\\report.md"; },
                acknowledged: true));
    }

    [Fact]
    public void Cidr_report_emits_toggles_and_flags_in_catalog_order()
    {
        Assert.Equal(
            ["report", "--scope", "192.168.0.0/24", "--template", "default", "--budget-profile", "quick",
             "--full-port-scan", "--hosts", "192.168.0.10,192.168.0.11", "--ack-authorized", "--json"],
            Build("Network CIDR report",
                values =>
                {
                    values["scope"] = "192.168.0.0/24";
                    values["template"] = "default";
                    values["budget-profile"] = "quick";
                    values["hosts"] = "192.168.0.10,192.168.0.11";
                },
                toggles => { toggles["full-port-scan"] = true; },
                json: true,
                acknowledged: true));
        Assert.DoesNotContain("--full-port-scan",
            Build("Network CIDR report", values => { values["scope"] = "192.168.0.0/24"; }, acknowledged: true));
    }

    [Fact]
    public void Templates_use_positional_files_and_names_like_the_cli()
    {
        Assert.Equal(["templates", "import", "C:\\Templates\\site.json"],
            Build("Scan templates", values => { values["action"] = "import"; values["file"] = "C:\\Templates\\site.json"; }));
        Assert.Equal(["templates", "export", "site", "--out", "D:\\Templates\\site.json"],
            Build("Scan templates",
                values => { values["action"] = "export"; values["name"] = "site"; values["out"] = "D:\\Templates\\site.json"; }));
        Assert.Equal(["templates", "list"], Build("Scan templates", values => { values["action"] = "list"; }));
        Assert.Equal(["inventory", "--source", "ad", "--domain", "corp.test"],
            Build("Passive inventory", values => { values["source"] = "ad"; values["domain"] = "corp.test"; }));
    }

    [Fact]
    public void Nagios_check_matches_the_cli_fixture()
    {
        Assert.Equal(
            ["check", "--type", "http", "--target", "https://host.test/", "--warning-ms", "1000", "--critical-ms", "2000"],
            Build("Nagios/Icinga check",
                values =>
                {
                    values["type"] = "http";
                    values["target"] = "https://host.test/";
                    values["warning-ms"] = "1000";
                    values["critical-ms"] = "2000";
                }));
    }

    [Fact]
    public void Report_compare_uses_two_positional_files()
    {
        Assert.Equal(["compare", "C:\\Reports\\before.json", "C:\\Reports\\after.json"],
            Build("Report compare", values =>
            {
                values["baseline"] = "C:\\Reports\\before.json";
                values["current"] = "C:\\Reports\\after.json";
            }));
    }

    [Fact]
    public void Sanitize_takes_a_positional_file_and_an_optional_out_flag()
    {
        Assert.Equal(["sanitize", "C:\\Reports\\run.json"],
            Build("Support bundle review", values => { values["file"] = "C:\\Reports\\run.json"; }));
        Assert.Equal(["sanitize", "C:\\Reports\\run.json", "--out", "C:\\Share\\run.json"],
            Build("Support bundle review",
                values => { values["file"] = "C:\\Reports\\run.json"; values["out"] = "C:\\Share\\run.json"; }));
    }

    [Fact]
    public void Json_flag_always_comes_last_after_the_acknowledgement()
    {
        var arguments = Build("Layered diagnosis",
            values => { values["url"] = "https://host.test/"; values["scope"] = "host.test"; },
            json: true, acknowledged: true);
        Assert.Equal("--ack-authorized", arguments[^2]);
        Assert.Equal("--json", arguments[^1]);
    }
}
