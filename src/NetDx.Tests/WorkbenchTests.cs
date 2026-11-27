using NetDx.UI;
using Xunit;

namespace NetDx.Tests;

public sealed class WorkbenchTests
{
    [Fact]
    public void Tool_catalog_covers_every_command_and_marks_active_tools()
    {
        var tools = ToolCatalog.All;

        Assert.NotEmpty(tools);
        Assert.All(tools, tool => Assert.False(string.IsNullOrWhiteSpace(tool.Command)));
        Assert.All(tools, tool => Assert.False(string.IsNullOrWhiteSpace(tool.Title)));

        var commands = tools.Select(tool => tool.Command).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        foreach (var expected in new[] { "doctor", "dns", "adapters", "route", "http", "tls", "diagnose", "report", "templates", "inventory", "probe", "check", "compare", "sanitize", "proxy" })
            Assert.Contains(expected, commands);

        Assert.Contains(tools, tool => tool.RequiresAuthorization && tool.Command == "probe");
        Assert.Contains(tools, tool => tool.RequiresAuthorization && tool.Command == "diagnose");
        Assert.Contains(tools, tool => tool.RequiresAuthorization && tool.Command == "report");
        var cidrTool = tools.Single(tool => tool.Title == "Network CIDR report");
        Assert.True(cidrTool.RequiresAuthorization);
        Assert.Contains(cidrTool.Parameters, parameter => parameter.Name == "scope" && parameter.Required);
        Assert.Contains(cidrTool.Parameters, parameter => parameter.Name == "full-port-scan" && parameter.Kind == FieldKind.Toggle);
        var profile = cidrTool.Parameters.Single(parameter => parameter.Name == "budget-profile");
        Assert.Equal(new[] { "quick", "conservative", "extended" }, profile.Choices);
    }

    [Fact]
    public void Cli_locator_resolves_a_command_line_that_actually_starts()
    {
        var located = CliLocator.Locate();

        Assert.NotNull(located);
        Assert.False(string.IsNullOrWhiteSpace(located!.Value.FileName));
    }

    [Fact]
    public void Report_parser_reads_discovered_hosts_from_the_cli_envelope()
    {
        const string json = """
        {"result":{"scan":{"hosts":[
          {"ipAddress":"192.168.0.10","hostName":"nas-01","openPorts":[22,443],"deviceType":"Nas","snmpStatus":"SNMPv2"},
          {"ipAddress":"192.168.0.11","hostName":null,"openPorts":[],"deviceType":"Unknown","snmpStatus":"NotAvailable"}
        ]}}}
        """;

        var hosts = ScanReportParser.ParseHosts(json);

        Assert.Equal(2, hosts.Count);
        Assert.Equal("192.168.0.10", hosts[0].IpAddress);
        Assert.Equal("nas-01", hosts[0].HostName);
        Assert.Equal(new[] { 22, 443 }, hosts[0].OpenPorts);
        Assert.Equal("Nas", hosts[0].DeviceType);
        Assert.Null(hosts[1].HostName);
        Assert.Empty(ScanReportParser.ParseHosts("not json"));
        Assert.Empty(ScanReportParser.ParseHosts(string.Empty));
    }
}
