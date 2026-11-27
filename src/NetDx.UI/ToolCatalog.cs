using System.Collections.Generic;

namespace NetDx.UI;

public enum FieldKind { Text, Choice, Toggle, File }

public sealed record ToolParameter(
    string Name,
    string Label,
    string Help,
    FieldKind Kind = FieldKind.Text,
    bool Required = false,
    bool Positional = false,
    string? DefaultValue = null,
    IReadOnlyList<string>? Choices = null);

public sealed record ToolDefinition(
    string Title,
    string Command,
    string Summary,
    bool RequiresAuthorization,
    IReadOnlyList<ToolParameter> Parameters);

/// <summary>Every tool exposed by the tbndx command line, with the parameters the workbench renders.</summary>
public static class ToolCatalog
{
    public static IReadOnlyList<ToolDefinition> All { get; } =
    [
        new("Environment doctor", "doctor",
            "Runtime, driver and capability inspection.", false,
            []),
        new("Adapter inventory", "adapters",
            "Windows adapters, addresses, gateways, DNS and MACs.", false,
            []),
        new("DNS query", "dns",
            "Resolve a name through the Windows resolver or a chosen DNS server.", false,
            [
                new ToolParameter("name", "Name", "Hostname or domain to resolve.", FieldKind.Text, true, true),
                new ToolParameter("type", "Record type", "DNS record type to request.", FieldKind.Choice, false, false, "A",
                    ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV", "CAA"]),
                new ToolParameter("server", "Resolver IP", "Query this resolver directly instead of the system one.", FieldKind.Text),
                new ToolParameter("timeout-ms", "Timeout (ms)", "Query timeout in milliseconds (100-60000).", FieldKind.Text, false, false, "3000")
            ]),
        new("Route lookup", "route",
            "Show the effective Windows route, source address and next hop.", false,
            [
                new ToolParameter("address", "Destination IP", "Literal IPv4 or IPv6 address to route to.", FieldKind.Text, true, true)
            ]),
        new("HTTP timing", "http",
            "DNS preflight, connect, TLS, server wait and total timings.", false,
            [
                new ToolParameter("url", "URL", "Absolute http:// or https:// URL.", FieldKind.Text, true, true),
                new ToolParameter("method", "Method", "HTTP method used for the request.", FieldKind.Choice, false, false, "HEAD", ["HEAD", "GET"]),
                new ToolParameter("timeout-ms", "Timeout (ms)", "Overall timeout in milliseconds.", FieldKind.Text, false, false, "10000")
            ]),
        new("TLS inspection", "tls",
            "Protocol, cipher, ALPN and certificate identity without sending application data.", false,
            [
                new ToolParameter("host", "Host", "Host name to inspect.", FieldKind.Text, true, true),
                new ToolParameter("port", "Port", "TLS port.", FieldKind.Text, false, false, "443"),
                new ToolParameter("sni", "SNI override", "Send a different server name during the handshake.", FieldKind.Text),
                new ToolParameter("timeout-ms", "Timeout (ms)", "Handshake timeout in milliseconds.", FieldKind.Text, false, false, "10000")
            ]),
        new("Layered diagnosis", "diagnose",
            "Walk interface to DNS to route to port to TLS to HTTP and name the first failing layer.", true,
            [
                new ToolParameter("url", "URL", "Absolute http:// or https:// URL.", FieldKind.Text, true, true),
                new ToolParameter("scope", "Scope", "Must exactly match the URL host.", FieldKind.Text, true),
                new ToolParameter("timeout-ms", "Timeout (ms)", "Overall timeout in milliseconds.", FieldKind.Text, false, false, "10000")
            ]),
        new("Live URL report", "report",
            "Combine host and adapter context with layered diagnosis into a redacted report.", true,
            [
                new ToolParameter("url", "URL", "Absolute http:// or https:// URL.", FieldKind.Text, true, true),
                new ToolParameter("scope", "Scope", "Must exactly match the URL host.", FieldKind.Text, true),
                new ToolParameter("timeout-ms", "Timeout (ms)", "Overall timeout in milliseconds.", FieldKind.Text, false, false, "10000"),
                new ToolParameter("out", "Save report to", "Optional Markdown output path.", FieldKind.File)
            ]),
        new("Network CIDR report", "report",
            "Discover hosts in an explicit IPv4 range, or sweep selected hosts across all TCP ports.", true,
            [
                new ToolParameter("scope", "IPv4 CIDR scope", "Canonical network such as 192.168.0.0/16.", FieldKind.Text, true),
                new ToolParameter("template", "Template", "Scan template name from the user template folder.", FieldKind.Text, false, false, "default"),
                new ToolParameter("budget-profile", "Budget profile", "Bound on probes and wall-clock time.", FieldKind.Choice, false, false, "conservative",
                    ["quick", "conservative", "extended"]),
                new ToolParameter("full-port-scan", "Full TCP 1-65535 sweep", "Requires a selected host list.", FieldKind.Toggle),
                new ToolParameter("hosts", "Selected hosts", "Comma separated literal IPv4 addresses.", FieldKind.Text),
                new ToolParameter("hosts-file", "Selected host file", "File with one IPv4 address per line.", FieldKind.File),
                new ToolParameter("out", "Save report to", "Optional Markdown output path.", FieldKind.File)
            ]),
        new("Scan templates", "templates",
            "List, import or export user JSON scan templates.", false,
            [
                new ToolParameter("action", "Action", "Template operation.", FieldKind.Choice, true, true, "list", ["list", "import", "export"]),
                new ToolParameter("file", "Template file", "JSON file to import (after the action).", FieldKind.File, false, true),
                new ToolParameter("name", "Template name", "Template to export (after the action).", FieldKind.Text, false, true),
                new ToolParameter("out", "Export to", "Destination path for the exported template.", FieldKind.File)
            ]),
        new("Passive inventory", "inventory",
            "Tailscale peers, neighbour cache, DHCP leases and Active Directory records.", false,
            [
                new ToolParameter("source", "Source", "Inventory source to collect.", FieldKind.Choice, false, false, "all",
                    ["all", "tailscale", "ad", "arp", "dhcp"]),
                new ToolParameter("dhcp-server", "DHCP server", "Exactly one DHCPv4 server to query.", FieldKind.Text),
                new ToolParameter("domain", "AD domain", "Directory domain to inventory.", FieldKind.Text),
                new ToolParameter("dc", "Domain controller", "Optional reachable domain controller.", FieldKind.Text),
                new ToolParameter("credential-target", "Credential target", "Windows Credential Manager target name.", FieldKind.Text),
                new ToolParameter("csv", "CSV output", "Optional CSV export path.", FieldKind.File)
            ]),
        new("Active host probe", "probe",
            "Probe explicit ports on one explicit target inside an authorized scope.", true,
            [
                new ToolParameter("target", "Target", "Host or literal IP address to probe.", FieldKind.Text, true),
                new ToolParameter("scope", "Scope", "Exact host or CIDR that contains the target.", FieldKind.Text, true),
                new ToolParameter("ports", "Ports", "Comma separated port list (max 256).", FieldKind.Text, true)
            ]),
        new("Report compare", "compare",
            "Compare two saved tbndx JSON envelopes and show which facts changed.", false,
            [
                new ToolParameter("baseline", "Baseline report", "Path to the earlier envelope (--json output).", FieldKind.File, true, true),
                new ToolParameter("current", "Current report", "Path to the later envelope.", FieldKind.File, true, true)
            ]),
        new("Support bundle review", "sanitize",
            "Preview identifying context in a saved envelope and save a shareable redacted copy.", false,
            [
                new ToolParameter("file", "Report file", "Path to the saved envelope (--json output).", FieldKind.File, true, true),
                new ToolParameter("out", "Redacted copy", "Where to write the shareable copy; empty shows the preview only.", FieldKind.File)
            ]),
        new("Proxy settings inspector", "proxy",
            "Show the user's proxy mode, bypass rules and the source of each setting. Never fetches a script.", false,
            []),
        new("Nagios/Icinga check", "check",
            "Single-target plugin output with status, exit code and performance data.", false,
            [
                new ToolParameter("type", "Check type", "Check to run.", FieldKind.Choice, true, false, "tcp", ["tcp", "http", "dns", "tls"]),
                new ToolParameter("target", "Target", "Host, IP or URL for the check.", FieldKind.Text, true),
                new ToolParameter("port", "Port", "Port for TCP and TLS checks.", FieldKind.Text),
                new ToolParameter("dns-type", "DNS type", "Record type for DNS checks.", FieldKind.Choice, false, false, "A", ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV", "CAA"]),
                new ToolParameter("warning-ms", "Warning (ms)", "Warning threshold in milliseconds.", FieldKind.Text),
                new ToolParameter("critical-ms", "Critical (ms)", "Critical threshold in milliseconds.", FieldKind.Text)
            ])
    ];
}
