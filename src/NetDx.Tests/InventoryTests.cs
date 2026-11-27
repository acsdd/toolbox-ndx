using NetDx.Core.Model;
using NetDx.Discovery;
using Xunit;

namespace NetDx.Tests;

public sealed class InventoryTests
{
    [Fact]
    public void Tailscale_parser_resolves_owner_routes_and_addresses_defensively()
    {
        const string json = """
        {
          "BackendState":"Running",
          "User":{"42":{"LoginName":"operator@example.test","DisplayName":"Operator"}},
          "Self":{"HostName":"scanner","DNSName":"scanner.example.test.","OS":"windows","UserID":"42","TailscaleIPs":["100.64.0.10","fd7a:115c:a1e0::10"],"Online":true},
          "Peer":{
            "nodekey:a":{"HostName":"router-a","DNSName":"router-a.example.test.","OS":"linux","UserID":"42","TailscaleIPs":["100.64.0.11"],"Tags":["tag:subnet-router"],"Online":true,"Relay":"","PrimaryRoutes":["10.20.0.0/16"]},
            "nodekey:b":{"HostName":"router-b","DNSName":"router-b.example.test.","OS":"linux","UserID":"42","TailscaleIPs":["100.64.0.12"],"Online":false,"LastSeen":"2026-01-01T00:00:00Z","AllowedIPs":["10.20.4.0/24"]},
            "nodekey:bad":17
          }
        }
        """;

        var result = TailscaleInventorySource.ParseJson(json);

        Assert.Equal(3, result.Observations.Count);
        Assert.Contains(result.Warnings, warning => warning.Contains("non-object", StringComparison.OrdinalIgnoreCase));
        var router = result.Observations.Single(observation => Equals(observation.Attributes["hostName"], "router-a"));
        Assert.Equal("operator@example.test", router.Attributes["owner"]);
        Assert.Contains("10.20.0.0/16", (string[])router.Attributes["advertisedRoutes"]!);
        Assert.Contains("100.64.0.11", (string[])router.Attributes["addresses"]!);
    }

    [Fact]
    public void Non_object_tailscale_root_returns_actionable_partial_result()
    {
        var result = TailscaleInventorySource.ParseJson("[]");
        Assert.Empty(result.Observations);
        Assert.Contains(result.Warnings, warning => warning.Contains("root was not an object", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Missing_tailscale_peer_map_is_partial_not_a_parse_failure()
    {
        const string json = """
        {"BackendState":"Running","Self":{"HostName":"scanner","TailscaleIPs":["100.64.0.2"]}}
        """;
        var result = TailscaleInventorySource.ParseJson(json);
        Assert.Single(result.Observations);
        Assert.Contains(result.Warnings, warning => warning.Contains("no Peer object", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Correlator_joins_matching_ad_and_tailscale_identity_and_detects_overlapping_routes()
    {
        var observations = new InventoryObservation[]
        {
            new()
            {
                Kind = ObservationKind.TailscalePeer, Source = "tailscale", Confidence = 1,
                Attributes = new Dictionary<string, object?>
                {
                    ["hostName"] = "ws01", ["dnsName"] = "ws01.corp.example", ["os"] = "windows",
                    ["owner"] = "alice@example.test", ["addresses"] = new[] { "100.64.0.20" },
                    ["advertisedRoutes"] = Array.Empty<string>(), ["tags"] = new[] { "tag:dev" }
                }
            },
            new()
            {
                Kind = ObservationKind.AdComputer, Source = "active-directory", Confidence = 1,
                Attributes = new Dictionary<string, object?>
                {
                    ["dnsHostName"] = "ws01.corp.example", ["netbiosName"] = "WS01",
                    ["operatingSystem"] = "Windows 11 Enterprise", ["managedBy"] = "CN=Alice,OU=People,DC=corp,DC=example",
                    ["ouPath"] = "Workstations"
                }
            },
            MakeRoutePeer("router-a", "10.30.0.0/16"),
            MakeRoutePeer("router-b", "10.30.2.0/24")
        };

        var devices = new InventoryCorrelator().Correlate(observations);

        var workstation = Assert.Single(devices, device => device.Observations.Count == 2);
        Assert.Equal("ws01.corp.example", workstation.PrimaryName);
        Assert.Equal(DeviceClassification.Workstation, workstation.Classification);
        Assert.Contains(workstation.Identity, claim => claim.Type == "owner" && claim.Value == "alice@example.test");
        Assert.All(devices.Where(device => device.PrimaryName is "router-a" or "router-b"), device =>
            Assert.Contains(device.Findings, finding => finding.Code == "TAILSCALE_OVERLAPPING_SUBNET_ROUTES"));
    }

    [Fact]
    public void Duplicate_netbios_names_are_reported_without_merging_different_dns_names()
    {
        var observations = new[]
        {
            MakeAd("PC01", "pc01.site-a.example", "OU=SiteA,DC=example"),
            MakeAd("PC01", "pc01.site-b.example", "OU=SiteB,DC=example")
        };

        var devices = new InventoryCorrelator().Correlate(observations);

        Assert.Equal(2, devices.Count);
        Assert.All(devices, device => Assert.Contains(device.Findings, finding => finding.Code == "AD_DUPLICATE_NETBIOS_NAME"));
    }

    [Fact]
    public void Arp_parser_normalizes_mac_and_skips_invalid_or_loopback_entries()
    {
        const string json = """
        [
          {"IPAddress":"192.0.2.20","LinkLayerAddress":"aa:bb:cc:dd:ee:ff","InterfaceAlias":"Ethernet","State":"Reachable","AddressFamily":"IPv4"},
          {"IPAddress":"127.0.0.1","LinkLayerAddress":"00-11-22-33-44-55","State":"Permanent"},
          {"IPAddress":"not-an-ip","LinkLayerAddress":"00-11-22-33-44-55","State":"Stale"},
          {"IPAddress":"192.0.2.21","LinkLayerAddress":"incomplete","State":"Incomplete"},
          {"IPAddress":"224.0.0.251","LinkLayerAddress":"01-00-5E-00-00-FB","State":"Permanent"},
          {"IPAddress":"192.0.2.22","LinkLayerAddress":"00-00-00-00-00-00","State":"Unreachable"}
        ]
        """;

        var result = ArpNeighborInventorySource.ParseJson(json);

        var observation = Assert.Single(result.Observations);
        Assert.Equal(ObservationKind.ArpNeighbor, observation.Kind);
        Assert.Equal("AA-BB-CC-DD-EE-FF", observation.Attributes["mac"]);
        Assert.Equal("192.0.2.20", Assert.IsType<string[]>(observation.Attributes["addresses"])[0]);
        Assert.Empty(result.Warnings);
    }

    [Fact]
    public void Arp_observation_correlates_with_existing_ip_and_adds_mac_address()
    {
        var observations = new[]
        {
            new InventoryObservation
            {
                Kind = ObservationKind.AdComputer, Source = "active-directory", Confidence = 1,
                Attributes = new Dictionary<string, object?> { ["dnsHostName"] = "server.example.test", ["ipv4Address"] = "192.0.2.20" }
            },
            new InventoryObservation
            {
                Kind = ObservationKind.ArpNeighbor, Source = "arp-neighbor", Confidence = 0.75,
                Attributes = new Dictionary<string, object?> { ["addresses"] = new[] { "192.0.2.20" }, ["mac"] = "AA-BB-CC-DD-EE-FF" }
            }
        };

        var device = Assert.Single(new InventoryCorrelator().Correlate(observations));

        Assert.Equal("server.example.test", device.PrimaryName);
        Assert.Equal("AA-BB-CC-DD-EE-FF", Assert.Single(device.Addresses).Mac);
        Assert.Equal(2, device.Observations.Count);
    }

    [Fact]
    public void Dhcp_parser_imports_unicast_leases_and_keeps_client_identity()
    {
        const string json = """
        [
          {"IPAddress":"192.0.2.40","ClientId":"aa:bb:cc:dd:ee:ff","HostName":"printer-01.example.test.","AddressState":"Active","LeaseExpiryTime":"2026-11-20T10:00:00Z","ScopeId":"192.0.2.0"},
          {"IPAddress":"224.0.0.1","ClientId":"00-11-22-33-44-55","HostName":"multicast"},
          {"IPAddress":"not-an-ip","ClientId":"bad"},
          {"IPAddress":"2001:db8::40","ClientId":"00-11-22-33-44-66"}
        ]
        """;

        var result = DhcpLeaseInventorySource.ParseJson(json, "dhcp01.example.test");

        var observation = Assert.Single(result.Observations);
        Assert.Equal(ObservationKind.DhcpLease, observation.Kind);
        Assert.Equal("dhcp", observation.Source);
        Assert.Equal("192.0.2.40", Assert.IsType<string[]>(observation.Attributes["addresses"])[0]);
        Assert.Equal("printer-01.example.test", observation.Attributes["hostName"]);
        Assert.Equal("AA-BB-CC-DD-EE-FF", observation.Attributes["mac"]);
        Assert.Equal("aa:bb:cc:dd:ee:ff", observation.Attributes["clientId"]);
        Assert.Equal("dhcp01.example.test", observation.Attributes["dhcpServer"]);
        Assert.Empty(result.Warnings);
    }

    [Fact]
    public void Dhcp_source_requires_an_explicit_server_and_rejects_urls()
    {
        Assert.Throws<ArgumentException>(() => DhcpLeaseInventorySource.ValidateServer(""));
        Assert.Throws<ArgumentException>(() => DhcpLeaseInventorySource.ValidateServer("https://dhcp.example.test"));
        Assert.Equal("dhcp01.example.test", DhcpLeaseInventorySource.ValidateServer(" dhcp01.example.test "));
    }

    [Fact]
    public async Task Dhcp_inventory_requires_a_server_before_collecting()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => new InventoryService().CollectAsync("dhcp"));
    }

    [Fact]
    public void Csv_export_quotes_fields_and_prevents_formula_injection()
    {
        var document = new InventoryDocument
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            Sources = ["test"],
            SourceWarnings = [],
            Devices =
            [
                new InventoryDevice
                {
                    Id = "id-1", PrimaryName = "=SUM(A1:A2)", Classification = DeviceClassification.Unknown,
                    Confidence = 0.75, Observations = [],
                    Addresses = [new DeviceAddress { Address = "192.0.2.1", Family = "ipv4", Scope = "lan" }],
                    Identity = [new IdentityClaim { Type = "owner", Value = "Alice, \"Admin\"", Source = "test", Confidence = 1 }],
                    Findings = []
                }
            ]
        };

        var csv = InventoryCsvExporter.Render(document);

        Assert.Contains("'=SUM(A1:A2)", csv);
        Assert.Contains("\"Alice, \"\"Admin\"\"\"", csv);
        Assert.StartsWith("\"id\",\"name\",", csv);
    }

    private static InventoryObservation MakeAd(string netbiosName, string dnsHostName, string dn) => new()
    {
        Kind = ObservationKind.AdComputer,
        Source = "active-directory",
        Confidence = 1,
        Attributes = new Dictionary<string, object?>
        {
            ["netbiosName"] = netbiosName,
            ["dnsHostName"] = dnsHostName,
            ["distinguishedName"] = dn,
            ["ouPath"] = dn,
            ["operatingSystem"] = "Windows Server"
        }
    };

    private static InventoryObservation MakeRoutePeer(string host, string route) => new()
    {
        Kind = ObservationKind.TailscalePeer,
        Source = "tailscale",
        Confidence = 1,
        Attributes = new Dictionary<string, object?>
        {
            ["hostName"] = host,
            ["dnsName"] = host + ".example.test",
            ["addresses"] = new[] { "100.64.0." + (host == "router-a" ? "31" : "32") },
            ["advertisedRoutes"] = new[] { route }
        }
    };
}
