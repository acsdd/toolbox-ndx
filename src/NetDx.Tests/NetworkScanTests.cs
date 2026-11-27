using System.Net;
using NetDx.Core.Network;
using NetDx.Discovery;
using Xunit;

namespace NetDx.Tests;

public sealed class NetworkScanTests
{
    [Fact]
    public void Scope_requires_a_canonical_ipv4_network_address()
    {
        Assert.Equal("192.168.0.0/16", NetworkRangeScanner.NormalizeScope("192.168.0.0/16"));
        Assert.Throws<ArgumentException>(() => NetworkRangeScanner.NormalizeScope("192.168.12.10/16"));
        Assert.Throws<ArgumentException>(() => NetworkRangeScanner.NormalizeScope("2001:db8::/32"));
    }

    [Fact]
    public void All_scan_budget_profiles_are_available_and_bounded()
    {
        var quick = NetworkScanTemplateStore.ResolveBudget("quick");
        var conservative = NetworkScanTemplateStore.ResolveBudget("conservative");
        var extended = NetworkScanTemplateStore.ResolveBudget("extended");

        Assert.Equal(50_000, quick.MaximumAttempts);
        Assert.Equal(TimeSpan.FromMinutes(5), quick.MaximumDuration);
        Assert.Equal(1_000_000, conservative.MaximumAttempts);
        Assert.Equal(TimeSpan.FromMinutes(30), conservative.MaximumDuration);
        Assert.Equal(10_000_000, extended.MaximumAttempts);
        Assert.Equal(TimeSpan.FromHours(2), extended.MaximumDuration);
        Assert.Equal(65_536, extended.MaximumScopeAddresses);
        Assert.Equal(65_536, quick.MaximumScopeAddresses);
        Assert.Throws<ArgumentException>(() => NetworkScanTemplateStore.ResolveBudget("unbounded"));
    }

    [Fact]
    public async Task Scanner_rejects_oversized_scope_and_out_of_scope_hosts_before_network_io()
    {
        var scanner = new NetworkRangeScanner();
        var template = NetworkScanTemplateStore.CreateDefault();

        await Assert.ThrowsAsync<ArgumentException>(() => scanner.DiscoverAsync("192.168.0.0/15", template));
        await Assert.ThrowsAsync<ArgumentException>(() => scanner.ScanAllPortsAsync(
            "192.168.0.0/16", ["198.51.100.10"], template));
    }

    [Fact]
    public void Template_import_export_roundtrip_preserves_only_settings_and_credential_references()
    {
        var directory = Path.Combine(Path.GetTempPath(), "tbndx-template-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var source = Path.Combine(directory, "source.json");
        var storeDirectory = Path.Combine(directory, "user-templates");
        var exported = Path.Combine(directory, "exported.json");
        try
        {
            File.WriteAllText(source, """
            {
              "schemaVersion":1,
              "name":"lab",
              "budgetProfile":"extended",
              "hostDiscoveryPorts":[22,80,443,445],
              "tlsInspectionPorts":[443,8443],
              "snmpV2CredentialTarget":"Toolbox-NetDx:SNMPv2:lab",
              "snmpV3AuthCredentialTarget":"Toolbox-NetDx:SNMPv3:auth:lab",
              "snmpV3PrivacyCredentialTarget":"Toolbox-NetDx:SNMPv3:privacy:lab"
            }
            """);

            var store = new NetworkScanTemplateStore(storeDirectory);
            var imported = store.Import(source);
            store.Export("lab", exported);

            Assert.Equal("lab", imported.Name);
            Assert.Equal(new[] { "default", "lab" }, store.ListNames());
            Assert.Contains("Toolbox-NetDx:SNMPv2:lab", File.ReadAllText(exported));
            Assert.DoesNotContain("community-secret", File.ReadAllText(exported));
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Iis_binding_parser_reports_local_hostnames_from_configured_bindings()
    {
        const string json = """
        [
          {"protocol":"https","bindingInformation":"*:443:app.example.test"},
          {"protocol":"http","bindingInformation":"10.0.0.1:80:portal.example.test"}
        ]
        """;

        var result = LocalWebBindingInventorySource.ParseJson(json);

        Assert.Equal(2, result.Bindings.Count);
        Assert.Contains(result.Bindings, binding => binding.Protocol == "https" && binding.Port == 443 && binding.HostName == "app.example.test");
        Assert.Contains(result.Bindings, binding => binding.BindingIp == "10.0.0.1" && binding.HostName == "portal.example.test");
    }

    [Fact]
    public void Service_fingerprint_maps_observed_ports_without_claiming_versions()
    {
        var services = ServiceFingerprint.Identify([22, 80, 443, 44444]);

        Assert.Equal(4, services.Count);
        Assert.Contains(services, service => service.Port == 22 && service.Service == "ssh");
        Assert.Contains(services, service => service.Port == 443 && service.Service == "https");
        Assert.Contains(services, service => service.Port == 44444 && service.Service == "unknown");
        Assert.All(services, service => Assert.Null(service.Version));
        Assert.All(services, service => Assert.False(string.IsNullOrWhiteSpace(service.Evidence)));
        Assert.Empty(ServiceFingerprint.Identify([]));
    }

    [Fact]
    public void Adapter_classification_separates_operational_interfaces_from_filter_pseudo_adapters()
    {
        var operational = new NetworkAdapterInfo("Ethernet", "Realtek", "Up", "AA", 1000, 1500, 1500,
            [new NetworkAddressInfo("192.168.1.10", 24, "ipv4", false, true)], ["192.168.1.1"], ["192.168.1.1"]);
        var filter = new NetworkAdapterInfo("Ethernet-WFP Native MAC Layer LightWeight Filter-0000",
            "WFP filter", "Up", string.Empty, 0, null, null, [], [], []);

        Assert.True(operational.IsOperational);
        Assert.False(operational.IsFilterAdapter);
        Assert.False(filter.IsOperational);
        Assert.True(filter.IsFilterAdapter);
    }

    [Fact]
    public async Task Host_discovery_reports_progress_for_each_completed_host()
    {
        var scanner = new NetworkRangeScanner();
        var template = NetworkScanTemplateStore.CreateDefault() with
        {
            HostDiscoveryPorts = [135],
            TlsInspectionPorts = []
        };
        var events = new List<NetworkScanProgress>();

        var result = await scanner.DiscoverAsync("127.0.0.0/30", template,
            progress: new Progress<NetworkScanProgress>(events.Add));

        Assert.Equal("host-discovery", result.Stage);
        Assert.True(result.Attempts > 0);
        Assert.All(events, item => Assert.Equal("host-discovery", item.Stage));
        Assert.All(events, item => Assert.True(item.IsHostComplete));
    }
}
