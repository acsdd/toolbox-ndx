using System.Net;
using System.Net.Sockets;
using System.Text;
using NetDx.Discovery;
using Xunit;

namespace NetDx.Tests;

public sealed class ScanContinuityTests
{
    [Fact]
    public void Checkpoint_roundtrip_preserves_completed_hosts_for_a_resume()
    {
        var directory = Path.Combine(Path.GetTempPath(), "tbndx-checkpoint-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "scan.json");
        try
        {
            var host = new NetworkScanHost
            {
                IpAddress = "192.168.0.10",
                HostName = "nas-01",
                AddressesByNic = [new NetworkScanNic { Name = "eth0", Addresses = ["192.168.0.10"], EvidenceSource = "scan-target-only" }],
                MacAddress = "AA-BB-CC-DD-EE-FF",
                OpenPorts = [22, 443],
                FullPortScanComplete = false,
                HostedDomains = [],
                SnmpStatus = "NotAvailable",
                SnmpChecked = true,
                SnmpDetail = "not checked",
                SnmpInterfacesTruncated = false,
                DeviceType = "Unknown",
                Services = [new NetworkScanService(22, "tcp", "ssh", "2.0-OpenSSH", "banner")],
                DhcpHostName = null,
                DhcpLeaseState = null,
                DhcpLeaseExpiry = null
            };

            ScanCheckpointStore.Save(path, new ScanCheckpoint
            {
                Scope = "192.168.0.0/16",
                Stage = "host-discovery",
                TemplateName = "default",
                BudgetProfile = "conservative",
                UpdatedUtc = DateTimeOffset.UtcNow,
                Attempts = 42,
                Hosts = [host]
            });

            var loaded = ScanCheckpointStore.Load(path);

            Assert.NotNull(loaded);
            Assert.Equal("192.168.0.0/16", loaded!.Scope);
            Assert.Equal(42, loaded.Attempts);
            Assert.Single(loaded.Hosts);
            Assert.Equal("nas-01", loaded.Hosts[0].HostName);
            Assert.Equal("2.0-OpenSSH", loaded.Hosts[0].Services[0].Version);

            var matching = ScanCheckpointStore.CompletedHosts(loaded, "192.168.0.0/16", "host-discovery");
            Assert.Single(matching);
            Assert.Empty(ScanCheckpointStore.CompletedHosts(loaded, "10.0.0.0/8", "host-discovery"));
            Assert.Empty(ScanCheckpointStore.CompletedHosts(loaded, "192.168.0.0/16", "full-port-scan"));
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Discovery_writes_a_checkpoint_and_a_resume_skips_the_finished_hosts()
    {
        var directory = Path.Combine(Path.GetTempPath(), "tbndx-resume-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var checkpoint = Path.Combine(directory, "scan.json");
        try
        {
            var scanner = new NetworkRangeScanner();
            var template = NetworkScanTemplateStore.CreateDefault() with { HostDiscoveryPorts = [135], TlsInspectionPorts = [] };

            var first = await scanner.DiscoverAsync("127.0.0.0/29", template,
                options: new NetworkScanOptions { CheckpointPath = checkpoint });
            Assert.True(first.Attempts > 0);
            Assert.True(File.Exists(checkpoint));

            var resumed = await scanner.DiscoverAsync("127.0.0.0/29", template,
                options: new NetworkScanOptions { ResumePath = checkpoint });

            Assert.Equal(0, resumed.Attempts);
            Assert.Equal(first.Hosts.Count, resumed.Hosts.Count);
            Assert.Equal(first.Hosts.Select(host => host.IpAddress).Order(),
                resumed.Hosts.Select(host => host.IpAddress).Order());
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Scan_csv_export_contains_the_requested_inventory_fields()
    {
        var scan = new NetworkRangeScanResult
        {
            Scope = "192.168.0.0/24",
            Stage = "host-discovery",
            TemplateName = "default",
            BudgetProfile = "quick",
            Hosts = [new NetworkScanHost
            {
                IpAddress = "192.168.0.10",
                HostName = "nas-01",
                AddressesByNic = [new NetworkScanNic { Name = "eth0", Addresses = ["192.168.0.10"], MacAddress = "AA-BB-CC-DD-EE-FF", EvidenceSource = "SNMPv2/IF-MIB" }],
                MacAddress = "AA-BB-CC-DD-EE-FF",
                OpenPorts = [22, 443],
                FullPortScanComplete = false,
                HostedDomains = ["nas.example.test"],
                SnmpStatus = "SNMPv2",
                SnmpChecked = true,
                SnmpDetail = "SNMPv2c probed",
                SnmpInterfacesTruncated = false,
                DeviceType = "NAS",
                Services = [new NetworkScanService(22, "tcp", "ssh", "2.0-OpenSSH", "banner")],
                DhcpHostName = "nas-01",
                DhcpLeaseState = "Active",
                DhcpLeaseExpiry = "2026-11-21T10:00:00Z"
            }],
            Attempts = 10,
            MaximumAttempts = 50_000,
            Duration = TimeSpan.FromSeconds(1),
            IsPartial = false,
            StopReason = null,
            Warnings = []
        };

        var csv = ScanResultCsvExporter.Render(scan);
        var lines = csv.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

        Assert.StartsWith("\"ipAddress\"", lines[0], StringComparison.Ordinal);
        Assert.Contains("\"nas-01\"", csv, StringComparison.Ordinal);
        Assert.Contains("22/ssh:2.0-OpenSSH", csv, StringComparison.Ordinal);
        Assert.Contains("nas.example.test", csv, StringComparison.Ordinal);
        Assert.Contains("Active", csv, StringComparison.Ordinal);
    }

    [Fact]
    public void Lease_enrichment_attaches_dhcp_evidence_to_matching_hosts()
    {
        var host = new NetworkScanHost
        {
            IpAddress = "192.168.0.10",
            HostName = null,
            AddressesByNic = [],
            MacAddress = null,
            OpenPorts = [80],
            FullPortScanComplete = false,
            HostedDomains = [],
            SnmpStatus = "NotAvailable",
            SnmpChecked = false,
            SnmpDetail = "not checked",
            SnmpInterfacesTruncated = false,
            DeviceType = "Unknown",
            Services = [],
            DhcpHostName = null,
            DhcpLeaseState = null,
            DhcpLeaseExpiry = null
        };
        var lease = new InventoryObservation
        {
            Kind = ObservationKind.DhcpLease,
            Source = "dhcp",
            Confidence = 0.85,
            Attributes = new Dictionary<string, object?>
            {
                ["addresses"] = new[] { "192.168.0.10" },
                ["hostName"] = "leased-host",
                ["leaseState"] = "Active",
                ["leaseExpiryTime"] = "2026-11-21T10:00:00Z"
            }
        };

        var enriched = ScanLeaseEnrichment.Apply([host], [lease]);

        Assert.Single(enriched);
        Assert.Equal("leased-host", enriched[0].DhcpHostName);
        Assert.Equal("Active", enriched[0].DhcpLeaseState);
        Assert.Equal("2026-11-21T10:00:00Z", enriched[0].DhcpLeaseExpiry);
    }

    [Fact]
    public async Task Banner_probe_reads_the_ssh_version_from_a_local_listener()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            var stream = client.GetStream();
            var banner = Encoding.ASCII.GetBytes("SSH-2.0-OpenSSH_for_Windows_9.5" + (char)13 + (char)10);
            await stream.WriteAsync(banner);
            await stream.FlushAsync();
            await Task.Delay(200);
        });

        try
        {
            var service = await new ServiceBannerProbe(TimeSpan.FromSeconds(5))
                .InspectAsync("127.0.0.1", port, "ssh");

            Assert.Equal("ssh", service.Service);
            Assert.Equal("2.0-OpenSSH_for_Windows_9.5", service.Version);
        }
        finally
        {
            listener.Stop();
            await server;
        }
    }
}
