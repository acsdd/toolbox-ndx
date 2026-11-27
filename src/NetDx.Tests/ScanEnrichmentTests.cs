using System.Net;
using System.Net.Sockets;
using System.Text;
using NetDx.Discovery;
using Xunit;

namespace NetDx.Tests;

public sealed class ScanEnrichmentTests
{
    [Fact]
    public async Task Full_port_stage_resume_skips_hosts_that_already_finished()
    {
        var directory = Path.Combine(Path.GetTempPath(), "tbndx-fullport-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var checkpoint = Path.Combine(directory, "scan.json");
        try
        {
            var scanner = new NetworkRangeScanner(new StubProbe());
            var template = NetworkScanTemplateStore.CreateDefault();

            var first = await scanner.ScanAllPortsAsync("127.0.0.0/30", ["127.0.0.1"], template,
                options: new NetworkScanOptions { CheckpointPath = checkpoint });

            Assert.True(first.Attempts > 0);
            Assert.True(File.Exists(checkpoint));
            var saved = ScanCheckpointStore.Load(checkpoint);
            Assert.NotNull(saved);
            Assert.Equal("full-port-scan", saved!.Stage);
            Assert.Contains(saved.Hosts, host => host.IpAddress == "127.0.0.1");
            Assert.Contains("127.0.0.1", saved.ProbedAddresses);

            var resumed = await scanner.ScanAllPortsAsync("127.0.0.0/30", ["127.0.0.1"], template,
                options: new NetworkScanOptions { ResumePath = checkpoint });

            Assert.Equal(0, resumed.Attempts);
            Assert.Single(resumed.Hosts);
            Assert.Equal(first.Hosts[0].OpenPorts, resumed.Hosts[0].OpenPorts);
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Web_probe_reads_the_server_header_of_a_local_http_listener()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            var stream = client.GetStream();
            var buffer = new byte[1024];
            var read = await stream.ReadAsync(buffer);
            var request = Encoding.ASCII.GetString(buffer, 0, read);
            Assert.StartsWith("HEAD", request, StringComparison.Ordinal);
            var response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK" + (char)13 + (char)10
                + "Server: TestServer/1.2.3" + (char)13 + (char)10
                + "Content-Length: 0" + (char)13 + (char)10 + (char)13 + (char)10);
            await stream.WriteAsync(response);
            await stream.FlushAsync();
            await Task.Delay(200);
        });

        try
        {
            var service = await new WebServerProbe(TimeSpan.FromSeconds(5)).InspectAsync("127.0.0.1", port, secure: false);

            Assert.Equal("http", service.Service);
            Assert.Equal("TestServer/1.2.3", service.Version);
        }
        finally
        {
            listener.Stop();
            await server;
        }
    }

    [Fact]
    public void Directory_enrichment_matches_hosts_by_address_and_by_name()
    {
        var byAddress = new NetworkScanHost
        {
            IpAddress = "192.168.0.20",
            HostName = null,
            AddressesByNic = [],
            MacAddress = null,
            OpenPorts = [],
            FullPortScanComplete = false,
            HostedDomains = [],
            SnmpStatus = "NotAvailable",
            SnmpChecked = false,
            SnmpDetail = "not checked",
            SnmpInterfacesTruncated = false,
            DeviceType = "Unknown",
            Services = []
        };
        var byName = withHostName(byAddress, "app01.corp.example");

        var computer = new InventoryObservation
        {
            Kind = ObservationKind.AdComputer,
            Source = "active-directory",
            Confidence = 1.0,
            Attributes = new Dictionary<string, object?>
            {
                ["ipv4Address"] = "192.168.0.20",
                ["dnsHostName"] = "app01.corp.example",
                ["netbiosName"] = "APP01",
                ["operatingSystem"] = "Windows Server 2022",
                ["ouPath"] = "OU=Servers,DC=corp,DC=example"
            }
        };

        var enriched = ScanDirectoryEnrichment.Apply([byAddress, byName], [computer]);

        Assert.Equal("Windows Server 2022", enriched[0].AdOperatingSystem);
        Assert.Equal("OU=Servers,DC=corp,DC=example", enriched[0].AdOuPath);
        Assert.Equal("app01.corp.example", enriched[0].AdHostName);
        Assert.Equal("APP01", enriched[1].AdNetbiosName);
    }

    private static NetworkScanHost withHostName(NetworkScanHost source, string hostName) => source with { HostName = hostName };

    /// <summary>Answers every port instantly so the sweep logic can be tested without 65,535 sockets.</summary>
    private sealed class StubProbe : NetDx.Core.Probe.EndpointProbe
    {
        public override Task<NetDx.Core.Probe.TcpProbeResult> ProbeTcpAsync(string target, int port, TimeSpan timeout,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new NetDx.Core.Probe.TcpProbeResult
            {
                Target = target,
                Address = target,
                Port = port,
                State = NetDx.Core.Probe.TcpProbeState.Refused,
                DurationMs = 0.01
            });
    }
}
