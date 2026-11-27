using System.Net.NetworkInformation;
using NetDx.Core.Model;

namespace NetDx.Discovery;

public sealed class InventoryService
{
    private readonly TailscaleInventorySource _tailscale;
    private readonly ArpNeighborInventorySource _neighbors;
    private readonly DhcpLeaseInventorySource _dhcp;
    private readonly InventoryCorrelator _correlator;

    public InventoryService(TailscaleInventorySource? tailscale = null, InventoryCorrelator? correlator = null,
        ArpNeighborInventorySource? neighbors = null, DhcpLeaseInventorySource? dhcp = null)
    {
        _tailscale = tailscale ?? new TailscaleInventorySource();
        _neighbors = neighbors ?? new ArpNeighborInventorySource();
        _dhcp = dhcp ?? new DhcpLeaseInventorySource();
        _correlator = correlator ?? new InventoryCorrelator();
    }

    public async Task<InventoryReport> CollectAsync(string source = "all", string? domain = null,
        string? credentialTarget = null, string? domainController = null, string? dhcpServer = null,
        CancellationToken cancellationToken = default)
    {
        var started = DateTimeOffset.UtcNow;
        var requested = source.Trim().ToLowerInvariant();
        if (requested is not ("all" or "tailscale" or "ad" or "arp" or "dhcp"))
            throw new ArgumentException("Inventory source must be one of: all, tailscale, ad, arp, dhcp.", nameof(source));
        if (requested == "dhcp" && string.IsNullOrWhiteSpace(dhcpServer))
            throw new ArgumentException("--dhcp-server is required when --source dhcp is selected.", nameof(dhcpServer));
        if (requested is not ("dhcp" or "all") && !string.IsNullOrWhiteSpace(dhcpServer))
            throw new ArgumentException("--dhcp-server may be used only with --source dhcp or --source all.", nameof(dhcpServer));

        var sourceResults = new List<InventorySourceResult>();
        if (requested is "all" or "tailscale")
            sourceResults.Add(await _tailscale.CollectAsync(cancellationToken).ConfigureAwait(false));

        if (requested is "all" or "ad")
        {
            var ad = new ActiveDirectoryInventorySource(domain, credentialTarget, domainController: domainController);
            sourceResults.Add(await ad.CollectAsync(cancellationToken).ConfigureAwait(false));
        }

        if (requested is "all" or "arp")
            sourceResults.Add(await _neighbors.CollectAsync(cancellationToken).ConfigureAwait(false));

        if (requested == "dhcp" || (requested == "all" && !string.IsNullOrWhiteSpace(dhcpServer)))
            sourceResults.Add(await _dhcp.CollectAsync(dhcpServer!, cancellationToken).ConfigureAwait(false));

        sourceResults.Add(new InventorySourceResult
        {
            Source = "local-host",
            Observations = [CreateLocalHostObservation()],
            Warnings = []
        });

        var allObservations = sourceResults.SelectMany(result => result.Observations).ToArray();
        var devices = _correlator.Correlate(allObservations);
        var warnings = sourceResults.SelectMany(result => result.Warnings).ToArray();
        var findings = warnings.Select((warning, index) => new DiagnosticFinding
        {
            Code = "INVENTORY_SOURCE_PARTIAL",
            Severity = Severity.Warning,
            Message = warning,
            Evidence = new Dictionary<string, object?> { ["index"] = index }
        }).ToArray();
        var duration = DateTimeOffset.UtcNow - started;

        var sourceNames = sourceResults.Select(result => result.Source).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var summary = $"Inventory: {devices.Count} device(s) from {sourceNames.Length} source(s); {warnings.Length} warning(s).";
        return new InventoryReport
        {
            Verdict = warnings.Length > 0 ? Verdict.Warning : Verdict.Ok,
            Findings = findings,
            Duration = duration,
            Summary = summary,
            Document = new InventoryDocument
            {
                Devices = devices,
                GeneratedAtUtc = DateTimeOffset.UtcNow,
                Sources = sourceNames,
                SourceWarnings = warnings
            }
        };
    }

    private static InventoryObservation CreateLocalHostObservation()
    {
        var addresses = NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
            .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
            .Select(unicast => unicast.Address)
            .Where(address => !System.Net.IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal)
            .Select(address => address.ToString())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return new InventoryObservation
        {
            Kind = ObservationKind.LocalHost,
            Source = "local-host",
            Confidence = 1.0,
            Attributes = new Dictionary<string, object?>
            {
                ["hostName"] = Environment.MachineName,
                ["os"] = Environment.OSVersion.VersionString,
                ["addresses"] = addresses
            }
        };
    }
}
