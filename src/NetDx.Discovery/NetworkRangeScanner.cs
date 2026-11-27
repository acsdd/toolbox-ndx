using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetDx.Core.Network;
using NetDx.Core.Probe;

namespace NetDx.Discovery;

public sealed record NetworkScanNic
{
    public required string Name { get; init; }
    public required IReadOnlyList<string> Addresses { get; init; }
    public string? MacAddress { get; init; }
    public required string EvidenceSource { get; init; }
}

public sealed record NetworkScanHost
{
    public required string IpAddress { get; init; }
    public string? HostName { get; init; }
    public required IReadOnlyList<NetworkScanNic> AddressesByNic { get; init; }
    public string? MacAddress { get; init; }
    public required IReadOnlyList<int> OpenPorts { get; init; }
    public required bool FullPortScanComplete { get; init; }
    public required IReadOnlyList<string> HostedDomains { get; init; }
    public required string SnmpStatus { get; init; }
    public required bool SnmpChecked { get; init; }
    public required string SnmpDetail { get; init; }
    public required bool SnmpInterfacesTruncated { get; init; }
    public string? SystemDescription { get; init; }
    public required string DeviceType { get; init; }
    public IReadOnlyList<NetworkScanService> Services { get; init; } = [];
    public string? DhcpHostName { get; init; }
    public string? DhcpLeaseState { get; init; }
    public string? DhcpLeaseExpiry { get; init; }
    public string? AdHostName { get; init; }
    public string? AdNetbiosName { get; init; }
    public string? AdOperatingSystem { get; init; }
    public string? AdOuPath { get; init; }
    public string? AdManagedBy { get; init; }
}

public sealed record NetworkScanService(int Port, string Protocol, string Service, string? Version, string Evidence);

public sealed record NetworkRangeScanResult
{
    public required string Scope { get; init; }
    public required string Stage { get; init; }
    public required string TemplateName { get; init; }
    public required string BudgetProfile { get; init; }
    public required IReadOnlyList<NetworkScanHost> Hosts { get; init; }
    public required long Attempts { get; init; }
    public required long MaximumAttempts { get; init; }
    public required TimeSpan Duration { get; init; }
    public required bool IsPartial { get; init; }
    public required string? StopReason { get; init; }
    public required IReadOnlyList<string> Warnings { get; init; }
}

public sealed record NetworkScanProgress(
    string Stage,
    long CompletedTargets,
    long TotalTargets,
    long Attempts,
    string? HostIpAddress,
    NetworkScanHost? Host,
    bool IsHostComplete,
    int ScannedPorts = 0,
    int TotalPorts = 0,
    IReadOnlyList<int>? OpenPorts = null);

/// <summary>Optional scan behaviour such as checkpointing and resuming.</summary>
public sealed record NetworkScanOptions
{
    /// <summary>File that receives the completed hosts while the stage runs.</summary>
    public string? CheckpointPath { get; init; }

    /// <summary>Checkpoint whose completed hosts are skipped and merged into the result.</summary>
    public string? ResumePath { get; init; }
}

/// <summary>Explicit-scope IPv4 network discovery with bounded connect-based probes.</summary>
public sealed class NetworkRangeScanner
{
    private readonly EndpointProbe _probe;
    private readonly ArpNeighborInventorySource _neighbors;
    private readonly TlsInspectionService _tls;
    private readonly ServiceBannerProbe _banners;
    private readonly WebServerProbe _webServers;

    public NetworkRangeScanner(EndpointProbe? probe = null, ArpNeighborInventorySource? neighbors = null, TlsInspectionService? tls = null,
        ServiceBannerProbe? banners = null, WebServerProbe? webServers = null)
    {
        _probe = probe ?? new EndpointProbe();
        _neighbors = neighbors ?? new ArpNeighborInventorySource();
        _tls = tls ?? new TlsInspectionService();
        _banners = banners ?? new ServiceBannerProbe();
        _webServers = webServers ?? new WebServerProbe();
    }

    public static string NormalizeScope(string scope)
    {
        var range = Ipv4Range.Parse(scope);
        var maximum = NetworkScanTemplateStore.ResolveBudget("conservative").MaximumScopeAddresses;
        if (range.AddressCount > maximum) throw new ArgumentException($"Scope contains {range.AddressCount:N0} addresses; the supported maximum is {maximum:N0}.", nameof(scope));
        return range.Cidr;
    }

    public async Task<NetworkRangeScanResult> DiscoverAsync(string scope, NetworkScanTemplate template,
        CancellationToken cancellationToken = default, IProgress<NetworkScanProgress>? progress = null,
        NetworkScanOptions? options = null)
    {
        var range = Ipv4Range.Parse(scope);
        var budget = NetworkScanTemplateStore.ResolveBudget(template.BudgetProfile);
        if (range.AddressCount > budget.MaximumScopeAddresses)
            throw new ArgumentException($"Scope contains {range.AddressCount:N0} addresses; profile '{template.BudgetProfile}' permits at most {budget.MaximumScopeAddresses:N0}.", nameof(scope));

        var started = DateTimeOffset.UtcNow;
        var stopwatch = Stopwatch.StartNew();
        var attempts = 0L;
        var completedTargets = 0L;
        var budgetReached = 0;
        var hosts = new ConcurrentBag<(IPAddress Address, string? HostName, int[] OpenPorts, IReadOnlyList<string> Domains, SnmpAvailabilityResult? Snmp, IReadOnlyList<NetworkScanService> Services)>();
        var resumeCheckpoint = options?.ResumePath is null ? null : ScanCheckpointStore.Load(options.ResumePath);
        var resumed = ScanCheckpointStore.CompletedHosts(resumeCheckpoint, range.Cidr, "host-discovery");
        var resumedByAddress = resumed.ToDictionary(host => host.IpAddress, StringComparer.OrdinalIgnoreCase);
        var alreadyProbed = new HashSet<string>(
            ScanCheckpointStore.ProbedAddresses(resumeCheckpoint, range.Cidr, "host-discovery"), StringComparer.OrdinalIgnoreCase);
        var checkpointHosts = new ConcurrentBag<NetworkScanHost>(resumed);
        var probedAddresses = new ConcurrentBag<string>(alreadyProbed);
        var snmpProbe = new SnmpAvailabilityProbe(template.SnmpV2CredentialTarget, template.SnmpV3AuthCredentialTarget, template.SnmpV3PrivacyCredentialTarget);
        using var budgetCts = new CancellationTokenSource();
        using var timeoutCts = new CancellationTokenSource(budget.MaximumDuration);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, budgetCts.Token, timeoutCts.Token);

        bool TakeAttempt()
        {
            while (true)
            {
                var current = Interlocked.Read(ref attempts);
                if (current >= budget.MaximumAttempts)
                {
                    Interlocked.Exchange(ref budgetReached, 1);
                    budgetCts.Cancel();
                    return false;
                }
                if (Interlocked.CompareExchange(ref attempts, current + 1, current) == current) return true;
            }
        }

        try
        {
            var allTargets = range.EnumerateHosts().ToArray();
            var totalTargets = allTargets.LongLength;
            await Parallel.ForEachAsync(allTargets, new ParallelOptions
            {
                MaxDegreeOfParallelism = budget.MaximumConcurrency,
                CancellationToken = linked.Token
            }, async (address, token) =>
            {
                if (alreadyProbed.Contains(address.ToString()))
                {
                    Interlocked.Increment(ref completedTargets);
                    return;
                }
                var openPorts = new List<int>();
                var responsive = false;
                if (TakeAttempt())
                {
                    try
                    {
                        using var ping = new Ping();
                        var reply = await ping.SendPingAsync(address, (int)budget.DiscoveryTimeout.TotalMilliseconds).ConfigureAwait(false);
                        responsive = reply.Status == IPStatus.Success;
                    }
                    catch (Exception ex) when (ex is PingException or SocketException or InvalidOperationException) { }
                }

                foreach (var port in template.HostDiscoveryPorts)
                {
                    token.ThrowIfCancellationRequested();
                    if (!TakeAttempt()) break;
                    var result = await _probe.ProbeTcpAsync(address.ToString(), port, budget.DiscoveryTimeout, token).ConfigureAwait(false);
                    if (result.State == TcpProbeState.Open)
                    {
                        openPorts.Add(port);
                        responsive = true;
                    }
                    else if (result.State == TcpProbeState.Refused)
                    {
                        responsive = true;
                    }
                }

                probedAddresses.Add(address.ToString());
                if (!responsive) return;
                var hostName = TakeAttempt() ? await ResolveHostNameAsync(address, token).ConfigureAwait(false) : null;
                var orderedOpenPorts = openPorts.Distinct().Order().ToArray();
                IReadOnlyList<string> domains = [];
                SnmpAvailabilityResult? snmp = null;
                IReadOnlyList<NetworkScanService> services = [];
                try
                {
                    domains = await GetCertificateDomainsAsync(address, hostName, orderedOpenPorts, template.TlsInspectionPorts, token, TakeAttempt).ConfigureAwait(false);
                    snmp = await snmpProbe.DetectAsync(address, TimeSpan.FromMilliseconds(750), TakeAttempt, token).ConfigureAwait(false);
                    services = await DescribeServicesAsync(address.ToString(), orderedOpenPorts, TakeAttempt, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
                hosts.Add((address, hostName, orderedOpenPorts, domains, snmp, services));
                var completed = Interlocked.Increment(ref completedTargets);
                var completedHost = ToHost(address, hostName, orderedOpenPorts, neighborByAddress: new Dictionary<string, InventoryObservation>(), snmp, domains);
                checkpointHosts.Add(completedHost);
                WriteCheckpoint(options?.CheckpointPath, range.Cidr, "host-discovery", template, checkpointHosts,
                    probedAddresses, Interlocked.Read(ref attempts));
                progress?.Report(new NetworkScanProgress("host-discovery", completed, totalTargets, Interlocked.Read(ref attempts),
                    address.ToString(), completedHost, true));
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }

        cancellationToken.ThrowIfCancellationRequested();
        var neighborResult = await _neighbors.CollectAsync(cancellationToken).ConfigureAwait(false);
        var neighborByAddress = neighborResult.Observations
            .SelectMany(observation => observation.Attributes.TryGetValue("addresses", out var value) && value is IEnumerable<string> addresses
                ? addresses.Select(address => (Address: address, Observation: observation))
                : [])
            .GroupBy(entry => entry.Address, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First().Observation, StringComparer.OrdinalIgnoreCase);

        var devices = MergeHosts(hosts.OrderBy(host => host.Address.ToString(), StringComparer.OrdinalIgnoreCase)
            .Select(host => ToHost(host.Address, host.HostName, host.OpenPorts, neighborByAddress, host.Snmp, host.Domains, services: host.Services))
            .Concat(resumed).ToArray());
        var timedOut = timeoutCts.IsCancellationRequested;
        var stoppedByBudget = Volatile.Read(ref budgetReached) != 0;
        var warnings = new List<string>(neighborResult.Warnings);
        if (devices.Any(device => device.SnmpInterfacesTruncated)) warnings.Add("One or more SNMPv2 interface address tables were capped at 32 rows.");
        if (timedOut) warnings.Add($"Host discovery stopped at the {budget.MaximumDuration.TotalMinutes:0}-minute time budget.");
        if (stoppedByBudget) warnings.Add($"Host discovery reached the {budget.MaximumAttempts:N0}-probe attempt budget.");

        return new NetworkRangeScanResult
        {
            Scope = range.Cidr,
            Stage = "host-discovery",
            TemplateName = template.Name,
            BudgetProfile = template.BudgetProfile,
            Hosts = devices,
            Attempts = Interlocked.Read(ref attempts),
            MaximumAttempts = budget.MaximumAttempts,
            Duration = stopwatch.Elapsed,
            IsPartial = timedOut || stoppedByBudget || neighborResult.Warnings.Count > 0,
            StopReason = timedOut ? "time-budget" : stoppedByBudget ? "attempt-budget" : null,
            Warnings = warnings
        };
    }

    public async Task<NetworkRangeScanResult> ScanAllPortsAsync(string scope, IReadOnlyList<string> selectedHosts,
        NetworkScanTemplate template, CancellationToken cancellationToken = default, IProgress<NetworkScanProgress>? progress = null,
        NetworkScanOptions? options = null)
    {
        var range = Ipv4Range.Parse(scope);
        var scanBudget = NetworkScanTemplateStore.ResolveBudget(template.BudgetProfile);
        if (range.AddressCount > scanBudget.MaximumScopeAddresses)
            throw new ArgumentException($"Scope contains {range.AddressCount:N0} addresses; profile '{template.BudgetProfile}' permits at most {scanBudget.MaximumScopeAddresses:N0}.", nameof(scope));
        if (selectedHosts.Count == 0) throw new ArgumentException("Select at least one discovered IPv4 host for the full-port stage.", nameof(selectedHosts));
        var targets = selectedHosts.Select(text =>
        {
            if (!IPAddress.TryParse(text, out var address) || address.AddressFamily != AddressFamily.InterNetwork || !range.Contains(address))
                throw new ArgumentException($"Selected host '{text}' is not a literal IPv4 address within --scope.", nameof(selectedHosts));
            return address;
        }).Distinct().ToArray();
        var budget = NetworkScanTemplateStore.ResolveBudget(template.BudgetProfile);
        var started = DateTimeOffset.UtcNow;
        var stopwatch = Stopwatch.StartNew();
        var attempts = 0L;
        var completedTargets = 0L;
        var budgetReached = 0;
        var openPorts = new ConcurrentDictionary<string, ConcurrentBag<int>>(StringComparer.OrdinalIgnoreCase);
        var completedPortScans = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var snmpByAddress = new ConcurrentDictionary<string, SnmpAvailabilityResult>(StringComparer.OrdinalIgnoreCase);
        var hostNames = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var domainsByAddress = new ConcurrentDictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        var servicesByAddress = new ConcurrentDictionary<string, IReadOnlyList<NetworkScanService>>(StringComparer.OrdinalIgnoreCase);
        var resumeCheckpoint = options?.ResumePath is null ? null : ScanCheckpointStore.Load(options.ResumePath);
        var resumedHosts = ScanCheckpointStore.CompletedHosts(resumeCheckpoint, range.Cidr, "full-port-scan");
        var resumedByAddress = resumedHosts.ToDictionary(host => host.IpAddress, StringComparer.OrdinalIgnoreCase);
        var checkpointHosts = new ConcurrentBag<NetworkScanHost>(resumedHosts);
        var snmpProbe = new SnmpAvailabilityProbe(template.SnmpV2CredentialTarget, template.SnmpV3AuthCredentialTarget, template.SnmpV3PrivacyCredentialTarget);
        using var budgetCts = new CancellationTokenSource();
        using var timeoutCts = new CancellationTokenSource(budget.MaximumDuration);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, budgetCts.Token, timeoutCts.Token);

        bool TakeAttempt()
        {
            while (true)
            {
                var current = Interlocked.Read(ref attempts);
                if (current >= budget.MaximumAttempts)
                {
                    Interlocked.Exchange(ref budgetReached, 1);
                    budgetCts.Cancel();
                    return false;
                }
                if (Interlocked.CompareExchange(ref attempts, current + 1, current) == current) return true;
            }
        }

        try
        {
            var totalTargets = targets.LongLength;
            await Parallel.ForEachAsync(targets, new ParallelOptions
            {
                MaxDegreeOfParallelism = budget.MaximumConcurrency,
                CancellationToken = linked.Token
            }, async (address, token) =>
            {
                if (resumedByAddress.ContainsKey(address.ToString()))
                {
                    Interlocked.Increment(ref completedTargets);
                    return;
                }
                var portScanComplete = true;
                var budgetExhausted = 0;
                var slowConfirmed = new ConcurrentDictionary<int, byte>();
                var filteredPorts = new ConcurrentBag<int>();
                var scannedPorts = 0;
                var totalPorts = 65535;
                var openForHost = new ConcurrentBag<int>();

                void ReportPortProgress(int scanned)
                {
                    progress?.Report(new NetworkScanProgress("full-port-scan", completedTargets, totalTargets,
                        Interlocked.Read(ref attempts), address.ToString(), null, false,
                        scanned, totalPorts, openForHost.Distinct().Order().ToArray()));
                }

                int CountScanned()
                {
                    var scanned = Interlocked.Increment(ref scannedPorts);
                    if (scanned % ProgressIntervalPorts == 0) ReportPortProgress(scanned);
                    return scanned;
                }

                // The prioritized ports are probed first so the common services are known
                // quickly; the rest of the range continues afterwards in the background.
                await SweepPortsAsync(address, PortPriority.Top100, budget, TakeAttempt, token,
                    CountScanned, port => filteredPorts.Add(port),
                    port => { openForHost.Add(port); openPorts.GetOrAdd(address.ToString(), _ => new ConcurrentBag<int>()).Add(port); },
                    () => Volatile.Read(ref budgetExhausted) != 0).ConfigureAwait(false);

                await SweepPortsAsync(address, PortPriority.Remaining(), budget, TakeAttempt, token,
                    CountScanned, port => filteredPorts.Add(port),
                    port => { openForHost.Add(port); openPorts.GetOrAdd(address.ToString(), _ => new ConcurrentBag<int>()).Add(port); },
                    () => Volatile.Read(ref budgetExhausted) != 0).ConfigureAwait(false);

                // A host that filters thousands of ports is filtered as a whole; only a small
                // filtered set is worth a slower confirmation retry.
                if (filteredPorts.Count is > 0 and <= MaximumConfirmationPorts && Volatile.Read(ref budgetExhausted) == 0)
                {
                    var slowTimeout = TimeSpan.FromMilliseconds(Math.Min(2000, budget.PortTimeout.TotalMilliseconds * 4));
                    await Parallel.ForEachAsync(filteredPorts, new ParallelOptions
                    {
                        MaxDegreeOfParallelism = Math.Min(8, budget.PortConcurrency),
                        CancellationToken = token
                    }, async (port, portToken) =>
                    {
                        portToken.ThrowIfCancellationRequested();
                        if (!TakeAttempt()) { Interlocked.Exchange(ref budgetExhausted, 1); return; }
                        var result = await _probe.ProbeTcpAsync(address.ToString(), port, slowTimeout, portToken).ConfigureAwait(false);
                        if (result.State == TcpProbeState.Open)
                        {
                            slowConfirmed[port] = 1;
                            openPorts.GetOrAdd(address.ToString(), _ => new ConcurrentBag<int>()).Add(port);
                        }
                    }).ConfigureAwait(false);
                }

                if (Volatile.Read(ref budgetExhausted) != 0) portScanComplete = false;
                if (!portScanComplete) return;
                completedPortScans[address.ToString()] = 1;
                var discoveredPorts = openPorts.TryGetValue(address.ToString(), out var open) ? open.Distinct().Order().ToArray() : [];
                var hostName = await ResolveHostNameAsync(address, token).ConfigureAwait(false);
                if (hostName is not null) hostNames[address.ToString()] = hostName;
                var domains = await GetCertificateDomainsAsync(address, hostName, discoveredPorts, template.TlsInspectionPorts, token, TakeAttempt).ConfigureAwait(false);
                domainsByAddress[address.ToString()] = domains;
                var snmp = await snmpProbe.DetectAsync(address, TimeSpan.FromMilliseconds(750), TakeAttempt, token).ConfigureAwait(false);
                snmpByAddress[address.ToString()] = snmp;
                servicesByAddress[address.ToString()] = await DescribeServicesAsync(address.ToString(), discoveredPorts, TakeAttempt, token, slowConfirmed.Keys.ToArray()).ConfigureAwait(false);
                var completed = Interlocked.Increment(ref completedTargets);
                var completedHost = ToHost(address, hostName, discoveredPorts, new Dictionary<string, InventoryObservation>(), snmp, domains, true,
                    servicesByAddress.GetValueOrDefault(address.ToString()));
                checkpointHosts.Add(completedHost);
                WriteCheckpoint(options?.CheckpointPath, range.Cidr, "full-port-scan", template, checkpointHosts,
                    checkpointHosts.Select(host => host.IpAddress).ToArray(), Interlocked.Read(ref attempts));
                progress?.Report(new NetworkScanProgress("full-port-scan", completed, totalTargets, Interlocked.Read(ref attempts),
                    address.ToString(), completedHost, true, scannedPorts, totalPorts, discoveredPorts));
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }

        cancellationToken.ThrowIfCancellationRequested();
        var neighborResult = await _neighbors.CollectAsync(cancellationToken).ConfigureAwait(false);
        var neighborByAddress = neighborResult.Observations
            .SelectMany(observation => observation.Attributes.TryGetValue("addresses", out var value) && value is IEnumerable<string> addresses
                ? addresses.Select(address => (Address: address, Observation: observation))
                : [])
            .GroupBy(entry => entry.Address, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.First().Observation, StringComparer.OrdinalIgnoreCase);
        var hosts = MergeHosts(targets.Select(address => resumedByAddress.TryGetValue(address.ToString(), out var resumedHost)
                ? resumedHost
                : ToHost(address,
                    hostNames.TryGetValue(address.ToString(), out var hostName) ? hostName : null,
                    openPorts.TryGetValue(address.ToString(), out var ports) ? ports.Distinct().Order().ToArray() : [],
                    neighborByAddress, snmpByAddress.GetValueOrDefault(address.ToString()), domainsByAddress.GetValueOrDefault(address.ToString()) ?? [],
                    completedPortScans.ContainsKey(address.ToString()),
                    servicesByAddress.GetValueOrDefault(address.ToString())))
            .Concat(resumedHosts.Where(host => !resumedByAddress.ContainsKey(host.IpAddress)))).ToArray();
        var timedOut = timeoutCts.IsCancellationRequested;
        var stoppedByBudget = Volatile.Read(ref budgetReached) != 0;
        var warnings = new List<string>(neighborResult.Warnings);
        if (hosts.Any(host => host.SnmpInterfacesTruncated)) warnings.Add("One or more SNMPv2 interface address tables were capped at 32 rows.");
        if (timedOut) warnings.Add($"Full-port scan stopped at the {budget.MaximumDuration.TotalMinutes:0}-minute time budget.");
        if (stoppedByBudget) warnings.Add($"Full-port scan reached the {budget.MaximumAttempts:N0}-probe attempt budget.");

        return new NetworkRangeScanResult
        {
            Scope = range.Cidr, Stage = "full-port-scan", TemplateName = template.Name, BudgetProfile = template.BudgetProfile,
            Hosts = hosts, Attempts = Interlocked.Read(ref attempts), MaximumAttempts = budget.MaximumAttempts,
            Duration = stopwatch.Elapsed, IsPartial = timedOut || stoppedByBudget || neighborResult.Warnings.Count > 0,
            StopReason = timedOut ? "time-budget" : stoppedByBudget ? "attempt-budget" : null, Warnings = warnings
        };
    }

    private static readonly object CheckpointSync = new();

    private static void WriteCheckpoint(string? path, string scope, string stage, NetworkScanTemplate template,
        IReadOnlyCollection<NetworkScanHost> hosts, IReadOnlyCollection<string> probedAddresses, long attempts)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            // The snapshot is taken inside the lock so a slower writer can never replace a newer
            // checkpoint with an older one.
            lock (CheckpointSync)
            {
                ScanCheckpointStore.Save(path, new ScanCheckpoint
                {
                    Scope = scope,
                    Stage = stage,
                    TemplateName = template.Name,
                    BudgetProfile = template.BudgetProfile,
                    UpdatedUtc = DateTimeOffset.UtcNow,
                    Attempts = attempts,
                    ProbedAddresses = probedAddresses.OrderBy(address => address, StringComparer.OrdinalIgnoreCase).ToArray(),
                    Hosts = hosts.OrderBy(host => host.IpAddress, StringComparer.OrdinalIgnoreCase).ToArray()
                });
            }
        }
        catch (IOException)
        {
            // A checkpoint write must never abort an authorized scan.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private const int MaximumConfirmationPorts = 2000;
    private const int ProgressIntervalPorts = 100;

    /// <summary>Probes one batch of ports and reports the open ones as they are found.</summary>
    private async Task SweepPortsAsync(IPAddress address, IReadOnlyList<int> ports, NetworkScanBudget budget,
        Func<bool> takeAttempt, CancellationToken token, Func<int> countScanned, Action<int> onFiltered,
        Action<int> onOpen, Func<bool> isBudgetExhausted)
    {
        if (ports.Count == 0) return;
        await Parallel.ForEachAsync(ports, new ParallelOptions
        {
            MaxDegreeOfParallelism = budget.PortConcurrency,
            CancellationToken = token
        }, async (port, portToken) =>
        {
            portToken.ThrowIfCancellationRequested();
            if (!takeAttempt()) return;
            var result = await _probe.ProbeTcpAsync(address.ToString(), port, budget.PortTimeout, portToken).ConfigureAwait(false);
            if (result.State == TcpProbeState.Open) onOpen(port);
            else if (result.State == TcpProbeState.Filtered) onFiltered(port);
            countScanned();
        }).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<NetworkScanService>> DescribeServicesAsync(string address, IReadOnlyList<int> openPorts,
        Func<bool> takeAttempt, CancellationToken cancellationToken, IReadOnlyCollection<int>? slowConfirmed = null)
    {
        var services = ServiceFingerprint.Identify(openPorts);
        var result = new List<NetworkScanService>(services.Count);
        foreach (var service in services)
        {
            if (!takeAttempt())
            {
                result.Add(service);
                continue;
            }
            if (slowConfirmed is not null && slowConfirmed.Contains(service.Port))
            {
                result.Add(new NetworkScanService(service.Port, "tcp", service.Service, service.Version,
                    "service confirmed by a slower retry after the fast sweep timed out"));
                continue;
            }
            if (service.Service is "http" or "https")
            {
                result.Add(await _webServers.InspectAsync(address, service.Port, secure: service.Service == "https", cancellationToken).ConfigureAwait(false));
                continue;
            }
            if (!BannerCapableServices.Contains(service.Service))
            {
                result.Add(service);
                continue;
            }
            result.Add(await _banners.InspectAsync(address, service.Port, service.Service, cancellationToken).ConfigureAwait(false));
        }
        return result;
    }

    private static readonly HashSet<string> BannerCapableServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "ssh", "smtp", "ftp", "pop3", "imap"
    };

    private static async Task<string?> ResolveHostNameAsync(IPAddress address, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(1));
        try
        {
            var entry = await Dns.GetHostEntryAsync(address.ToString()).WaitAsync(timeout.Token).ConfigureAwait(false);
            return string.Equals(entry.HostName, address.ToString(), StringComparison.OrdinalIgnoreCase)
                ? null : entry.HostName.TrimEnd('.');
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
        catch (Exception ex) when (ex is SocketException or ArgumentException) { return null; }
    }

    private async Task<IReadOnlyList<string>> GetCertificateDomainsAsync(IPAddress address, string? hostName, IReadOnlyList<int> openPorts,
        IReadOnlyList<int> tlsPorts, CancellationToken cancellationToken, Func<bool> takeAttempt)
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var port in openPorts.Intersect(tlsPorts).Distinct())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!takeAttempt()) break;
            try
            {
                var result = await _tls.InspectAsync(address.ToString(), port, hostName, TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
                foreach (var san in result.SubjectAlternativeNames)
                {
                    var candidate = san.Trim();
                    if (Uri.CheckHostName(candidate.TrimStart('*', '.')) == UriHostNameType.Dns) domains.Add(candidate);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or SocketException
                                       or System.Security.Authentication.AuthenticationException or TaskCanceledException) { }
        }
        return domains.OrderBy(domain => domain, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static IReadOnlyList<NetworkScanHost> MergeHosts(IEnumerable<NetworkScanHost> source)
    {
        var result = new List<NetworkScanHost>();
        foreach (var group in source.GroupBy(BuildIdentity, StringComparer.OrdinalIgnoreCase))
        {
            var rows = group.ToArray();
            var nics = rows.SelectMany(row => row.AddressesByNic)
                .GroupBy(nic => string.Join("|", nic.Name, nic.MacAddress ?? string.Empty, nic.EvidenceSource), StringComparer.OrdinalIgnoreCase)
                .Select(nicGroup =>
                {
                    var first = nicGroup.First();
                    return new NetworkScanNic
                    {
                        Name = first.Name,
                        MacAddress = first.MacAddress,
                        EvidenceSource = first.EvidenceSource,
                        Addresses = nicGroup.SelectMany(nic => nic.Addresses).Distinct(StringComparer.OrdinalIgnoreCase)
                            .OrderBy(address => address, StringComparer.OrdinalIgnoreCase).ToArray()
                    };
                }).ToArray();
            var versions = rows.SelectMany(row => row.SnmpStatus.Split('/', StringSplitOptions.RemoveEmptyEntries))
                .Where(version => !version.Equals("NotAvailable", StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(version => version, StringComparer.OrdinalIgnoreCase).ToArray();
            var hostname = rows.Select(row => row.HostName).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
            result.Add(new NetworkScanHost
            {
                IpAddress = rows[0].IpAddress,
                HostName = hostname,
                AddressesByNic = nics,
                MacAddress = rows.Select(row => row.MacAddress).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                OpenPorts = rows.SelectMany(row => row.OpenPorts).Distinct().Order().ToArray(),
                FullPortScanComplete = rows.All(row => row.FullPortScanComplete),
                HostedDomains = rows.SelectMany(row => row.HostedDomains).Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(domain => domain, StringComparer.OrdinalIgnoreCase).ToArray(),
                SnmpStatus = versions.Length == 0 ? "NotAvailable" : string.Join("/", versions),
                SnmpChecked = rows.Any(row => row.SnmpChecked),
                SnmpDetail = string.Join("; ", rows.Select(row => row.SnmpDetail).Distinct(StringComparer.OrdinalIgnoreCase)),
                SnmpInterfacesTruncated = rows.Any(row => row.SnmpInterfacesTruncated),
                SystemDescription = rows.Select(row => row.SystemDescription).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                DeviceType = rows.Select(row => row.DeviceType).FirstOrDefault(value => !value.Equals("Unknown", StringComparison.OrdinalIgnoreCase)) ?? "Unknown",
                Services = rows.SelectMany(row => row.Services).GroupBy(service => service.Port)
                    .Select(group => group.First()).OrderBy(service => service.Port).ToArray(),
                DhcpHostName = rows.Select(row => row.DhcpHostName).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                DhcpLeaseState = rows.Select(row => row.DhcpLeaseState).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                DhcpLeaseExpiry = rows.Select(row => row.DhcpLeaseExpiry).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                AdHostName = rows.Select(row => row.AdHostName).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                AdNetbiosName = rows.Select(row => row.AdNetbiosName).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                AdOperatingSystem = rows.Select(row => row.AdOperatingSystem).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                AdOuPath = rows.Select(row => row.AdOuPath).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)),
                AdManagedBy = rows.Select(row => row.AdManagedBy).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value))
            });
        }
        return result.OrderBy(row => row.HostName ?? row.IpAddress, StringComparer.OrdinalIgnoreCase).ToArray();

        static string BuildIdentity(NetworkScanHost host)
        {
            var interfaceMacs = host.AddressesByNic.Where(nic => nic.EvidenceSource == "SNMPv2/IF-MIB")
                .Select(nic => nic.MacAddress).Where(mac => !string.IsNullOrWhiteSpace(mac))
                .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(mac => mac, StringComparer.OrdinalIgnoreCase).ToArray();
            if (interfaceMacs.Length > 0) return "snmp-macs:" + string.Join(";", interfaceMacs);
            if (!string.IsNullOrWhiteSpace(host.MacAddress)) return "mac:" + host.MacAddress;
            if (!string.IsNullOrWhiteSpace(host.HostName)) return "dns:" + host.HostName.TrimEnd('.');
            return "ip:" + host.IpAddress;
        }
    }

    private static NetworkScanHost ToHost(IPAddress address, string? hostName, IReadOnlyList<int> openPorts,
        IReadOnlyDictionary<string, InventoryObservation> neighborByAddress, SnmpAvailabilityResult? snmp, IReadOnlyList<string> domains,
        bool fullPortScanComplete = false, IReadOnlyList<NetworkScanService>? services = null)
    {
        var ip = address.ToString();
        neighborByAddress.TryGetValue(ip, out var neighbor);
        var observedMac = neighbor is not null && neighbor.Attributes.TryGetValue("mac", out var macValue) ? macValue as string : null;
        var observedNic = neighbor is not null && neighbor.Attributes.TryGetValue("interface", out var nicValue) ? nicValue as string : null;
        var nics = snmp?.Interfaces.Select(item => new NetworkScanNic
        {
            Name = item.Name, Addresses = item.Addresses, MacAddress = item.MacAddress, EvidenceSource = "SNMPv2/IF-MIB"
        }).ToList() ?? [];
        if (!nics.Any(nic => nic.Addresses.Contains(ip, StringComparer.OrdinalIgnoreCase)))
            nics.Add(new NetworkScanNic
            {
                Name = string.IsNullOrWhiteSpace(observedNic) ? "unknown" : observedNic, Addresses = [ip],
                MacAddress = observedMac, EvidenceSource = neighbor is null ? "scan-target-only" : "local-neighbor-cache"
            });
        var mac = nics.FirstOrDefault(nic => nic.Addresses.Contains(ip, StringComparer.OrdinalIgnoreCase))?.MacAddress ?? observedMac;
        var systemDescription = snmp?.SystemDescription;
        var deviceType = Classify(hostName, systemDescription, openPorts);
        return new NetworkScanHost
        {
            IpAddress = ip, HostName = hostName, AddressesByNic = nics, MacAddress = mac, OpenPorts = openPorts,
            FullPortScanComplete = fullPortScanComplete,
            HostedDomains = domains, SnmpStatus = snmp?.Status ?? "NotAvailable",
            SnmpChecked = snmp is not null && (snmp.V2Checked || snmp.V3Checked),
            SnmpDetail = snmp is null ? "Not checked (scan budget)." : BuildSnmpDetail(snmp),
            SnmpInterfacesTruncated = snmp?.InterfaceTableTruncated ?? false,
            SystemDescription = systemDescription, DeviceType = deviceType,
            Services = services ?? ServiceFingerprint.Identify(openPorts),
            DhcpHostName = null, DhcpLeaseState = null, DhcpLeaseExpiry = null
        };
    }

    private static string BuildSnmpDetail(SnmpAvailabilityResult result)
    {
        var v2 = result.V2Checked ? "SNMPv2c probed" : result.V2CredentialAvailable ? "SNMPv2c not probed (attempt budget)" : "SNMPv2c not probed (no stored community)";
        var v3 = result.V3Checked ? "SNMPv3 discovery probed" : "SNMPv3 not probed (attempt budget)";
        var authPriv = !result.V3AuthPrivCredentialAvailable ? "authPriv not attempted (no stored credentials)"
            : result.V3AuthPrivAttempted ? result.V3AuthPrivAuthenticated ? "authPriv authenticated (SHA-1/AES-128)" : "authPriv attempted; authentication not confirmed"
            : "authPriv not attempted (SNMPv3 engine unavailable or attempt budget)";
        var interfaces = result.InterfaceTableTruncated ? "; IF-MIB address table capped at 32 rows" : string.Empty;
        return v2 + "; " + v3 + "; " + authPriv + interfaces;
    }

    private static string Classify(string? hostName, string? systemDescription, IReadOnlyList<int> ports)
    {
        var name = ((hostName ?? string.Empty) + " " + (systemDescription ?? string.Empty)).ToLowerInvariant();
        if (name.Contains("switch") || name.Contains("sw-")) return "Switch";
        if (name.Contains("firewall") || name.Contains("fw-")) return "Firewall";
        if (name.Contains("router") || name.Contains("gateway")) return "Router";
        if (name.Contains("nas") || name.Contains("synology") || name.Contains("qnap")) return "NAS";
        if (name.Contains("virtual machine") || name.Contains("vmware virtual") || name.Contains("vm-")) return "VM";
        if (name.Contains("hypervisor") || name.Contains("esxi") || name.Contains("proxmox")) return "Hypervisor";
        if (name.Contains("printer") || name.Contains("print server") || ports.Contains(9100)) return "Printer";
        if (name.Contains("windows server") || name.Contains("linux server")) return "Server";
        if (name.Contains("windows 10") || name.Contains("windows 11") || name.Contains("workstation")) return "Workstation";
        if (name.Contains("iot")) return "IoT";
        return "Unknown";
    }

    private readonly record struct Ipv4Range(uint Start, uint End, int PrefixLength, string Cidr)
    {
        public long AddressCount => (long)End - Start + 1;

        public IEnumerable<IPAddress> EnumerateHosts()
        {
            var first = Start;
            var last = End;
            if (PrefixLength <= 30) { first++; last--; }
            for (var value = first; value <= last; value++) yield return FromUInt32(value);
        }

        public bool Contains(IPAddress address)
        {
            var value = ToUInt32(address);
            if (value < Start || value > End) return false;
            return PrefixLength > 30 || (value != Start && value != End);
        }

        public static Ipv4Range Parse(string cidr)
        {
            var parts = cidr.Split('/', 2);
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address)
                || address.AddressFamily != AddressFamily.InterNetwork
                || !int.TryParse(parts[1], out var prefix) || prefix is < 0 or > 32)
                throw new ArgumentException("--scope must be an IPv4 CIDR such as 192.168.0.0/16.", nameof(cidr));
            var value = ToUInt32(address);
            var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            var start = value & mask;
            if (value != start) throw new ArgumentException("CIDR must use the canonical network address; the scanner will not silently widen scope.", nameof(cidr));
            var hostBits = 32 - prefix;
            var size = 1UL << hostBits;
            var end = (uint)(start + size - 1);
            return new Ipv4Range(start, end, prefix, $"{FromUInt32(start)}/{prefix}");
        }

        private static uint ToUInt32(IPAddress address)
        {
            var bytes = address.GetAddressBytes();
            return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        }

        private static IPAddress FromUInt32(uint value)
            => new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);
    }
}
