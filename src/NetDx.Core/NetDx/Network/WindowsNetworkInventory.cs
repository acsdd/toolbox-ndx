using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;

namespace NetDx.Core.Network;

public sealed record NetworkAddressInfo(string Address, int PrefixLength, string AddressFamily, bool IsTemporary, bool IsDnsEligible);
public sealed record NetworkAdapterInfo(
    string Name,
    string Description,
    string Status,
    string MacAddress,
    long SpeedBitsPerSecond,
    int? MtuV4,
    int? MtuV6,
    IReadOnlyList<NetworkAddressInfo> Addresses,
    IReadOnlyList<string> Gateways,
    IReadOnlyList<string> DnsServers)
{
    /// <summary>True when the adapter carries an address or a gateway, so it is worth reporting.</summary>
    public bool IsOperational => Addresses.Count > 0 || Gateways.Count > 0;

    /// <summary>True for Windows filter/binding pseudo-adapters that never carry routable addresses.</summary>
    public bool IsFilterAdapter => Addresses.Count == 0 && Gateways.Count == 0
        && (Name.Contains("Filter", StringComparison.OrdinalIgnoreCase)
            || Name.Contains("WFP", StringComparison.OrdinalIgnoreCase)
            || Description.Contains("Filter", StringComparison.OrdinalIgnoreCase)
            || Description.Contains("Filter Driver", StringComparison.OrdinalIgnoreCase)
            || Name.StartsWith("vSwitch", StringComparison.OrdinalIgnoreCase));
}

public sealed record EffectiveRouteInfo
{
    public required string Destination { get; init; }
    public string? SourceAddress { get; init; }
    public string? DestinationPrefix { get; init; }
    public string? InterfaceAlias { get; init; }
    public int? InterfaceIndex { get; init; }
    public string? NextHop { get; init; }
    public uint? RouteMetric { get; init; }
    public string? AddressFamily { get; init; }
}

/// <summary>Read-only Windows adapter and effective-route inspection.</summary>
public sealed class WindowsNetworkInventory
{
    private const int MaxPowerShellOutputChars = 1024 * 1024;
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(6);

    public IReadOnlyList<NetworkAdapterInfo> GetAdapters()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Adapter inventory is Windows-only.");
        var result = new List<NetworkAdapterInfo>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var properties = adapter.GetIPProperties();
                var addresses = properties.UnicastAddresses
                    .Where(address => !IPAddress.IsLoopback(address.Address) && !address.Address.IsIPv6LinkLocal)
                    .Select(address => new NetworkAddressInfo(
                        address.Address.ToString(), address.PrefixLength,
                        address.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "ipv4" : "ipv6",
                        address.IsTransient, address.IsDnsEligible))
                    .ToArray();
                int? mtuV4 = null;
                int? mtuV6 = null;
                try { if (properties.GetIPv4Properties() is { } ipv4) mtuV4 = ipv4.Mtu; } catch (NetworkInformationException) { }
                try { if (properties.GetIPv6Properties() is { } ipv6) mtuV6 = ipv6.Mtu; } catch (NetworkInformationException) { }
                result.Add(new NetworkAdapterInfo(
                    adapter.Name,
                    adapter.Description,
                    adapter.OperationalStatus.ToString(),
                    adapter.GetPhysicalAddress().ToString(),
                    adapter.Speed,
                    mtuV4,
                    mtuV6,
                    addresses,
                    properties.GatewayAddresses.Select(gateway => gateway.Address.ToString()).Distinct().ToArray(),
                    properties.DnsAddresses.Select(address => address.ToString()).Distinct().ToArray()));
            }
            catch (NetworkInformationException)
            {
                // One disappearing/disabled adapter should not make the full map unusable.
            }
        }
        return result;
    }

    public async Task<EffectiveRouteInfo> FindRouteAsync(string destination, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Effective route lookup is Windows-only.");
        if (!IPAddress.TryParse(destination, out _)) throw new ArgumentException("Route lookup requires a literal IPv4 or IPv6 address.", nameof(destination));
        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var powershell = Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(powershell)) throw new InvalidOperationException("Windows PowerShell is unavailable; cannot query Find-NetRoute.");

        const string script = @"
$ErrorActionPreference = 'Stop'
$results = @(Find-NetRoute -RemoteIPAddress $env:TBNDX_ROUTE_IP)
$route = $results | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | Select-Object -First 1
$source = $results | Where-Object { $_.PSObject.Properties['IPAddress'] } | Select-Object -First 1
if ($null -eq $route) { throw 'Find-NetRoute returned no selected route.' }
[pscustomobject]@{
  destination = $env:TBNDX_ROUTE_IP
  sourceAddress = if ($source) { [string]$source.IPAddress } else { $null }
  destinationPrefix = [string]$route.DestinationPrefix
  interfaceAlias = [string]$route.InterfaceAlias
  interfaceIndex = [int]$route.InterfaceIndex
  nextHop = [string]$route.NextHop
  routeMetric = [uint32]$route.RouteMetric
  addressFamily = [string]$route.AddressFamily
} | ConvertTo-Json -Compress
";
        var startInfo = new ProcessStartInfo(powershell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(script);
        startInfo.Environment["TBNDX_ROUTE_IP"] = destination;

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start()) throw new InvalidOperationException("Could not start the Windows route lookup adapter.");
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout ?? DefaultTimeout);
        try
        {
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeoutSource.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeoutSource.Token);
            await process.WaitForExitAsync(timeoutSource.Token).ConfigureAwait(false);
            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            if (stdout.Length > MaxPowerShellOutputChars) throw new InvalidOperationException("Find-NetRoute output exceeded the 1 MiB safety limit.");
            if (process.ExitCode != 0) throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr) ? $"Find-NetRoute failed with exit {process.ExitCode}." : stderr.Trim());
            using var json = JsonDocument.Parse(stdout);
            var root = json.RootElement;
            return new EffectiveRouteInfo
            {
                Destination = ReadText(root, "destination") ?? destination,
                SourceAddress = ReadText(root, "sourceAddress"),
                DestinationPrefix = ReadText(root, "destinationPrefix"),
                InterfaceAlias = ReadText(root, "interfaceAlias"),
                InterfaceIndex = ReadInt32(root, "interfaceIndex"),
                NextHop = ReadText(root, "nextHop"),
                RouteMetric = ReadUInt32(root, "routeMetric"),
                AddressFamily = ReadText(root, "addressFamily")
            };
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            if (cancellationToken.IsCancellationRequested) throw;
            throw new TimeoutException($"Find-NetRoute timed out for {destination}.");
        }
    }

    private static string? ReadText(JsonElement root, string property)
        => root.TryGetProperty(property, out var value) && value.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
            ? value.ToString() : null;

    private static int? ReadInt32(JsonElement root, string property)
        => root.TryGetProperty(property, out var value) && value.TryGetInt32(out var number) ? number : null;

    private static uint? ReadUInt32(JsonElement root, string property)
        => root.TryGetProperty(property, out var value) && value.TryGetUInt32(out var number) ? number : null;
}
