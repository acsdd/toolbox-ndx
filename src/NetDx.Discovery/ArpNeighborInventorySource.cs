using System.Diagnostics;
using System.Net;
using System.Text.Json;

namespace NetDx.Discovery;

/// <summary>Reads the local Windows neighbor cache without sending probes.</summary>
public sealed class ArpNeighborInventorySource
{
    private const string PowerShellScript = "@(Get-NetNeighbor -ErrorAction Stop | Select-Object IPAddress,LinkLayerAddress,InterfaceAlias,State,AddressFamily) | ConvertTo-Json -Compress -Depth 3";

    public async Task<InventorySourceResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return Partial("The ARP/neighbor inventory source is only available on Windows.");

        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    ArgumentList = { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", PowerShellScript }
                }
            };
            process.Start();
            var outputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var errorTask = process.StandardError.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            var output = await outputTask.ConfigureAwait(false);
            var error = await errorTask.ConfigureAwait(false);
            if (process.ExitCode != 0)
                return Partial(string.IsNullOrWhiteSpace(error)
                    ? $"Get-NetNeighbor exited with code {process.ExitCode}."
                    : $"Get-NetNeighbor failed: {error.Trim()}");

            return ParseJson(output);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                                   or IOException or JsonException)
        {
            return Partial($"Could not read the Windows neighbor table: {ex.Message}");
        }
    }

    public static InventorySourceResult ParseJson(string json)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            return new InventorySourceResult
            {
                Source = "arp-neighbor", Observations = [],
                Warnings = ["Windows neighbor-table output was not an array; no neighbor entries were imported."]
            };

        var observations = new List<InventoryObservation>();
        var warnings = new List<string>();
        foreach (var item in document.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                warnings.Add("A non-object neighbor-table entry was ignored.");
                continue;
            }

            var ipText = GetString(item, "IPAddress");
            if (!IPAddress.TryParse(ipText, out var ip) || IPAddress.IsLoopback(ip) || IsMulticastOrBroadcast(ip)) continue;
            var state = GetString(item, "State");
            var mac = NormalizeMac(GetString(item, "LinkLayerAddress"));
            if (string.IsNullOrWhiteSpace(mac) || IsGroupOrZeroMac(mac)) continue;

            observations.Add(new InventoryObservation
            {
                Kind = ObservationKind.ArpNeighbor,
                Source = "arp-neighbor",
                Confidence = 0.75,
                Attributes = new Dictionary<string, object?>
                {
                    ["addresses"] = new[] { ip.ToString() },
                    ["mac"] = mac,
                    ["interface"] = GetString(item, "InterfaceAlias"),
                    ["state"] = state,
                    ["addressFamily"] = GetString(item, "AddressFamily") ?? (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "IPv4" : "IPv6")
                }
            });
        }

        return new InventorySourceResult { Source = "arp-neighbor", Observations = observations, Warnings = warnings };
    }

    private static InventorySourceResult Partial(string warning) => new()
    {
        Source = "arp-neighbor", Observations = [], Warnings = [warning]
    };

    private static string? GetString(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool IsMulticastOrBroadcast(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return address.IsIPv6Multicast || (bytes.Length == 4 && bytes[0] is >= 224 and <= 239)
            || address.Equals(IPAddress.Broadcast);
    }

    private static bool IsGroupOrZeroMac(string mac)
    {
        var octets = mac.Split('-').Select(value => Convert.ToByte(value, 16)).ToArray();
        return octets.All(value => value == 0) || (octets[0] & 1) != 0;
    }

    private static string? NormalizeMac(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var compact = new string(value.Where(Uri.IsHexDigit).ToArray());
        if (compact.Length is not (12 or 16)) return null;
        return string.Join('-', Enumerable.Range(0, compact.Length / 2).Select(index => compact.Substring(index * 2, 2).ToUpperInvariant()));
    }
}
