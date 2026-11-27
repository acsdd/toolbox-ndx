using System.Diagnostics;
using System.Net;
using System.Text.Json;

namespace NetDx.Discovery;

/// <summary>Reads the local Tailscale node map via its documented CLI JSON output.</summary>
public sealed class TailscaleInventorySource
{
    private const int MaxOutputChars = 4 * 1024 * 1024;
    private readonly TimeSpan _timeout;

    public TailscaleInventorySource(TimeSpan? timeout = null) => _timeout = timeout ?? TimeSpan.FromSeconds(5);

    public async Task<InventorySourceResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        var warnings = new List<string>();
        var executable = FindExecutable();
        if (executable is null)
            return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = ["Tailscale CLI was not found. Install Tailscale or add tailscale.exe to PATH."] };

        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };
        process.StartInfo.ArgumentList.Add("status");
        process.StartInfo.ArgumentList.Add("--json");

        try
        {
            if (!process.Start())
                return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = ["Could not start the Tailscale CLI."] };

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_timeout);
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);

            if (stdout.Length > MaxOutputChars)
                return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = ["Tailscale status JSON exceeded the 4 MiB safety limit."] };
            if (process.ExitCode != 0)
                return new InventorySourceResult
                {
                    Source = "tailscale", Observations = [],
                    Warnings = [$"Tailscale status failed (exit {process.ExitCode}): {Limit(stderr.Trim(), 300)}"]
                };

            return ParseJson(stdout);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKill(process);
            return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = [$"Tailscale status timed out after {_timeout.TotalSeconds:0.#} seconds."] };
        }
        catch (JsonException ex)
        {
            TryKill(process);
            return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = [$"Tailscale returned invalid JSON: {Limit(ex.Message, 200)}"] };
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            TryKill(process);
            return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = [$"Could not read Tailscale status: {Limit(ex.Message, 240)}"] };
        }
    }

    public static InventorySourceResult ParseJson(string json)
    {
        var warnings = new List<string>();
        if (json.Length > MaxOutputChars)
            return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = ["Tailscale status JSON exceeded the 4 MiB safety limit."] };
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            return new InventorySourceResult { Source = "tailscale", Observations = [], Warnings = ["Tailscale status JSON root was not an object."] };
        var state = GetString(root, "BackendState");
        if (!string.Equals(state, "Running", StringComparison.OrdinalIgnoreCase))
            warnings.Add($"Tailscale backend state is '{state ?? "unknown"}'. Peer inventory may be partial.");

        var users = ReadUsers(root, warnings);
        var observations = new List<InventoryObservation>();
        if (root.TryGetProperty("Self", out var self) && self.ValueKind == JsonValueKind.Object)
            AddPeer(self, users, "self", observations, warnings);
        else
            warnings.Add("Tailscale status JSON has no Self object.");

        if (!root.TryGetProperty("Peer", out var peers) || peers.ValueKind != JsonValueKind.Object)
        {
            warnings.Add("Tailscale status JSON has no Peer object; no remote peers were returned.");
        }
        else
        {
            foreach (var property in peers.EnumerateObject())
            {
                try
                {
                    if (property.Value.ValueKind == JsonValueKind.Object)
                        AddPeer(property.Value, users, property.Name, observations, warnings);
                    else
                        warnings.Add("Skipped one non-object Tailscale peer record.");
                }
                catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException)
                {
                    warnings.Add($"Skipped one malformed Tailscale peer record ({Limit(ex.Message, 180)}).");
                }
            }
        }
        return new InventorySourceResult { Source = "tailscale", Observations = observations, Warnings = warnings };
    }

    private static void AddPeer(JsonElement peer, IReadOnlyDictionary<string, string> users, string key,
        ICollection<InventoryObservation> output, ICollection<string> warnings)
    {
        var hostName = GetString(peer, "HostName") ?? GetString(peer, "Name") ?? key;
        var dnsName = GetString(peer, "DNSName")?.TrimEnd('.');
        var addresses = GetStringArray(peer, "TailscaleIPs", warnings, hostName)
            .Where(address => IPAddress.TryParse(address, out _))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var ownerId = GetString(peer, "UserID");
        var owner = ownerId is not null && users.TryGetValue(ownerId, out var resolvedOwner) ? resolvedOwner : null;
        var tags = GetStringArray(peer, "Tags", warnings, hostName).ToArray();
        var advertisedRoutes = GetStringArray(peer, "PrimaryRoutes", warnings, hostName);
        if (advertisedRoutes.Length == 0)
            advertisedRoutes = GetStringArray(peer, "AllowedIPs", warnings, hostName);

        var attributes = new Dictionary<string, object?>
        {
            ["hostName"] = hostName,
            ["dnsName"] = dnsName,
            ["os"] = GetString(peer, "OS"),
            ["userId"] = ownerId,
            ["owner"] = owner,
            ["tags"] = tags,
            ["online"] = GetBool(peer, "Online"),
            ["active"] = GetBool(peer, "Active"),
            ["lastSeen"] = GetString(peer, "LastSeen"),
            ["lastHandshake"] = GetString(peer, "LastHandshake"),
            ["directAddress"] = GetString(peer, "CurAddr"),
            ["derpRelay"] = GetString(peer, "Relay"),
            ["peerRelay"] = GetString(peer, "PeerRelay"),
            ["exitNode"] = GetBool(peer, "ExitNode"),
            ["exitNodeOption"] = GetBool(peer, "ExitNodeOption"),
            ["advertisedRoutes"] = advertisedRoutes,
            ["addresses"] = addresses,
            ["rxBytes"] = GetInt64(peer, "RxBytes"),
            ["txBytes"] = GetInt64(peer, "TxBytes")
        };

        output.Add(new InventoryObservation
        {
            Kind = ObservationKind.TailscalePeer,
            Source = "tailscale",
            Confidence = 1.0,
            Attributes = attributes
        });

        // Keep addresses as an observation attribute. Entity resolution turns these
        // into DeviceAddress values without discarding the source provenance.
        if (addresses.Length == 0 && !warnings.Contains($"Tailscale peer '{hostName}' has no parseable TailscaleIPs."))
            warnings.Add($"Tailscale peer '{hostName}' has no parseable TailscaleIPs.");
    }

    private static IReadOnlyDictionary<string, string> ReadUsers(JsonElement root, ICollection<string> warnings)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!root.TryGetProperty("User", out var users) || users.ValueKind != JsonValueKind.Object) return result;
        foreach (var item in users.EnumerateObject())
        {
            try
            {
                var name = GetString(item.Value, "LoginName") ?? GetString(item.Value, "DisplayName");
                if (name is not null) result[item.Name] = name;
            }
            catch (InvalidOperationException ex)
            {
                warnings.Add($"Skipped malformed Tailscale user record ({Limit(ex.Message, 160)}).");
            }
        }
        return result;
    }

    private static string[] GetStringArray(JsonElement element, string name, ICollection<string> warnings, string peer,
        string fallbackName = "")
    {
        var actualName = fallbackName.Length == 0 ? name : fallbackName;
        if (!element.TryGetProperty(actualName, out var value) || value.ValueKind != JsonValueKind.Array) return [];
        var result = new List<string>();
        foreach (var item in value.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                var text = item.GetString();
                if (!string.IsNullOrWhiteSpace(text)) result.Add(text);
            }
            else
            {
                warnings.Add($"Ignored a non-string '{actualName}' item on Tailscale peer '{peer}'.");
            }
        }
        return result.ToArray();
    }

    private static string? GetString(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value)) return null;
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Number => value.ToString(),
            _ => null
        };
    }

    private static bool? GetBool(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value)) return null;
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }

    private static long? GetInt64(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out var value) && value.TryGetInt64(out var result) ? result : null;
    }

    private static string? FindExecutable()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var standard = Path.Combine(programFiles, "Tailscale", "tailscale.exe");
        if (File.Exists(standard)) return standard;
        return "tailscale.exe"; // ProcessStartInfo resolves PATH; no shell is used.
    }

    private static void TryKill(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
    }

    private static string Limit(string value, int length) => value.Length <= length ? value : value[..length] + "…";
}
