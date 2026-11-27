using System.Diagnostics;
using System.Net;
using System.Text.Json;

namespace NetDx.Discovery;

public sealed record LocalWebBinding(string Protocol, string BindingIp, int Port, string HostName);

public sealed record LocalWebBindingInventoryResult
{
    public required IReadOnlyList<LocalWebBinding> Bindings { get; init; }
    public required IReadOnlyList<string> Warnings { get; init; }
}

/// <summary>Reads configured local IIS bindings without modifying web-server state.</summary>
public sealed class LocalWebBindingInventorySource
{
    private const string Script = "$ErrorActionPreference='Stop'; @(Get-WebBinding -ErrorAction Stop | Select-Object protocol,bindingInformation) | ConvertTo-Json -Compress -Depth 2";

    public async Task<LocalWebBindingInventoryResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return Partial("Local IIS binding inventory is supported only on Windows.");
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe", UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true,
                    ArgumentList = { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", Script }
                }
            };
            process.Start();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                var output = await stdout.ConfigureAwait(false);
                var error = await stderr.ConfigureAwait(false);
                if (process.ExitCode != 0)
                    return Partial(string.IsNullOrWhiteSpace(error)
                        ? "Get-WebBinding failed. IIS/WebAdministration may not be installed."
                        : "Get-WebBinding failed: " + error.Trim());
                return ParseJson(output);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
                if (cancellationToken.IsCancellationRequested) throw;
                return Partial("Local IIS binding query timed out after 10 seconds.");
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                                   or IOException or UnauthorizedAccessException or JsonException)
        {
            return Partial("Could not read local IIS bindings: " + ex.Message);
        }
    }

    public static LocalWebBindingInventoryResult ParseJson(string json)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            return Partial("IIS binding output was not an array.");

        var bindings = new List<LocalWebBinding>();
        foreach (var item in document.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            var protocol = GetString(item, "protocol");
            var information = GetString(item, "bindingInformation");
            if (string.IsNullOrWhiteSpace(protocol) || string.IsNullOrWhiteSpace(information)) continue;
            var parts = information.Split(':');
            if (parts.Length < 3 || !int.TryParse(parts[^2], out var port) || port is < 1 or > 65535) continue;
            var hostname = parts[^1].Trim().TrimEnd('.');
            if (hostname.Length == 0) continue;
            var bindingIp = string.Join(':', parts[..^2]);
            bindings.Add(new LocalWebBinding(protocol.ToLowerInvariant(), bindingIp, port, hostname));
        }

        return new LocalWebBindingInventoryResult
        {
            Bindings = bindings.DistinctBy(binding => (binding.Protocol, binding.BindingIp, binding.Port, binding.HostName)).ToArray(),
            Warnings = []
        };
    }

    private static LocalWebBindingInventoryResult Partial(string warning) => new()
    {
        Bindings = [], Warnings = [warning]
    };

    private static string? GetString(JsonElement item, string property)
        => item.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
