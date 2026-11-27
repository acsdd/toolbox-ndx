using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace NetDx.UI;

public sealed record CliRunResult(int ExitCode, string StandardOutput, string StandardError);

public sealed record ScanServiceInfo(int Port, string Service, string? Version);

public sealed record ScanProgressEvent(
    string Stage,
    long CompletedTargets,
    long TotalTargets,
    long Attempts,
    string? HostIpAddress,
    string? HostName,
    IReadOnlyList<int> OpenPorts,
    string? DeviceType,
    IReadOnlyList<ScanServiceInfo> Services,
    bool IsHostComplete,
    int ScannedPorts = 0,
    int TotalPorts = 0);

/// <summary>Locates the tbndx command line for the workbench to drive.</summary>
public static class CliLocator
{
    private static readonly object Sync = new();
    private static readonly Dictionary<string, bool> ProbeResults = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Returns the first candidate that really starts. A candidate that exists but cannot
    /// run (for example an apphost copied without its dependency assemblies) is skipped,
    /// so the workbench never drives a broken command line.
    /// </summary>
    public static (string FileName, IReadOnlyList<string> PrefixArguments)? Locate()
    {
        foreach (var candidate in Candidates())
        {
            if (IsRunnable(candidate)) return candidate;
        }
        return null;
    }

    private static IEnumerable<(string FileName, IReadOnlyList<string> PrefixArguments)> Candidates()
    {
        foreach (var directory in CandidateDirectories())
        {
            var executable = Path.Combine(directory, "tbndx.exe");
            if (File.Exists(executable)) yield return (executable, Array.Empty<string>());
            var assembly = Path.Combine(directory, "tbndx.dll");
            if (File.Exists(assembly)) yield return ("dotnet", ["exec", assembly]);
        }
    }

    private static bool IsRunnable((string FileName, IReadOnlyList<string> PrefixArguments) candidate)
    {
        var key = candidate.FileName + " " + string.Join(" ", candidate.PrefixArguments);
        lock (Sync)
        {
            if (ProbeResults.TryGetValue(key, out var cached)) return cached;
        }

        var runnable = Probe(candidate);
        lock (Sync)
        {
            ProbeResults[key] = runnable;
        }
        return runnable;
    }

    private static bool Probe((string FileName, IReadOnlyList<string> PrefixArguments) candidate)
    {
        try
        {
            var startInfo = new System.Diagnostics.ProcessStartInfo(candidate.FileName)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = AppContext.BaseDirectory,
            };
            foreach (var argument in candidate.PrefixArguments) startInfo.ArgumentList.Add(argument);
            startInfo.ArgumentList.Add("--version");

            using var process = System.Diagnostics.Process.Start(startInfo);
            if (process is null) return false;
            if (!process.WaitForExit(60_000))
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                return false;
            }
            _ = process.StandardOutput.ReadToEnd();
            _ = process.StandardError.ReadToEnd();
            return process.ExitCode == 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static IEnumerable<string> CandidateDirectories()
    {
        var baseDirectory = AppContext.BaseDirectory;
        yield return baseDirectory;
        var root = FindRepositoryRoot(baseDirectory);
        if (root is null) yield break;
        foreach (var configuration in new[] { "Release", "Debug" })
            yield return Path.Combine(root, "src", "NetDx.Cli", "bin", configuration, "net10.0-windows");
    }

    private static string? FindRepositoryRoot(string start)
    {
        var directory = new DirectoryInfo(start);
        while (directory is not null)
        {
            if (Directory.Exists(Path.Combine(directory.FullName, "src", "NetDx.Cli")))
                return directory.FullName;
            directory = directory.Parent;
        }
        return null;
    }
}

/// <summary>Runs tbndx without a shell and streams stdout, stderr and scan progress events.</summary>
public sealed class CliProcessRunner
{
    public const string ProgressPrefix = "@@TBNDX_PROGRESS ";

    public event Action<string>? LineReceived;
    public event Action<ScanProgressEvent>? ProgressReceived;

    public async Task<CliRunResult> RunAsync(string fileName, IReadOnlyList<string> prefixArguments,
        IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var argument in prefixArguments) startInfo.ArgumentList.Add(argument);
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start()) throw new InvalidOperationException("Could not start " + fileName + ".");

        using var registration = cancellationToken.Register(() =>
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
            catch (NotSupportedException) { }
        });

        var standardOutput = new StringBuilder();
        var standardError = new StringBuilder();
        var outputTask = PumpAsync(process.StandardOutput, standardOutput, isError: false, cancellationToken);
        var errorTask = PumpAsync(process.StandardError, standardError, isError: true, cancellationToken);
        await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
        await Task.WhenAll(outputTask, errorTask).ConfigureAwait(false);
        return new CliRunResult(process.ExitCode, standardOutput.ToString(), standardError.ToString());
    }

    private async Task PumpAsync(StreamReader reader, StringBuilder sink, bool isError, CancellationToken cancellationToken)
    {
        while (true)
        {
            string? line;
            try
            {
                line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (IOException) { break; }
            if (line is null) break;
            sink.AppendLine(line);
            if (isError && line.StartsWith(ProgressPrefix, StringComparison.Ordinal))
            {
                var parsed = ParseProgress(line[ProgressPrefix.Length..]);
                if (parsed is not null) ProgressReceived?.Invoke(parsed);
            }
            LineReceived?.Invoke((isError ? "err: " : "out: ") + line);
        }
    }

    private static ScanProgressEvent? ParseProgress(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var host = root.TryGetProperty("host", out var hostElement) && hostElement.ValueKind == JsonValueKind.Object
                ? hostElement : default;
            var ports = new List<int>();
            if (host.ValueKind == JsonValueKind.Object && host.TryGetProperty("openPorts", out var portsElement)
                && portsElement.ValueKind == JsonValueKind.Array)
                foreach (var item in portsElement.EnumerateArray())
                    if (item.TryGetInt32(out var port)) ports.Add(port);

            string? text = null;
            if (host.ValueKind == JsonValueKind.Object && host.TryGetProperty("hostName", out var hostNameElement)
                && hostNameElement.ValueKind == JsonValueKind.String) text = hostNameElement.GetString();
            if (string.IsNullOrWhiteSpace(text) && root.TryGetProperty("hostIpAddress", out var addressElement)
                && addressElement.ValueKind == JsonValueKind.String) text = addressElement.GetString();

            string? deviceType = null;
            if (host.ValueKind == JsonValueKind.Object && host.TryGetProperty("deviceType", out var deviceElement)
                && deviceElement.ValueKind == JsonValueKind.String) deviceType = deviceElement.GetString();

            var services = new List<ScanServiceInfo>();
            if (host.ValueKind == JsonValueKind.Object && host.TryGetProperty("services", out var servicesElement)
                && servicesElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in servicesElement.EnumerateArray())
                {
                    var port = item.TryGetProperty("port", out var portElement) && portElement.TryGetInt32(out var portValue) ? portValue : 0;
                    var name = item.TryGetProperty("service", out var nameElement) && nameElement.ValueKind == JsonValueKind.String
                        ? nameElement.GetString() ?? "unknown" : "unknown";
                    string? version = item.TryGetProperty("version", out var versionElement)
                        && versionElement.ValueKind == JsonValueKind.String ? versionElement.GetString() : null;
                    services.Add(new ScanServiceInfo(port, name, version));
                }
            }

            return new ScanProgressEvent(
                root.TryGetProperty("stage", out var stage) ? stage.GetString() ?? "" : "",
                root.TryGetProperty("completedTargets", out var completed) ? completed.GetInt64() : 0,
                root.TryGetProperty("totalTargets", out var total) ? total.GetInt64() : 0,
                root.TryGetProperty("attempts", out var attempts) ? attempts.GetInt64() : 0,
                root.TryGetProperty("hostIpAddress", out var hostAddress) ? hostAddress.GetString() : null,
                text,
                ports,
                deviceType,
                services,
                root.TryGetProperty("isHostComplete", out var complete) && complete.ValueKind == JsonValueKind.True,
                root.TryGetProperty("scannedPorts", out var scannedPorts) ? scannedPorts.GetInt32() : 0,
                root.TryGetProperty("totalPorts", out var totalPorts) ? totalPorts.GetInt32() : 0);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

/// <summary>Reads discovered hosts out of the JSON envelope emitted by a CIDR report.</summary>
public static class ScanReportParser
{
    public static IReadOnlyList<DiscoveredHost> ParseHosts(string json)
    {
        var hosts = new List<DiscoveredHost>();
        if (string.IsNullOrWhiteSpace(json)) return hosts;
        try
        {
            using var document = JsonDocument.Parse(json);
            if (!document.RootElement.TryGetProperty("result", out var result)) return hosts;
            if (!result.TryGetProperty("scan", out var scan)) return hosts;
            if (!scan.TryGetProperty("hosts", out var hostArray) || hostArray.ValueKind != JsonValueKind.Array) return hosts;
            foreach (var element in hostArray.EnumerateArray())
            {
                var address = ReadString(element, "ipAddress");
                if (address is null) continue;
                var ports = new List<int>();
                if (element.TryGetProperty("openPorts", out var portsElement) && portsElement.ValueKind == JsonValueKind.Array)
                    foreach (var item in portsElement.EnumerateArray())
                        if (item.TryGetInt32(out var port)) ports.Add(port);
                hosts.Add(new DiscoveredHost(address, ReadString(element, "hostName"), ports,
                    ReadString(element, "deviceType"), ReadString(element, "snmpStatus")));
            }
        }
        catch (JsonException)
        {
            return hosts;
        }
        return hosts;
    }

    private static string? ReadString(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}

public sealed record DiscoveredHost(string IpAddress, string? HostName, IReadOnlyList<int> OpenPorts,
    string? DeviceType, string? SnmpStatus);
