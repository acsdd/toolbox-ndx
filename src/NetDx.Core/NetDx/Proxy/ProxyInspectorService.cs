using Microsoft.Win32;
using NetDx.Core.Model;

namespace NetDx.Core.Proxy;

public sealed record ProxyUserSettings
{
    public bool ProxyEnabled { get; init; }
    public string? ProxyServer { get; init; }
    public string? ProxyOverride { get; init; }
    public string? AutoConfigUrl { get; init; }
}

public interface IProxySettingStore
{
    ProxyUserSettings ReadUserSettings();

    IReadOnlyDictionary<string, string?> ReadEnvironment();
}

/// <summary>Reads the real per-user WinINET registry values and the process environment.</summary>
public sealed class WindowsProxySettingStore : IProxySettingStore
{
    public ProxyUserSettings ReadUserSettings()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        if (key is null)
        {
            return new ProxyUserSettings();
        }

        return new ProxyUserSettings
        {
            ProxyEnabled = key.GetValue("ProxyEnable") is int enabled && enabled != 0,
            ProxyServer = key.GetValue("ProxyServer") as string,
            ProxyOverride = key.GetValue("ProxyOverride") as string,
            AutoConfigUrl = key.GetValue("AutoConfigURL") as string
        };
    }

    public IReadOnlyDictionary<string, string?> ReadEnvironment()
    {
        var names = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY" };
        return names.ToDictionary(
            name => name,
            name => Environment.GetEnvironmentVariable(name),
            StringComparer.Ordinal);
    }
}

public sealed record ProxySourceSetting
{
    public required string Source { get; init; }
    public required string Mode { get; init; }
    public string? Server { get; init; }
    public string? Bypass { get; init; }
    public string? AutoConfigUrl { get; init; }
    public required IReadOnlyList<string> Details { get; init; }
}

public record ProxyInspectionReport : DiagnosticResult
{
    public required string EffectiveMode { get; init; }
    public required IReadOnlyList<ProxySourceSetting> Sources { get; init; }
}

/// <summary>
/// Shows the current user's proxy configuration per source: the Windows user (WinINET)
/// registry values and the proxy environment variables. A configuration script URL is
/// reported but never downloaded or executed, and no request is sent anywhere.
/// </summary>
public sealed class ProxyInspectorService
{
    public ProxyInspectionReport Inspect(IProxySettingStore? store = null)
    {
        store ??= new WindowsProxySettingStore();
        var user = store.ReadUserSettings();
        var environment = store.ReadEnvironment();

        var sources = new List<ProxySourceSetting> { UserSource(user), EnvironmentSource(environment) };
        return new ProxyInspectionReport
        {
            Kind = "proxy",
            Target = "localhost",
            Verdict = Verdict.Ok,
            TimestampUtc = DateTimeOffset.UtcNow,
            Duration = TimeSpan.Zero,
            Summary = $"Effective proxy mode: {sources[0].Mode} (Windows user settings).",
            Findings = [],
            Data = new Dictionary<string, object?>(),
            EffectiveMode = sources[0].Mode,
            Sources = sources
        };
    }

    private static ProxySourceSetting UserSource(ProxyUserSettings user)
    {
        var details = new List<string>
        {
            user.ProxyEnabled ? "ProxyEnable: enabled" : "ProxyEnable: disabled"
        };
        if (!string.IsNullOrWhiteSpace(user.ProxyServer))
        {
            details.Add($"ProxyServer: {user.ProxyServer}");
        }

        if (!string.IsNullOrWhiteSpace(user.ProxyOverride))
        {
            details.Add($"ProxyOverride: {user.ProxyOverride}");
        }

        if (!string.IsNullOrWhiteSpace(user.AutoConfigUrl))
        {
            details.Add($"AutoConfigURL: {user.AutoConfigUrl}");
            details.Add("The configuration script is reported but never downloaded or executed.");
            if (user.ProxyEnabled)
            {
                details.Add("A manual server is also configured; Windows applies the configuration script first.");
            }
        }

        var mode = !string.IsNullOrWhiteSpace(user.AutoConfigUrl) ? "auto-configuration"
            : user.ProxyEnabled ? "manual"
            : "direct";
        return new ProxySourceSetting
        {
            Source = "Windows user settings (WinINET)",
            Mode = mode,
            Server = string.IsNullOrWhiteSpace(user.ProxyServer) ? null : user.ProxyServer,
            Bypass = string.IsNullOrWhiteSpace(user.ProxyOverride) ? null : user.ProxyOverride,
            AutoConfigUrl = string.IsNullOrWhiteSpace(user.AutoConfigUrl) ? null : user.AutoConfigUrl,
            Details = details
        };
    }

    private static ProxySourceSetting EnvironmentSource(IReadOnlyDictionary<string, string?> environment)
    {
        var details = new List<string>();
        var proxyVars = environment
            .Where(pair => pair.Key != "NO_PROXY" && !string.IsNullOrWhiteSpace(pair.Value))
            .ToList();
        var bypass = environment.TryGetValue("NO_PROXY", out var noProxy) && !string.IsNullOrWhiteSpace(noProxy)
            ? noProxy
            : null;

        string mode;
        if (proxyVars.Count == 0)
        {
            mode = "direct";
            details.Add("no proxy environment variables are set");
        }
        else
        {
            mode = "manual";
            foreach (var pair in proxyVars)
            {
                details.Add($"{pair.Key}={pair.Value}");
            }

            if (bypass is not null)
            {
                details.Add($"NO_PROXY={bypass}");
            }
        }

        return new ProxySourceSetting
        {
            Source = "Environment variables",
            Mode = mode,
            Server = proxyVars.FirstOrDefault(pair => pair.Key == "HTTPS_PROXY").Value
                ?? proxyVars.FirstOrDefault(pair => pair.Key == "HTTP_PROXY").Value
                ?? proxyVars.FirstOrDefault(pair => pair.Key == "ALL_PROXY").Value,
            Bypass = bypass,
            Details = details
        };
    }
}
