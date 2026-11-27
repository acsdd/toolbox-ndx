using NetDx.Core.Format;
using NetDx.Core.Model;
using NetDx.Core.Proxy;
using Xunit;

namespace NetDx.Tests;

/// <summary>
/// Proxy Settings Inspector: direct, manual and auto-configuration fixtures report the
/// effective mode without any traffic. The store is faked; nothing reads the real machine.
/// </summary>
public sealed class ProxyInspectorTests
{
    private sealed class FakeStore(ProxyUserSettings user, Dictionary<string, string?> environment) : IProxySettingStore
    {
        public ProxyUserSettings ReadUserSettings() => user;

        public IReadOnlyDictionary<string, string?> ReadEnvironment() => environment;
    }

    private static readonly Dictionary<string, string?> EmptyEnvironment =
        new() { ["HTTP_PROXY"] = null, ["HTTPS_PROXY"] = null, ["ALL_PROXY"] = null, ["NO_PROXY"] = null };

    [Fact]
    public void Direct_fixture_reports_direct_from_both_sources()
    {
        var report = new ProxyInspectorService().Inspect(new FakeStore(
            new ProxyUserSettings(), EmptyEnvironment));

        Assert.Equal(Verdict.Ok, report.Verdict);
        Assert.Equal("direct", report.EffectiveMode);
        Assert.All(report.Sources, source => Assert.Equal("direct", source.Mode));
        Assert.Contains("no proxy environment variables are set", report.Sources[1].Details);
    }

    [Fact]
    public void Manual_fixture_reports_server_and_bypass_rules()
    {
        var report = new ProxyInspectorService().Inspect(new FakeStore(
            new ProxyUserSettings { ProxyEnabled = true, ProxyServer = "127.0.0.1:8080", ProxyOverride = "<local>;*.contoso.test" },
            EmptyEnvironment));

        Assert.Equal("manual", report.EffectiveMode);
        var user = report.Sources.Single(source => source.Source.Contains("WinINET"));
        Assert.Equal("manual", user.Mode);
        Assert.Equal("127.0.0.1:8080", user.Server);
        Assert.Equal("<local>;*.contoso.test", user.Bypass);
        Assert.Contains("ProxyOverride: <local>;*.contoso.test", user.Details);
    }

    [Fact]
    public void Auto_configuration_fixture_reports_the_script_without_executing_it()
    {
        var report = new ProxyInspectorService().Inspect(new FakeStore(
            new ProxyUserSettings { AutoConfigUrl = "http://wpad.contoso.test/wpad.dat" },
            EmptyEnvironment));

        Assert.Equal("auto-configuration", report.EffectiveMode);
        var user = report.Sources[0];
        Assert.Equal("http://wpad.contoso.test/wpad.dat", user.AutoConfigUrl);
        Assert.Contains("never downloaded or executed", string.Join(' ', user.Details));
    }

    [Fact]
    public void Auto_configuration_wins_over_a_configured_manual_server()
    {
        var report = new ProxyInspectorService().Inspect(new FakeStore(
            new ProxyUserSettings
            {
                ProxyEnabled = true,
                ProxyServer = "10.0.0.5:3128",
                AutoConfigUrl = "http://wpad.contoso.test/wpad.dat"
            },
            EmptyEnvironment));

        Assert.Equal("auto-configuration", report.EffectiveMode);
        Assert.Contains("configuration script first", string.Join(' ', report.Sources[0].Details));
    }

    [Fact]
    public void Environment_fixture_reports_variables_and_no_proxy_bypass()
    {
        var report = new ProxyInspectorService().Inspect(new FakeStore(
            new ProxyUserSettings(),
            new Dictionary<string, string?>
            {
                ["HTTP_PROXY"] = "http://proxy.corp.test:3128",
                ["HTTPS_PROXY"] = null,
                ["ALL_PROXY"] = null,
                ["NO_PROXY"] = "localhost,.corp.test"
            }));

        var env = report.Sources.Single(source => source.Source.Contains("Environment"));
        Assert.Equal("manual", env.Mode);
        Assert.Equal("http://proxy.corp.test:3128", env.Server);
        Assert.Equal("localhost,.corp.test", env.Bypass);
        Assert.Contains("HTTP_PROXY=http://proxy.corp.test:3128", env.Details);
        Assert.Contains("NO_PROXY=localhost,.corp.test", env.Details);
    }

    [Fact]
    public void Presentation_lists_each_source_and_the_no_traffic_note()
    {
        var report = new ProxyInspectorService().Inspect(new FakeStore(
            new ProxyUserSettings { ProxyEnabled = true, ProxyServer = "127.0.0.1:8080" }, EmptyEnvironment));

        var text = string.Join('\n', ProxyPresentation.EffectiveLines(report));

        Assert.Contains("effective mode: manual", text);
        Assert.Contains("Windows user settings (WinINET): manual", text);
        Assert.Contains("Environment variables: direct", text);
        Assert.Contains("No request was sent and no configuration script was downloaded or executed.", text);
    }
}
