using System.Reflection;

namespace NetDx.Core.Model;

/// <summary>Identity of the running tool: the command name and the version.</summary>
public static class ToolIdentity
{
    private static readonly Assembly EntryAssembly = Assembly.GetEntryAssembly() ?? typeof(ToolIdentity).Assembly;

    /// <summary>The command name, taken from the running executable (for example <c>tbndx</c>).</summary>
    public static string Name { get; } = EntryAssembly.GetName().Name ?? "tbndx";

    /// <summary>The tool version, without any build metadata suffix.</summary>
    public static string Version { get; } = ResolveVersion(EntryAssembly);

    private static string ResolveVersion(Assembly assembly)
    {
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            // Strip the "+gitsha" style build metadata so the value stays a plain version.
            var plus = informational.IndexOf('+');
            return plus >= 0 ? informational[..plus] : informational;
        }

        var version = assembly.GetName().Version;
        return version is null ? "0.0.0" : $"{version.Major}.{version.Minor}.{version.Build}";
    }
}
