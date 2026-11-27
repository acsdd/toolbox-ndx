using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetDx.Discovery;

public sealed record NetworkScanTemplate
{
    public int SchemaVersion { get; init; } = 1;
    public required string Name { get; init; }
    public string BudgetProfile { get; init; } = "conservative";
    public IReadOnlyList<int> HostDiscoveryPorts { get; init; } = [22, 53, 80, 135, 139, 443, 445, 3389, 8080, 8443];
    public IReadOnlyList<int> TlsInspectionPorts { get; init; } = [443, 8443, 9443];
    public string? SnmpV2CredentialTarget { get; init; }
    public string? SnmpV3AuthCredentialTarget { get; init; }
    public string? SnmpV3PrivacyCredentialTarget { get; init; }
}

public sealed record NetworkScanBudget(long MaximumAttempts, TimeSpan MaximumDuration, int MaximumConcurrency,
    TimeSpan DiscoveryTimeout, TimeSpan PortTimeout, int MaximumScopeAddresses, int PortConcurrency = 16);

/// <summary>User-owned JSON scan profiles. Credential secrets are never stored in templates.</summary>
public sealed class NetworkScanTemplateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Toolbox-NetDx", "scan-templates");

    private readonly string _directory;
    public string DirectoryPath => _directory;

    public NetworkScanTemplateStore(string? directory = null)
        => _directory = Path.GetFullPath(directory ?? DefaultDirectory);

    public IReadOnlyList<string> ListNames()
    {
        Directory.CreateDirectory(_directory);
        return ["default", .. Directory.EnumerateFiles(_directory, "*.json")
            .Select(Path.GetFileNameWithoutExtension).Where(name => name is not null && !name.Equals("default", StringComparison.OrdinalIgnoreCase))
            .Cast<string>().OrderBy(name => name, StringComparer.OrdinalIgnoreCase)];
    }

    public NetworkScanTemplate Load(string name)
    {
        ValidateName(name);
        var path = Path.Combine(_directory, name + ".json");
        if (!File.Exists(path))
        {
            if (name.Equals("default", StringComparison.OrdinalIgnoreCase)) return CreateDefault();
            throw new FileNotFoundException($"Scan template '{name}' was not found in '{_directory}'.", path);
        }
        var template = JsonSerializer.Deserialize<NetworkScanTemplate>(File.ReadAllText(path), JsonOptions)
            ?? throw new InvalidDataException("Scan template JSON was empty.");
        Validate(template);
        if (!template.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"Template filename '{name}.json' does not match its internal name '{template.Name}'.");
        return template;
    }

    public NetworkScanTemplate Import(string sourcePath)
    {
        var source = Path.GetFullPath(sourcePath);
        var template = JsonSerializer.Deserialize<NetworkScanTemplate>(File.ReadAllText(source), JsonOptions)
            ?? throw new InvalidDataException("Scan template JSON was empty.");
        Validate(template);
        Directory.CreateDirectory(_directory);
        var destination = Path.Combine(_directory, template.Name + ".json");
        if (File.Exists(destination))
            throw new IOException($"Template '{template.Name}' already exists in '{_directory}'; export it before replacing it.");
        File.Copy(source, destination);
        return template;
    }

    public string Export(string name, string destinationPath)
    {
        var template = Load(name);
        var destination = Path.GetFullPath(destinationPath);
        var directory = Path.GetDirectoryName(destination);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(destination, JsonSerializer.Serialize(template, JsonOptions));
        return destination;
    }

    public static NetworkScanTemplate CreateDefault(string name = "default", string budgetProfile = "conservative")
    {
        var template = new NetworkScanTemplate { Name = name, BudgetProfile = budgetProfile };
        Validate(template);
        return template;
    }

    public static NetworkScanBudget ResolveBudget(string profile) => profile?.Trim().ToLowerInvariant() switch
    {
        "quick" => new NetworkScanBudget(50_000, TimeSpan.FromMinutes(5), 64,
            TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(100), 65_536, 32),
        "conservative" => new NetworkScanBudget(1_000_000, TimeSpan.FromMinutes(30), 64,
            TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(150), 65_536, 64),
        "extended" => new NetworkScanBudget(10_000_000, TimeSpan.FromHours(2), 256,
            TimeSpan.FromMilliseconds(250), TimeSpan.FromMilliseconds(200), 65_536, 128),
        _ => throw new ArgumentException("Budget profile must be 'quick', 'conservative' or 'extended'.", nameof(profile))
    };

    private static void Validate(NetworkScanTemplate template)
    {
        if (template.SchemaVersion != 1) throw new InvalidDataException($"Unsupported scan template schemaVersion {template.SchemaVersion}.");
        ValidateName(template.Name);
        _ = ResolveBudget(template.BudgetProfile);
        if (template.HostDiscoveryPorts is null || template.HostDiscoveryPorts.Count is < 1 or > 32
            || template.HostDiscoveryPorts.Any(port => port is < 1 or > 65535)
            || template.HostDiscoveryPorts.Distinct().Count() != template.HostDiscoveryPorts.Count)
            throw new InvalidDataException("hostDiscoveryPorts must contain 1 to 32 distinct TCP ports from 1 through 65535.");
        if (template.TlsInspectionPorts is null || template.TlsInspectionPorts.Count > 32 || template.TlsInspectionPorts.Any(port => port is < 1 or > 65535)
            || template.TlsInspectionPorts.Distinct().Count() != template.TlsInspectionPorts.Count)
            throw new InvalidDataException("tlsInspectionPorts must contain at most 32 distinct TCP ports from 1 through 65535.");
        var v3AuthTarget = !string.IsNullOrWhiteSpace(template.SnmpV3AuthCredentialTarget);
        var v3PrivacyTarget = !string.IsNullOrWhiteSpace(template.SnmpV3PrivacyCredentialTarget);
        if (v3AuthTarget != v3PrivacyTarget) throw new InvalidDataException("SNMPv3 authPriv requires both authentication and privacy Credential Manager targets.");
        foreach (var credentialTarget in new[] { template.SnmpV2CredentialTarget, template.SnmpV3AuthCredentialTarget, template.SnmpV3PrivacyCredentialTarget })
            if (credentialTarget is not null && (credentialTarget.Length > 256 || credentialTarget.Any(char.IsControl)))
                throw new InvalidDataException("SNMP Credential Manager target names must be at most 256 characters and contain no control characters.");
    }

    private static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 64 || !char.IsAsciiLetterOrDigit(name[0])
            || name.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-')))
            throw new ArgumentException("Template names must start with a letter or digit and contain only letters, digits, dot, underscore, or hyphen (max 64 characters).", nameof(name));
    }
}
