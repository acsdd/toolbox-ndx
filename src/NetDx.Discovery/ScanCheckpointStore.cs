using System.Text;
using System.Text.Json;

namespace NetDx.Discovery;

/// <summary>A resumable snapshot of the hosts a scan stage has already finished.</summary>
public sealed record ScanCheckpoint
{
    public int SchemaVersion { get; init; } = 1;
    public required string Scope { get; init; }
    public required string Stage { get; init; }
    public required string TemplateName { get; init; }
    public required string BudgetProfile { get; init; }
    public required DateTimeOffset UpdatedUtc { get; init; }
    public long Attempts { get; init; }
    public required IReadOnlyList<NetworkScanHost> Hosts { get; init; }

    /// <summary>Every address the stage already probed, including the ones that stayed silent.</summary>
    public IReadOnlyList<string> ProbedAddresses { get; init; } = [];
}

/// <summary>Reads and writes scan checkpoints so a budget-limited scan can be resumed.</summary>
public static class ScanCheckpointStore
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Toolbox-NetDx", "checkpoints");

    public static ScanCheckpoint Save(string path, ScanCheckpoint checkpoint)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        var temporary = fullPath + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(checkpoint, Options), new UTF8Encoding(false));
        File.Move(temporary, fullPath, overwrite: true);
        return checkpoint;
    }

    public static ScanCheckpoint? Load(string path)
    {
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath)) return null;
        try
        {
            var checkpoint = JsonSerializer.Deserialize<ScanCheckpoint>(File.ReadAllText(fullPath), Options);
            if (checkpoint is null || checkpoint.SchemaVersion != 1) return null;
            return checkpoint;
        }
        catch (JsonException)
        {
            // A damaged checkpoint must not abort an authorized scan; it is simply ignored.
            return null;
        }
    }

    /// <summary>Returns the addresses a previous run already probed for the same scope and stage.</summary>
    public static IReadOnlyList<string> ProbedAddresses(ScanCheckpoint? checkpoint, string scope, string stage)
    {
        if (checkpoint is null) return [];
        if (!checkpoint.Scope.Equals(scope, StringComparison.OrdinalIgnoreCase)) return [];
        if (!checkpoint.Stage.Equals(stage, StringComparison.OrdinalIgnoreCase)) return [];
        return checkpoint.ProbedAddresses ?? [];
    }

    /// <summary>Returns the completed hosts of a checkpoint that belong to the same scope and stage.</summary>
    public static IReadOnlyList<NetworkScanHost> CompletedHosts(ScanCheckpoint? checkpoint, string scope, string stage)
    {
        if (checkpoint is null) return [];
        if (!checkpoint.Scope.Equals(scope, StringComparison.OrdinalIgnoreCase)) return [];
        if (!checkpoint.Stage.Equals(stage, StringComparison.OrdinalIgnoreCase)) return [];
        return checkpoint.Hosts ?? [];
    }
}
