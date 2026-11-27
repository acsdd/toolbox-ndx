using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetDx.Core.Model;

/// <summary>
/// The one serializer configuration the whole product uses. Enums are written as
/// their names, durations as ISO 8601, and property names are camelCase. The CLI,
/// the broker and the desktop shell all share it so that a result rendered by one
/// is byte-identical to a result rendered by another.
/// </summary>
public static class NetDxJson
{
    /// <summary>Creates a fresh options instance. Options are mutable, so do not share one.</summary>
    public static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            WriteIndented = false,
            Converters =
            {
                new TimeSpanIsoConverter(),
                new JsonStringEnumConverter()
            }
        };

        return options;
    }
}
