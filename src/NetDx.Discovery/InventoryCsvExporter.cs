using System.Globalization;
using System.Text;

namespace NetDx.Discovery;

public static class InventoryCsvExporter
{
    private static readonly string[] Header = ["id", "name", "classification", "confidence", "addresses", "macs", "owners", "findings"];

    public static string Render(InventoryDocument document)
    {
        var builder = new StringBuilder();
        builder.AppendLine(string.Join(',', Header.Select(Escape)));
        foreach (var device in document.Devices)
        {
            var addresses = string.Join(';', device.Addresses.Select(address => address.Address));
            var macs = string.Join(';', device.Addresses.Select(address => address.Mac).Where(mac => mac is not null).Distinct(StringComparer.OrdinalIgnoreCase));
            var owners = string.Join(';', device.Identity
                .Where(claim => claim.Type is "owner" or "managedBy")
                .Select(claim => claim.Value).Distinct(StringComparer.OrdinalIgnoreCase));
            var findings = string.Join(';', device.Findings.Select(finding => finding.Code));
            var row = new[]
            {
                device.Id,
                device.PrimaryName ?? string.Empty,
                device.Classification.ToString(),
                device.Confidence.ToString("0.00", CultureInfo.InvariantCulture),
                addresses,
                macs,
                owners,
                findings
            };
            builder.AppendLine(string.Join(',', row.Select(Escape)));
        }
        return builder.ToString();
    }

    public static void WriteFile(InventoryDocument document, string path)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(fullPath, Render(document), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    private static string Escape(string value)
    {
        // Prevent spreadsheet formula execution when a hostname or owner begins
        // with a formula trigger. This is separate from RFC 4180 quoting.
        var safe = value.Length > 0 && "=+-@\t\r".Contains(value[0]) ? "'" + value : value;
        return "\"" + safe.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
