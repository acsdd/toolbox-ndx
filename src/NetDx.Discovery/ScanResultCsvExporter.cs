using System.Globalization;
using System.Text;

namespace NetDx.Discovery;

/// <summary>Renders a network scan result as RFC 4180 CSV for spreadsheets and ticketing systems.</summary>
public static class ScanResultCsvExporter
{
    private static readonly string[] Header =
    [
        "ipAddress", "hostname", "ipsByNic", "macAddresses", "openPorts", "services",
        "hostedDomains", "snmpStatus", "snmpDetail", "deviceType", "fullPortScanComplete",
        "dhcpHostName", "dhcpLeaseState", "dhcpLeaseExpiry"
    ];

    public static string Render(NetworkRangeScanResult scan)
    {
        var builder = new StringBuilder();
        builder.AppendLine(string.Join(',', Header.Select(Escape)));
        foreach (var host in scan.Hosts)
        {
            var nics = string.Join(';', host.AddressesByNic.Select(nic =>
                nic.Name + "=" + string.Join('|', nic.Addresses) + (string.IsNullOrWhiteSpace(nic.MacAddress)
                    ? string.Empty : "@" + nic.MacAddress)));
            var macs = string.Join(';', host.AddressesByNic.Select(nic => nic.MacAddress)
                .Where(mac => !string.IsNullOrWhiteSpace(mac)).Distinct(StringComparer.OrdinalIgnoreCase));
            var services = string.Join(';', host.Services.Select(service =>
                service.Port + "/" + service.Service + (service.Version is null ? string.Empty : ":" + service.Version)));
            var row = new[]
            {
                host.IpAddress,
                host.HostName ?? string.Empty,
                nics,
                macs,
                string.Join(';', host.OpenPorts),
                services,
                string.Join(';', host.HostedDomains),
                host.SnmpStatus,
                host.SnmpDetail,
                host.DeviceType,
                host.FullPortScanComplete ? "true" : "false",
                host.DhcpHostName ?? string.Empty,
                host.DhcpLeaseState ?? string.Empty,
                host.DhcpLeaseExpiry ?? string.Empty
            };
            builder.AppendLine(string.Join(',', row.Select(Escape)));
        }
        return builder.ToString();
    }

    public static void WriteFile(NetworkRangeScanResult scan, string path)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(fullPath, Render(scan), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    private static string Escape(string value)
    {
        // Formula-injection protection is separate from RFC 4180 quoting.
        var safe = value.Length > 0 && "=+-@\t\r".Contains(value[0]) ? "'" + value : value;
        return "\"" + safe.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
