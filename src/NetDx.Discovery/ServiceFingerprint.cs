namespace NetDx.Discovery;

/// <summary>
/// Maps observed TCP ports to a service name and a confidence-weighted evidence label.
/// The mapping is intentionally heuristic and local: it never contacts a third party and
/// never claims a version it did not observe.
/// </summary>
public static class ServiceFingerprint
{
    private static readonly (int Port, string Service)[] Known =
    [
        (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
        (67, "dhcp"), (68, "dhcp"), (69, "tftp"), (80, "http"), (88, "kerberos"),
        (110, "pop3"), (111, "rpcbind"), (123, "ntp"), (135, "msrpc"), (137, "netbios-ns"),
        (138, "netbios-dgm"), (139, "netbios-ssn"), (143, "imap"), (161, "snmp"),
        (389, "ldap"), (443, "https"), (445, "smb"), (464, "kpasswd"), (500, "isakmp"),
        (514, "syslog"), (546, "dhcpv6-client"), (554, "rtsp"), (587, "smtp-submission"),
        (631, "ipp"), (636, "ldaps"), (873, "rsync"), (993, "imaps"), (995, "pop3s"),
        (1433, "mssql"), (1521, "oracle"), (1723, "pptp"), (1883, "mqtt"), (2049, "nfs"),
        (2375, "docker"), (2376, "docker-tls"), (3128, "squid"), (3306, "mysql"),
        (3389, "rdp"), (5000, "upnp-http"), (5432, "postgres"),
        (5672, "amqp"), (5900, "vnc"), (5985, "winrm"), (5986, "winrm-tls"),
        (6379, "redis"), (8000, "http-alt"), (8080, "http-proxy"), (8443, "https-alt"),
        (8888, "http-alt"), (9100, "raw-print"), (9200, "elasticsearch"), (9300, "elasticsearch-transport"),
        (11211, "memcached"), (27017, "mongodb"), (50000, "db2"), (5060, "sip")
    ];

    public static IReadOnlyList<NetworkScanService> Identify(IReadOnlyList<int> openPorts)
    {
        if (openPorts.Count == 0) return [];
        var services = new List<NetworkScanService>();
        foreach (var port in openPorts.Distinct().Order())
        {
            var match = Known.FirstOrDefault(entry => entry.Port == port);
            if (string.IsNullOrEmpty(match.Service))
            {
                services.Add(new NetworkScanService(port, "tcp", "unknown", null, "port " + port + " accepted a TCP connection"));
                continue;
            }
            var wellKnown = match.Port <= 1024 || match.Port is 1433 or 3306 or 3389 or 5432 or 5900 or 6379 or 8080 or 8443;
            services.Add(new NetworkScanService(port, "tcp", match.Service, null,
                wellKnown ? "well-known port " + port + " accepted a TCP connection"
                         : "common service port " + port + " accepted a TCP connection"));
        }
        return services;
    }
}
