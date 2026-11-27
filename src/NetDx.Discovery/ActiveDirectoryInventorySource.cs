using System.ComponentModel;
using System.DirectoryServices.Protocols;
using System.Net;
using System.Runtime.InteropServices;
using NetDx.Core.Dns;

namespace NetDx.Discovery;

public sealed class ActiveDirectoryInventorySource
{
    private const uint DsDirectoryServiceRequired = 0x00000010;
    private const uint DsReturnDnsName = 0x40000000;
    private const int PageSize = 500;
    private static readonly string[] ComputerAttributes =
    [
        "dNSHostName", "distinguishedName", "name", "operatingSystem", "operatingSystemVersion",
        "description", "serialNumber", "lastLogonTimestamp", "whenCreated", "managedBy",
        "ipv4Address", "location", "department", "objectGUID", "memberOf"
    ];

    private readonly string? _requestedDomain;
    private readonly string? _credentialTarget;
    private readonly string? _requestedDomainController;
    private readonly TimeSpan _timeout;
    private readonly DnsQueryClient _dns;

    public ActiveDirectoryInventorySource(string? domain = null, string? credentialTarget = null,
        TimeSpan? timeout = null, DnsQueryClient? dns = null, string? domainController = null)
    {
        _requestedDomain = string.IsNullOrWhiteSpace(domain) ? null : domain.Trim().TrimEnd('.');
        _credentialTarget = string.IsNullOrWhiteSpace(credentialTarget) ? null : credentialTarget;
        _requestedDomainController = string.IsNullOrWhiteSpace(domainController) ? null : domainController.Trim();
        _timeout = timeout ?? TimeSpan.FromSeconds(6);
        _dns = dns ?? new DnsQueryClient();
    }

    public async Task<InventorySourceResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        var observations = new List<InventoryObservation>();
        var warnings = new List<string>();
        if (!OperatingSystem.IsWindows())
            return new InventorySourceResult { Source = "ad", Observations = [], Warnings = ["Active Directory inventory is supported only on Windows."] };

        var join = ReadDomainJoin();
        var domain = _requestedDomain ?? (join.Joined ? join.Domain : null);
        if (domain is null)
        {
            return new InventorySourceResult
            {
                Source = "ad", Observations = [],
                Warnings = ["This PC is not domain-joined. Pass --domain <dns-domain> to query an AD domain reachable over the current network or Tailscale."]
            };
        }

        NetworkCredential credential = CredentialCache.DefaultNetworkCredentials;
        if (_credentialTarget is not null)
        {
            try
            {
                var stored = WindowsCredentialManager.ReadGeneric(_credentialTarget);
                if (stored is null)
                {
                    warnings.Add($"Credential Manager target '{_credentialTarget}' was not found; attempting the current Windows logon token.");
                }
                else
                {
                    credential = ToNetworkCredential(stored);
                }
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or PlatformNotSupportedException)
            {
                warnings.Add($"Credential Manager entry could not be read: {ex.Message}");
            }
        }
        else if (!join.Joined)
        {
            warnings.Add("This PC is not domain-joined; LDAP will try the current logon token. For a domain user on a workgroup PC, save credentials in Windows Credential Manager and pass --credential-target.");
        }

        string domainController;
        try
        {
            domainController = _requestedDomainController ?? LocateDomainController(domain);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            warnings.Add($"Could not locate a domain controller for '{domain}': {ex.Message}");
            await AddServiceRecordsAsync(domain, observations, warnings, cancellationToken).ConfigureAwait(false);
            return new InventorySourceResult { Source = "ad", Observations = observations, Warnings = warnings };
        }

        try
        {
            using var connection = new LdapConnection(
                new LdapDirectoryIdentifier(domainController, fullyQualifiedDnsHostName: !IPAddress.TryParse(domainController, out _), connectionless: false),
                credential,
                AuthType.Negotiate)
            {
                Timeout = _timeout,
                AuthType = AuthType.Negotiate
            };
            connection.SessionOptions.ProtocolVersion = 3;
            connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            connection.Bind();

            var rootDse = (SearchResponse)connection.SendRequest(
                new SearchRequest(string.Empty, "(objectClass=*)", SearchScope.Base, "defaultNamingContext"), _timeout);
            var baseDn = GetAttribute(rootDse.Entries[0], "defaultNamingContext");
            if (string.IsNullOrWhiteSpace(baseDn))
                throw new InvalidOperationException("The domain controller did not return defaultNamingContext from RootDSE.");

            var request = new SearchRequest(baseDn, "(&(objectCategory=computer)(objectClass=computer))",
                SearchScope.Subtree, ComputerAttributes);
            var pageControl = new PageResultRequestControl(PageSize);
            request.Controls.Add(pageControl);
            var total = 0;
            do
            {
                cancellationToken.ThrowIfCancellationRequested();
                var response = (SearchResponse)connection.SendRequest(request, _timeout);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    observations.Add(ToObservation(entry));
                    total++;
                }

                var page = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault();
                pageControl.Cookie = page?.Cookie ?? [];
            }
            while (pageControl.Cookie.Length > 0);

            warnings.Add($"Queried {total} AD computer object(s) from domain '{domain}' via '{domainController}'.");
        }
        catch (LdapException ex)
        {
            warnings.Add($"LDAP query to '{domainController}' failed ({ex.ErrorCode}): {ex.Message}. Verify domain credentials and the route/VPN path to the DC.");
        }
        catch (DirectoryOperationException ex)
        {
            warnings.Add($"AD directory operation failed: {ex.Message}");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            warnings.Add("AD inventory was cancelled; any completed LDAP pages are retained as partial results.");
        }

        await AddServiceRecordsAsync(domain, observations, warnings, cancellationToken).ConfigureAwait(false);
        return new InventorySourceResult { Source = "ad", Observations = observations, Warnings = warnings };
    }

    private async Task AddServiceRecordsAsync(string domain, ICollection<InventoryObservation> observations,
        ICollection<string> warnings, CancellationToken cancellationToken)
    {
        var queries = new (string Service, string Name)[]
        {
            ("domain-controller-ldap", $"_ldap._tcp.dc._msdcs.{domain}"),
            ("domain-controller-kerberos", $"_kerberos._tcp.dc._msdcs.{domain}"),
            ("domain-member-ldap", $"_ldap._tcp.{domain}"),
            ("domain-member-kerberos", $"_kerberos._tcp.{domain}"),
            ("sql-server", $"_mssql._tcp.{domain}"),
            ("http", $"_http._tcp.{domain}"),
            ("https", $"_https._tcp.{domain}"),
            ("sip", $"_sip._tcp.{domain}"),
            ("autodiscover", $"_autodiscover._tcp.{domain}")
        };

        foreach (var query in queries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var report = await _dns.QueryAsync(query.Name, DnsRecordType.SRV, timeout: _timeout,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                foreach (var answer in report.AnswerRecords)
                {
                    if (answer.TypeCode != (ushort)DnsRecordType.SRV) continue;
                    var attrs = new Dictionary<string, object?>
                    {
                        ["service"] = query.Service,
                        ["ownerName"] = answer.Name,
                        ["target"] = answer.Decoded.GetValueOrDefault("value"),
                        ["ttl"] = answer.Ttl,
                        ["recordData"] = answer.Decoded
                    };
                    observations.Add(new InventoryObservation
                    {
                        Kind = ObservationKind.AdServiceRecord,
                        Source = "ad-dns-srv",
                        Confidence = 0.95,
                        Attributes = attrs
                    });
                }
            }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.Net.Sockets.SocketException or System.Text.Json.JsonException)
            {
                warnings.Add($"AD SRV query '{query.Name}' failed: {ex.Message}");
            }
        }
    }

    private static InventoryObservation ToObservation(SearchResultEntry entry)
    {
        var dn = GetAttribute(entry, "distinguishedName");
        var operatingSystem = GetAttribute(entry, "operatingSystem");
        var netbios = GetAttribute(entry, "name")?.ToUpperInvariant();
        var lastLogonFileTime = GetAttribute(entry, "lastLogonTimestamp");
        string? lastLogon = null;
        if (long.TryParse(lastLogonFileTime, out var fileTime) && fileTime > 0)
        {
            try { lastLogon = DateTime.FromFileTimeUtc(fileTime).ToString("O"); }
            catch (ArgumentOutOfRangeException) { }
        }
        var memberOf = GetAttributes(entry, "memberOf");

        var attributes = new Dictionary<string, object?>
        {
            ["dnsHostName"] = GetAttribute(entry, "dNSHostName"),
            ["distinguishedName"] = dn,
            ["ouPath"] = ExtractOuPath(dn),
            ["netbiosName"] = netbios,
            ["operatingSystem"] = operatingSystem,
            ["operatingSystemVersion"] = GetAttribute(entry, "operatingSystemVersion"),
            ["description"] = GetAttribute(entry, "description"),
            ["serialNumber"] = GetAttribute(entry, "serialNumber"),
            ["lastLogonTimestamp"] = lastLogon,
            ["whenCreated"] = GetAttribute(entry, "whenCreated"),
            ["managedBy"] = GetAttribute(entry, "managedBy"),
            ["ipv4Address"] = GetAttribute(entry, "ipv4Address"),
            ["location"] = GetAttribute(entry, "location"),
            ["department"] = GetAttribute(entry, "department"),
            ["objectGuid"] = GetAttribute(entry, "objectGUID"),
            ["memberOf"] = memberOf
        };

        return new InventoryObservation
        {
            Kind = ObservationKind.AdComputer,
            Source = "active-directory",
            Confidence = 1.0,
            Attributes = attributes
        };
    }

    private static string? GetAttribute(SearchResultEntry entry, string name)
    {
        if (!entry.Attributes.Contains(name)) return null;
        var attribute = entry.Attributes[name];
        if (attribute is null || attribute.Count == 0) return null;
        var value = attribute[0];
        return value switch
        {
            byte[] bytes when name.Equals("objectGUID", StringComparison.OrdinalIgnoreCase) && bytes.Length == 16
                => new Guid(bytes).ToString("D"),
            byte[] bytes => Convert.ToBase64String(bytes),
            _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)
        };
    }

    private static IReadOnlyList<string> GetAttributes(SearchResultEntry entry, string name)
    {
        if (!entry.Attributes.Contains(name)) return [];
        var attribute = entry.Attributes[name];
        if (attribute is null) return [];
        return attribute.Cast<object>().Select(value => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty).ToArray();
    }

    private static string? ExtractOuPath(string? distinguishedName)
    {
        if (distinguishedName is null) return null;
        var ous = distinguishedName.Split(',').Where(part => part.StartsWith("OU=", StringComparison.OrdinalIgnoreCase));
        return string.Join("/", ous.Select(part => part[3..]).Reverse());
    }

    private static NetworkCredential ToNetworkCredential(StoredWindowsCredential stored)
    {
        var user = stored.UserName;
        var domain = string.Empty;
        var slash = user.IndexOf('\\');
        if (slash > 0)
        {
            domain = user[..slash];
            user = user[(slash + 1)..];
        }
        return new NetworkCredential(user, stored.Password, domain);
    }

    private static (bool Joined, string? Domain) ReadDomainJoin()
    {
        var status = NetGetJoinInformation(null, out var buffer, out var joinStatus);
        try
        {
            if (status != 0 || joinStatus != NetSetupJoinStatus.Domain) return (false, null);
            return (true, Marshal.PtrToStringUni(buffer));
        }
        finally
        {
            if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
        }
    }

    private static string LocateDomainController(string domain)
    {
        var status = DsGetDcName(null, domain, IntPtr.Zero, null,
            DsDirectoryServiceRequired | DsReturnDnsName, out var buffer);
        if (status != 0) throw new Win32Exception(status);
        try
        {
            var info = Marshal.PtrToStructure<DomainControllerInfo>(buffer);
            var host = Marshal.PtrToStringUni(info.DomainControllerName);
            if (string.IsNullOrWhiteSpace(host)) throw new InvalidOperationException("The locator returned an empty DC name.");
            return host.TrimStart('\\');
        }
        finally
        {
            if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
        }
    }

    private enum NetSetupJoinStatus
    {
        Unknown = 0,
        Unjoined = 1,
        Workgroup = 2,
        Domain = 3
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DomainControllerInfo
    {
        public IntPtr DomainControllerName;
        public IntPtr DomainControllerAddress;
        public uint DomainControllerAddressType;
        public Guid DomainGuid;
        public IntPtr DomainName;
        public IntPtr DnsForestName;
        public uint Flags;
        public IntPtr DcSiteName;
        public IntPtr ClientSiteName;
    }

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetGetJoinInformation(string? server, out IntPtr nameBuffer, out NetSetupJoinStatus bufferType);

    [DllImport("Netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int DsGetDcName(string? computerName, string? domainName, IntPtr domainGuid,
        string? siteName, uint flags, out IntPtr domainControllerInfo);

    [DllImport("Netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);
}
