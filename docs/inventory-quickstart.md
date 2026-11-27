# Toolbox-NetDx inventory and safe checks

Inventory is **read-only and non-scanning**: `inventory` reads local Tailscale status, the Windows neighbor cache, local host state, optional Active Directory records and service SRV records, and DHCP leases only from an explicitly named server. It does not scan peers or discover DHCP servers. Commands print human-readable text by default; add `--json` for automation.

## Windows neighbor inventory

The `arp` source reads the local Windows neighbor cache (`Get-NetNeighbor`) only. It does not transmit probes or expand to a network range. Entries are correlated with other sources by IP address, and known MAC addresses appear in text, JSON, and CSV output. This cache reflects recent local observations; it is not a complete network inventory and does not include an offline OUI vendor database.

```powershell
tbndx inventory --source arp
tbndx inventory --source arp --json
tbndx inventory --source arp --csv .\\neighbors.csv
```

## DHCP lease inventory

The `dhcp` source performs a read-only DHCPv4 lease query against exactly one server named with `--dhcp-server`: it enumerates that server's IPv4 scopes with [Get-DhcpServerv4Scope](https://learn.microsoft.com/en-us/powershell/module/dhcpserver/get-dhcpserverv4scope?view=windowsserver2025-ps), then reads all lease states per scope with [Get-DhcpServerv4Lease](https://learn.microsoft.com/en-us/powershell/module/dhcpserver/get-dhcpserverv4lease?view=windowsserver2025-ps). It does not discover servers or scan address ranges. The Windows DHCP Server PowerShell module and permission to read leases on that server are required. Lease IPs, hostnames, expiry/state and client IDs are imported and correlated by IP; a client ID is exposed as a MAC only when it has an exact 6-byte hexadecimal form. Queries time out after 30 seconds and results are capped at 50,000 entries, with a warning if the cap is reached. The `all` source includes DHCP only when `--dhcp-server` is supplied.

```powershell
tbndx inventory --source dhcp --dhcp-server dhcp01.corp.example
tbndx inventory --source dhcp --dhcp-server 192.0.2.10 --json
tbndx inventory --source all --dhcp-server dhcp01.corp.example
```

## Tailscale inventory

```powershell
tbndx inventory --source tailscale --json
tbndx inventory --source tailscale --csv .\tailnet-inventory.csv
```

The adapter invokes only `tailscale status --json`; it does not query the control plane or open connections to peers. The result includes visible peers, owner, OS, tags, addresses, online/last-seen, relay/direct indicators, and advertised routes. A malformed/missing field yields a warning or partial record rather than failing the whole inventory.

## Active Directory over Tailscale

On a domain-joined PC, the default is the current Windows logon token via LDAP Negotiate/Kerberos. On a workgroup PC (as in the current test environment), pass the domain, an optional reachable DC, and a **Windows Credential Manager target name**:

```powershell
tbndx inventory --source ad `
  --domain corp.example `
  --dc dc01.tailnet.example `
  --credential-target 'Toolbox-NetDx:AD:corp.example' `
  --json
```

Save the generic credential interactively in **Control Panel → Credential Manager → Windows Credentials → Add a generic credential**:

- Internet/network address: `Toolbox-NetDx:AD:corp.example`
- User name: `CORP\your.user` (or a UPN)
- Password: saved by Windows Credential Manager, never passed on the command line or stored by Toolbox-NetDx

`--dc` is optional when the Windows DC locator can find a controller. For a workgroup PC over Tailscale, an explicit DC MagicDNS name or Tailscale IP avoids depending on AD SRV visibility through the current NRPT configuration. Read access to the AD computer objects is sufficient; Toolbox-NetDx does not modify directory data.

The AD adapter uses paged LDAP searches (500 entries/page), requests the computer identity/OS/OU/owner/timestamps, and enumerates LDAP/Kerberos/SQL/HTTP/HTTPS/SIP/Autodiscover SRV records. When the current host is not domain-joined and no `--domain` was supplied, it returns a clear warning and retains the other source results.

## Live network reports

A URL report combines local `doctor`/adapter context with interface → DNS → route → TCP → TLS → HTTP diagnosis. It may connect to the target; the URL host must exactly match `--scope`, and `--ack-authorized` is required. The scope, target and acknowledgement are audited locally before active checks.

```powershell
tbndx report https://api.example/health --scope api.example --ack-authorized
tbndx report https://api.example/health --scope api.example --ack-authorized --out .\network-report.md
tbndx report https://api.example/health --scope api.example --ack-authorized --json
```

### CIDR discovery and selected-host full-port stage

Scan templates live in `%LOCALAPPDATA%\Toolbox-NetDx\scan-templates`. They contain discovery/TLS port lists, one of two bounded budgets, and optional Windows Credential Manager target names; secrets themselves never go in template JSON. Export the starter template, edit its `budgetProfile` to `conservative` or `extended` as needed, then import it:

```powershell
tbndx templates export default --out .\lan-template.json
tbndx templates import .\lan-template.json
tbndx templates list
``

The quick profile allows up to 50,000 probes or 5 minutes and is intended for a fast first look. The conservative profile allows up to 1,000,000 network probes or 30 minutes; the extended profile allows up to 10,000,000 probes or 2 hours. All three cap a scope at 65,536 IPv4 addresses. A canonical CIDR and `--ack-authorized` are required on every run. Host discovery probes ICMP plus the template's TCP discovery ports and writes a human-readable report; it does not pivot outside the range. Full TCP 1–65535 scanning is a separate second step on explicitly selected hosts and stops when the chosen profile's attempt or time budget is reached. Use `--budget-profile` to override a template's profile for a run.

```powershell
# Stage 1: host discovery across the explicit /16
tbndx report --scope 192.168.0.0/16 --template lan-template --ack-authorized --out .\lan-hosts.md --json

# Stage 2: select hosts from the first report; this checks all TCP ports on those IPs
tbndx report --scope 192.168.0.0/16 --template lan-template --full-port-scan --hosts 192.168.0.10,192.168.0.20 --ack-authorized --out .\lan-ports.md
tbndx report --scope 192.168.0.0/16 --template lan-template --full-port-scan --hosts-file .\selected-hosts.txt --ack-authorized --out .\lan-ports.md
```

`--hosts` and `--hosts-file` are mutually exclusive. A host file contains one literal IPv4 address per line; blank lines and lines starting with `#` are ignored. The file is limited to 4 MiB/65,536 entries, and every selected address is checked against the same canonical `--scope` before any port probes are sent.

### Checkpoint, resume, CSV export and lease enrichment

A scan that stops at a budget can continue later. `--checkpoint <file.json>` writes the hosts that already finished while the stage runs; `--resume <file.json>` skips every address the previous run already probed and merges the saved results into the new report. `--csv <file.csv>` writes the scan result as spreadsheet-ready CSV with the hostname, per-NIC addresses, MACs, open ports, services, hosted domains, SNMP status and detail, device type and DHCP lease columns. `--dhcp-server <host>` adds the lease name, state and expiry of the matching hosts.

```powershell
# First run writes a checkpoint
tbndx report --scope 192.168.0.0/16 --budget-profile conservative --ack-authorized --checkpoint .\scan-checkpoint.json

# Later run continues where the budget stopped
tbndx report --scope 192.168.0.0/16 --budget-profile conservative --ack-authorized --resume .\scan-checkpoint.json --csv .\scan.csv
```

The checkpoint records the scope and stage it belongs to; a resume with a different scope or stage is ignored rather than mixing results. A damaged checkpoint file is ignored instead of aborting the scan.

### Port order and background continuation

The complete discovery stage does not start at port 1. It first probes a prioritized list of the 100 ports that servers and management interfaces use most often (SSH, HTTP(S), SMB, RDP, DNS, SQL, Redis, printers and so on), so the useful result appears within seconds. The remaining 65,435 ports are swept afterwards while the workbench keeps running in the background. The interface receives a progress update every 100 ports with the number of ports scanned, the ports found open so far and the attempts used, and the host list is refreshed in place.

The sweep runs with a short connect timeout and a bounded number of concurrent connects per host. Ports that time out are collected; when a host shows only a small number of filtered ports, those are retried once with a longer timeout and confirmed as open when they answer, so a slow service is not reported as closed. A host that filters thousands of ports is reported as filtered instead of being retried port by port.

### Directory enrichment

`--domain <dns-domain>` adds Active Directory identity to the scanned hosts. The directory name, NetBIOS name, operating system and organizational unit of the matching computer objects are shown in the report next to the lease evidence. The lookup is the same read-only paged LDAP query that `tbndx inventory --source ad` uses, with the optional `--dc` and `--credential-target` options.

### Service identification

Open ports are reported as a service name, and the scanner reads a short banner from the ports that announce one (SSH, SMTP, FTP, POP3, IMAP) to capture the real product version, for example `22/ssh:2.0-OpenSSH_for_Windows_9.5`. The banner probe only reads what the service sends on connect; it never sends application data, and each read consumes one attempt from the scan budget. Web ports are identified from the response headers with a single HEAD request, which yields the server banner such as `443/https:nginx/1.26.1`.

Hostnames are reverse-DNS results; remote hosted-domain candidates come from certificate SANs on the template's `tlsInspectionPorts`. Local IIS host bindings are read when the WebAdministration module is available. The scanner's own IPs are grouped by local NIC. For remote devices, SNMPv2c IF-MIB/IP-MIB responses group addresses, interface names and MACs by the target's NIC when available (the SNMPv2c walk is capped at 32 address rows per target); otherwise the report falls back to the scanned IP and scanner-side neighbor-cache evidence, which may not reveal the target's other NICs. For SNMPv2c, the template's `snmpV2CredentialTarget` names a Windows Generic Credential whose password field contains the community string; the template stores only the target name. SNMPv3 supports unauthenticated USM discovery plus an optional `authPriv` exchange using SHA-1 authentication and AES-128 privacy; set `snmpV3AuthCredentialTarget` and `snmpV3PrivacyCredentialTarget` (both required together) to Windows Credential Manager target names whose user name is the SNMPv3 security name. The report states whether authPriv was attempted and whether authentication was confirmed, and it never prints the passphrase. SNMPv3 interface-table collection is not implemented, so per-NIC grouping still relies on SNMPv2c IF-MIB. The template structure is defined in `schemas/scan-template.schema.json`. Each row distinguishes an SNMP version response from a version not checked because the budget or credentials prevented a probe. Device type is heuristic from reverse names, SNMP system description and port evidence; it stays `Unknown` when evidence is insufficient. `--json` emits the standard redacted envelope.

## Desktop workbench

`src/NetDx.UI` is a Windows desktop front end over the same `tbndx` command line. It renders a parameter form for every tool, captures stdout and stderr live in a terminal pane, shows the exit status, and exports the result to text, Markdown or JSON.

The CIDR tab implements the two-step assessment flow:

1. **Quick discovery** runs `report --scope <cidr> --budget-profile quick --ack-authorized --json` and lists the responsive hosts.
2. **Complete discovery** sweeps TCP 1-65535 for the machines you tick, in one extended-budget invocation, and the interface updates as each machine finishes.

Both steps require an explicit canonical CIDR and the authorization checkbox. The workbench never discovers a scope, expands a range, or starts an active action on load.

```powershell
dotnet run --project src\NetDx.UI -c Release
```

The workbench drives the `tbndx` executable with an argument list (never a shell string) and kills the process tree on cancel. While a scan runs, the CLI writes one JSON progress record per completed host to stderr, each prefixed with `@@TBNDX_PROGRESS `; the workbench parses those records and ignores any other stderr text.

The CIDR tab also accepts a checkpoint file, a checkpoint to resume from and a CSV export path, so a budget-limited scan can be continued and exported without leaving the interface. The host list shows the detected services and versions as each machine finishes.

If the workbench fails to start, the exception is written to `%LOCALAPPDATA%\Toolbox-NetDx\workbench-crash.log`.

## Active one-host probe

`probe` is active; it requires an exact scope plus an acknowledgement. It never expands a CIDR or follows a discovered peer:

```powershell
tbndx probe --target 192.0.2.15 --scope 192.0.2.0/24 --ports 443,636 --ack-authorized --json
```

The scan acknowledgement and scope are appended to `%LOCALAPPDATA%\Toolbox-NetDx\active-probe-audit.jsonl` before connecting. Probe scope accepts an exact hostname/IP or CIDR; when using CIDR, target must be a literal IP within that range. Max 256 ports and 30-second per-connect timeout. TCP connect results distinguish open, refused, timed out/filtered, unreachable, and DNS failure. No raw SYN packets or elevated privileges are involved.

## Nagios/Icinga checks

Checks operate on exactly one explicit target and emit the plugin contract directly to stdout: exit `0/1/2/3`, first-line status, and perfdata. They do not run a sweep:

```powershell
tbndx check --type tcp --target db01.corp.example --port 1433 --warning-ms 250 --critical-ms 1000
tbndx check --type http --target https://api.example/health --warning-ms 500 --critical-ms 2000
tbndx check --type dns --target api.example --dns-type A
tbndx check --type tls --target api.example --port 443
```

A typical line is:

```text
TCP OK - db01.corp.example:1433 connected in 38.4 ms | time=0.0384s;0.25;1;0;
```

The service reports TCP refusal separately from timeout/filtering. DNS uses the Windows DNS Client by default (honors NRPT/split DNS); `tbndx dns --server <ip>` directly queries a chosen resolver using UDP.

## Deliberately deferred

No broker service, WinDivert/Npcap packet capture, ETW capture, HTML report, MCP server, CIDR expansion, or fleet monitor is included in this implementation slice. The desktop workbench is included and drives the same command line. Nagios/Icinga remains responsible for recurring fleet scheduling and alerting.
