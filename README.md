# NetworkDX

Windows 10/11 x64 · .NET 10 · MIT

NetworkDX is the Toolbox family's native network diagnostics workbench. Start it from a source checkout with `dotnet run --project src/NetDx.UI -c Release`. The portable and installed workbench executable is `Toolbox-NetDx.Workbench.exe`; its companion command remains `tbndx`.

![NetworkDX workbench in Night mode](docs/previews/workbench-night.png)

[Day mode](docs/previews/workbench-day.png) · [Suite integration plan](docs/suite-integration.md) · [Existing-tool enhancements](docs/existing-tools.md) · [Candidate tools](docs/tool-ideas.md)

Toolbox-NetDx is a CLI-first Windows network diagnostic and inventory tool in the `toolbox-project` family. The command and executable are named `tbndx`. This early release candidate includes Windows adapter/route inspection, DNS diagnostics, HTTP/TLS timing, layered diagnosis, passive Tailscale/AD inventory, single-target TCP probes, and Nagios/Icinga checks.

## What works today

By default, commands print human-readable text. Add `--json` to get the structured envelope for automation; Nagios/Icinga `check` prints its plugin-format line by default.

- `tbndx doctor` — inspect runtime and optional component availability.
- `tbndx adapters` — inspect active Windows network adapters, addresses, gateways, DNS servers, MACs and MTUs.
- `tbndx route get <ip>` — ask Windows which route, source address, interface and next hop it will use.
- `tbndx http <url>` — report DNS preflight, connect, TLS, server-wait and total timings plus HTTP status.
- `tbndx tls <host>` — inspect protocol, cipher suite, ALPN, certificate identity/validity and chain errors without sending application data.
- `tbndx diagnose <url>` — walk interface → DNS → route → port → TLS → HTTP and identify the first failing layer; requires exact `--scope` plus `--ack-authorized`.
- `tbndx report <url>` — combine host/adapter context and layered diagnosis into a redacted Markdown report (stdout or `--out`); like `diagnose`, it requires an exact `--scope` and `--ack-authorized`.
- `tbndx report --scope <ipv4-cidr>` — discover hosts in an explicit range with a bounded template; full TCP 1–65535 scans are a separate `--full-port-scan --hosts ...` stage and require the same acknowledgement. Budget profiles are `quick`, `conservative` and `extended`.
- `tbndx report --scope <ipv4-cidr>` also streams progress: each completed host is written to stderr as one `@@TBNDX_PROGRESS ` JSON record, so long scans can be followed live.
- `tbndx report --scope <ipv4-cidr> --checkpoint <file.json>` / `--resume <file.json>` — write and reuse a checkpoint so a scan that hit its time or attempt budget can continue instead of restarting.
- `tbndx report --scope <ipv4-cidr> --csv <file.csv>` — export the scan result as spreadsheet-ready CSV, and add `--dhcp-server <host>` to enrich the hosts with DHCP lease name, state and expiry.
- Discovered ports are reported with a service name and, where the service announces one, the real product version read from its banner (for example `22/ssh:2.0-OpenSSH_for_Windows_9.5`) or, for web ports, from the response headers.
- The complete discovery stage probes a prioritized list of the 100 most common ports first and then continues through the remaining range in the background. The workbench receives an update every 100 ports with the ports found so far, and the host list is refreshed while the sweep continues.
- `tbndx report --scope <ipv4-cidr> --domain <dns-domain>` adds Active Directory identity (directory name, NetBIOS name, operating system, OU) to the scanned hosts, next to the optional DHCP lease evidence.
- `tbndx templates list|import|export` — manage user JSON scan templates in `%LOCALAPPDATA%\Toolbox-NetDx\scan-templates`; templates hold scan settings and Credential Manager target names, never secrets.
- `tbndx dns <name>` — query through the Windows DNS Client (so NRPT/split DNS is respected); `--server <ip>` sends a direct UDP DNS query. Supports common record types, TTL, CNAME chain, typed RDATA, and JSON output.
- `tbndx inventory --source tailscale` — passively reads `tailscale status --json`, correlates the local host, reports visible devices, owners, routes, classifications/confidence and conflicts.
- `tbndx inventory --source arp` — passively reads the local Windows neighbor cache, correlates by IP, and reports known MAC addresses; it does not scan or probe peers.
- `tbndx inventory --source dhcp --dhcp-server <hostname-or-ip>` — reads DHCPv4 leases from exactly one named Windows DHCP server. `--source all` includes DHCP only when `--dhcp-server` is explicitly supplied.
- `tbndx inventory --source ad --domain <domain>` — read-only paged LDAP inventory with Negotiate/Kerberos. Optional `--dc` supports a controller reachable by DNS name or Tailscale IP. On a domain-joined host it uses the current Windows login; on a workgroup host, an explicitly named Windows Credential Manager Generic Credential can be used with `--credential-target`.
- `tbndx inventory --csv <path>` — RFC 4180 CSV with UTF-8 BOM and spreadsheet formula-injection protection.
- `tbndx probe` — one explicit target and explicit `--scope`; requires `--ack-authorized`, records the authorization and scope locally, and never expands a CIDR or pivots to peers.
- `tbndx check --type tcp|http|dns|tls` — one-target Nagios/Icinga plugin output with status, exit code, and performance data.
- Desktop workbench (`src/NetDx.UI`) — a Windows front end over the same command line: a parameter form for every tool, live stdout/stderr capture, the two-step network discovery flow (quick discovery, then complete discovery for selected hosts), and report export to text, Markdown or JSON.

See [docs/inventory-quickstart.md](docs/inventory-quickstart.md) for the Tailscale + AD workflow and safe probe examples.

## What is deliberately not in this release candidate

No privileged broker/service, Nmap integration, raw SYN scan, packet capture, ETW, WinDivert/Npcap, HTML report, MCP server, offline OUI vendor database, DHCP auto-discovery, or recurring monitoring scheduler. The ARP source reads only the local Windows neighbor cache; DHCP queries are read-only and require an explicitly named server. Inventory does not scan networks and is not a complete network scanner. Fleet scheduling and alerting remain the responsibility of Nagios/Icinga.

## Build from source

Requirements: .NET 10 SDK, Windows x64, and (for tests) NuGet access on first restore.

```powershell
dotnet restore src/NetDx.sln
dotnet build src/NetDx.sln -c Release
dotnet test src/NetDx.Tests/NetDx.Tests.csproj -c Release

dotnet run --project src/NetDx.Cli -c Release -- --version
dotnet run --project src/NetDx.Cli -c Release -- doctor --json
```

Build a self-contained portable Windows x64 executable:

```powershell
./packaging/publish.ps1 -OutputRoot artifacts\toolbox-netdx-rc1.0.2
```

The script produces a versioned self-contained publish directory and portable ZIP under `artifacts/`, plus an unsigned per-user MSI installer and `SHA256SUMS.txt` under `artifacts/release/`. It builds both formats locally; it does not publish externally. Supply `TOOLBOX_NETDX_SIGN_CERT_THUMBPRINT` only when a trusted code-signing certificate is installed and available.

**Before a signed public release:** provide a trusted Authenticode certificate. The current candidate is an unsigned preview as approved; its .NET runtime notices are included. Windows 11 and a real AD domain still need validation. The MSI installs the CLI and the desktop workbench per user; it installs no broker/service.

## Privacy and safety

- No telemetry or automatic upload. Network traffic is generated only for the explicit DNS/HTTP/TLS/TCP checks or configured AD inventory.
- JSON envelopes pass through recursive redaction. Do not share inventory exports publicly without reviewing hostnames, usernames, addresses and findings.
- AD passwords are never accepted as command-line arguments. Use the current Windows logon token or an entry stored in Windows Credential Manager.
- Active `probe` requires an explicit target, scope and acknowledgement. Only test systems you are authorized to assess.
- The public release candidate is not code-signed yet. Windows SmartScreen may warn until a publisher certificate is supplied and used by the release pipeline.

## License

MIT. See [LICENSE](LICENSE). Third-party runtime dependencies and their notices are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
