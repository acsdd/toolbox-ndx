# Wave 1 Scope — "Swiss Army Knife" of Modern Network Debugging

**Status:** Draft for review (rev 4 — OS support policy added: Win10 + Win11 full, Win7/8.x placeholder)
**Date:** 2026-11-08
**Product shape:** native Windows app + CLI. No WSL, no Docker, no bundled Linux VM.
**Target framework:** .NET 10 (LTS, supported to 2028-11-14)
**Reference model:** [hyperbutler](https://dev.to/higangssh/i-built-a-lightweight-docker-engine-for-windows-no-wsl-322-mib-idle-4702) — for its **security architecture**, not its container engine.

---

## 1. Decided

| Decision | Outcome |
|---|---|
| Architecture | **A — native + privileged helper service.** No container, no Hyper-V, no Linux toolbox. |
| Install model | **Both.** Portable core (zero install) + optional service that unlocks the elevated tier. |
| Primary persona | **SRE / network engineer.** |
| Workflow weight | **~70% deep forensics on one broken host, ~30% continuous probing.** Constant fleet sweeping is already covered by Nagios/Icinga. |
| OS support | **Windows 10 + Windows 11: full support. x64 only.** Windows 7 / 8.x: **dropped** — no legacy target. See §9. |
| Target framework | **.NET 10 (LTS).** .NET 8 reaches EOL on 2026-11-10 — two days out, so it is not a viable target. |
| Discovery module | **In scope.** Wave 1 = inventory & attribution from identity sources (Tailscale, AD, DNS, DHCP, ARP). Wave 2 = active sweep + port scan + banner ID. See §4. |
| Stack | **WPF on .NET 10, x64.** Decided in ADR-001. |
| Capture driver | **WinDivert 2.2** bundled (LGPL, pre-signed); Npcap opportunistic. Decided in ADR-001. |
| Product/command | **Toolbox-NetDx**, in the `toolbox-project` family; CLI/executable **`tbndx`**. Internal `NetDx.*` namespaces remain unchanged. |

### What the workflow split changed

The 70/30 forensic weighting is the most consequential input so far, and it cut one planned feature and promoted three others:

- **Continuous Probe + Baseline is deleted.** No baseline database, no run loop, no diff engine, no alert hooks, no scheduler. Building a monitoring product would duplicate Nagios.
- **Continuous probing is rebuilt as a Nagios/Icinga plugin surface.** A check command emitting the standard plugin contract — exit `0` OK / `1` WARNING / `2` CRITICAL / `3` UNKNOWN, a human-readable first line, and long-format performance data (`label=value[UOM];warn;crit;min;max`) for graphing. The SRE's existing config management (Ansible/Puppet/Chef) then deploys it fleet-wide for free.
- **Capture-on-demand + built-in triage, the live socket map, and evidence export move up to near the top** — they are the 70%.
- **The multi-target reachability matrix drops in relative priority.** Nagios drives the sweeping; we only need to be callable per-target.

---

## 2. Architecture — decided, with the reasoning retained

The requester proposed "a tiny docker engine and a container with nmap and other tools that cry for admin". The instinct was right — bundle the privileged tooling so the main app stays clean and unprivileged. The container is the wrong mechanism **on Windows**, for structural reasons:

| Constraint | Consequence for a container-based design |
|---|---|
| **Windows containers do not support privileged containers** (per Kubernetes docs) | A container cannot be handed the raw-socket capability it would need. The container does not solve the privilege problem. |
| **Process isolation** requires Windows Server 2022/2025; on Win10/11 Pro/Enterprise it is explicitly *dev/test only*, needs `--isolation=process`, and the container kernel must match the host | Windows Server is not where SREs run their laptops. |
| **Hyper-V isolation** requires the Hyper-V role, SLAT, VT-x, DEP, BIOS virtualization, and **Hyper-V Administrators** group membership | Frequently unavailable or policy-blocked on managed enterprise laptops. |
| **Windows Server Containers are not a security boundary** (MSRC) | The isolation guarantee people assume from "container" does not hold for process isolation. |
| Base image size (servercore, multiple GB) + host OS must be on C: | Destroys the low-footprint premise. |
| Real Linux tooling (`tcpdump`, `dig`, `mtr`) still needs WSL2 or a Hyper-V Linux VM | Contradicts the no-WSL constraint, or reintroduces the VM. |

**The unlock:** we do not need our own driver signing. WinDivert and Npcap both ship *pre-signed* drivers (Npcap's is EV-signed and countersigned by Microsoft). Npcap already ships `NpcapHelper.exe`, which elevates a single operation via UAC — the industry precedent for the helper pattern. And `nmap.exe` / `npping.exe` / `ncat.exe` exist as standalone Windows binaries. The tools are not missing on Windows; they are present and needing exactly one thing: a privileged broker.

The hyperbutler lessons transfer onto the broker: a fixed set of **typed requests** (no caller-supplied paths or command lines), identity taken from the pipe and never from the message, refusal to touch other users' data, SHA-256 verification of bundled assets, read-only by default with explicit escalation, bounded and redacted output, and `doctor` / `diagnose` commands.

### 2.1 The fact that defines the portable/service split

**Npcap does not restrict capture to Administrators by default.** The installer option *"Restrict Npcap driver's access to Administrators only"* is **off** by default, so any user process can open a capture device on a machine where Npcap is installed. WinDivert by contrast requires Administrator for `DivertOpen()` and returns `ERROR_ACCESS_DENIED` otherwise.

Consequence: on an SRE machine that already has Npcap — very common — an **unelevated portable build can capture packets**. The service is *not* the gateway to capture; it is the gateway to the things that need SYSTEM.

### 2.2 Capability matrix by deployment mode

| Capability | Portable (unelevated, no install) | Portable + existing Npcap | Service installed (SYSTEM broker) |
|---|---|---|---|
| Adapter & route map | Yes | Yes | Yes |
| Effective route lookup | Yes | Yes | Yes |
| DNS Explorer / DoH / DoT | Yes | Yes | Yes |
| HTTP phase timing | Yes | Yes | Yes |
| TLS & certificate inspector | Yes | Yes | Yes |
| Proxy / VPN / split-DNS reality check | Yes | Yes | Yes |
| Multi-target reachability (connect scan) | Yes | Yes | Yes |
| Nagios / Icinga check surface | Yes | Yes | Yes |
| Evidence export | Yes | Yes | Yes |
| **Capture on demand** | **No** — no driver | **Yes** — Npcap, unelevated | Yes — Npcap or WinDivert |
| **Built-in triage** | **No** | Yes | Yes |
| Loopback capture | No | Npcap needs its Loopback Adapter | **Yes** — WinDivert sees loopback natively |
| Socket map, own processes | Partial | Partial | Yes |
| Socket map, other users' processes | No | No | Yes |
| ETW session (`netsh trace`, `pktmon`) | No | No | Yes |
| Raw-socket SYN scan | No | No | Yes |
| Admin-only cmdlets (firewall rules, adapters) | No | No | Yes |
| Layered orchestrator | Unelevated layers only | Full | Full |

When no capture driver is present at all, the portable tier must say so clearly and point at install guidance — never fail silently.

---

## 3. Wave 1 capability list (forensics-first)

Ordered by build dependency. "Elev." = requires elevation. Tier A is the 70%, Tier B is the 30% plus fleet integration, Tier C is the privilege infrastructure, Tier D is the discovery & inventory module (see §4).

### Tier A — the forensics core

| # | Capability | Mechanism | Elev. | Notes |
|---|---|---|---|---|
| 1 | **Headless CLI core** | `tbndx` over `NetDx.Core`; `--json` on every command; stable exit codes `0` ok / `1` diagnostic failure / `2` usage / `3` partial; no GUI dependency | No | The foundation — everything below is scriptable only if this lands first. |
| 2 | **Capture on demand** | WinDivert (pre-signed, sees loopback, admin only) or Npcap (pre-signed, passive, unelevated-capable); pcapng output so Wireshark/tshark can open it | Partial | Per the matrix: works unelevated with Npcap present; WinDivert path needs the service. |
| 3 | **Built-in triage** | Our own analysis of the capture: top talkers (bytes/packets per direction), protocol/port histogram, TCP retransmit + RST/FIN counts, DNS query/response summary incl. failures, TLS SNI and cert subjects; heuristics (refused spike, TLS handshake with no application data, DNS failures clustered on one resolver) | No | **The differentiator is not the capture — Wireshark exists. It is answering "what happened" without leaving the tool.** Also emit a JSON triage result alongside the pcapng. |
| 4 | **Live Socket Map** | `Get-NetTCPConnection` / `Get-NetUDPEndpoint`; PID → `Process` for name/path; live refresh | Yes for other users' | "What is this box talking to, and who owns that connection" is the first question in most incident calls. |
| 5 | **DNS Explorer** | Hand-rolled DNS wire format over `UdpClient` (no dependency, no privilege); `System.Net.Dns` for system-resolver comparison; all RR types, TTL, CNAME chain, per-resolver targeting | No | `nslookup` and `Resolve-DnsName` are weak; `dig` does not exist on Windows. |
| 6 | **Encrypted DNS Comparator** | DoH via `HttpClient` (RFC 8484 JSON); DoT via `SslStream` :853; DNSSEC via DO-bit raw query + AD flag | No | Answers "is my resolver lying / stripping DNSSEC / intercepting". No Windows built-in addresses it. |
| 7 | **HTTP Phase Timing** | `SocketsHttpHandler.ConnectCallback`; .NET 8 `System.Net.Http` meter (`dns_duration`, `connect_duration`, `tls_duration`, `request_duration`); redirect chain | No | "Slow only in .NET" is a daily ticket. Windows ships no `curl -w` equivalent. |
| 8 | **TLS & Certificate Inspector** | `SslStream.AuthenticateAsClient`; `SslProtocol`, `NegotiatedCipherSuite`; ALPN via `SslClientAuthenticationOptions.ApplicationProtocols`; `X509Chain` + `X509ChainStatusFlags.PartialChain` | No | Reproduces `openssl s_client` on Windows, which does not exist natively. Catches the missing-intermediate bug ("works in Chrome, fails in curl/.NET"). |
| 9 | **Proxy / VPN / Split-DNS Reality Check** | `netsh winhttp show proxy`; WinINET registry under HKCU **and** HKLM policy; `Get-VpnConnection`; `Get-DnsClientNrptPolicy -Effective` | No | The most under-served Windows debugging problem. Windows keeps **two independent proxy configs** (WinHTTP machine-level, WinINET per-user) plus PAC plus NRPT plus VPN routes; checking one is why proxy bugs look unreproducible. |
| 10 | **Adapter & Route Map + effective route** | `Get-NetAdapter`, `Get-NetIPConfiguration`, `Get-NetIPInterface`, `Get-NetRoute`; `Find-NetRoute -RemoteIPAddress`; `GetBestRoute2` fallback | No | Multiple active VPN/virtual/Wi-Fi adapters fighting over the route table is the #1 Windows network bug. Windows has no `ip route get`. |
| 11 | **Evidence Export ("diagnose")** | Bundle outputs into a zip; redaction applied before writing; `doctor` health check alongside | No | SREs hand off to other teams. Output routinely contains internal hostnames, tokens in URLs, cert subjects. Redaction-before-write is a correctness requirement. |

### Tier B — reach and fleet integration

| # | Capability | Mechanism | Elev. | Notes |
|---|---|---|---|---|
| 12 | **Nagios / Icinga check surface** | `tbndx check --target ... --type http\|tcp\|dns\|tls`; exit `0/1/2/3`; long-format output; perfdata per check type | No | Replaces the deleted baseline engine. Standard plugin contract so Ansible/Puppet/Chef deploys it fleet-wide. Perfdata is what makes the SRE's existing graphing work. |
| 13 | **Multi-target reachability matrix** | `Socket.ConnectAsync` per target; `SocketException` codes → **refused** (nothing listening) vs **filtered** (firewall) vs **unreachable**; `Ping`; bounded concurrency | No | Lower priority than capture now, but it is the per-target primitive the Nagios checks compose from, and refused-vs-filtered is the distinction that decides "my app vs. the firewall". |
| 14 | **Layered Diagnosis Orchestrator** | Composes Tier A into one ordered run: interface → route → DNS → port → TLS → HTTP; reports the **first** failing layer with evidence plus the full layer timeline | No | **This is the product's thesis.** One command or click names the first thing that broke. |

### Tier C — privilege infrastructure

| # | Capability | Mechanism | Elev. | Notes |
|---|---|---|---|---|
| 15 | **Helper service (broker)** | Windows service (LocalSystem) + named pipe; client impersonation; **fixed typed operations only** — no caller-supplied paths or command lines; read-only by default with explicit escalation; SHA-256 verification of bundled assets; lease model | Yes | Unlocks: other-users' socket map, ETW sessions, raw-socket SYN scan, admin cmdlets, WinDivert capture, loopback. Small, auditable, hyperbutler-shaped. |

---

## 4. Discovery & Inventory — "figure out what is what"

A separate module, `NetDx.Discovery`, answering a different question from the diagnostic core: not *"why did this fail"* but *"what is everything on my networks, and who owns it"*.

### 4.1 The wedge

Nmap tells you what's open. We tell you **whose it is, what it should be, and whether reality matches the record** — using identity sources that already exist on the network (Tailscale, Active Directory, DNS, DHCP, ARP) rather than guesswork from banners.

### 4.2 Layer 1 — authoritative identity sources (wave 1, passive, unelevated)

| Source | Mechanism | Yields |
|---|---|---|
| **Tailscale tailnet** | `tailscale status --json` → `Self`, `Peer`, `User`, `CurrentTailnet` | Device name (`HostName`, `DNSName`), OS, **owner** (`User` map → `LoginName`, `DisplayName`), `Tags` (`tag:prod`, `tag:server`), v4 + v6 (`TailscaleIPs`), `Online` / `LastSeen`, `Active`, direct-vs-relay (`CurAddr` vs `Relay`), exit nodes (`ExitNode`, `ExitNodeOption`), `PeerAPIURL`, and — crucially — `AllowedIPs` / `PrimaryRoutes`, which expose **subnet routers**: peers advertising routes beyond their own address, i.e. the tailnet's routed network map. Bonus: `tailscale netcheck` (UDP/UDP6, IPv4/IPv6, NAT mapping, nearest DERP). |
| **Active Directory** | DC discovery via `DsGetDcName` (Netapi32 P/Invoke); LDAP via `System.DirectoryServices.Protocols` with `NetworkCredential` + `AuthenticationTypes.Negotiate` → **uses the logged-in domain user's existing Kerberos ticket — no password prompt** | Computer objects (`(&(objectCategory=computer)(objectClass=computer))`) with `dNSHostName`, `distinguishedName` (→ OU path = org location), `name` (NetBIOS), `operatingSystem`, `operatingSystemVersion`, `description`, `serialNumber`, `lastLogonTimestamp`, `whenCreated`, **`managedBy` (owning user/group DN)**, `ipv4Address`, `location`, `department`, `objectGUID`. |
| **AD-integrated DNS SRV records** | DNS queries against the domain zone | **Enumerates the entire domain service topology without scanning a single port.** `_ldap._tcp.dc._msdcs.<domain>` and `_kerberos._tcp.dc._msdcs.<domain>` → all DCs; `_ldap._tcp.<domain>` / `_kerberos._tcp.<domain>` → domain members; `_mssql._tcp.<domain>` → SQL Servers; `_http._tcp.<domain>` / `_https._tcp.<domain>` → IIS; `_sip._tcp.<domain>` → Teams/Lync; `_autodiscover._tcp.<domain>` → Outlook. |
| **Split-DNS map** | `Get-DnsClientNrptPolicy -Effective` | Which resolver *should* answer which namespace — needed to interpret DNS results correctly. |
| **DNS** | PTR for candidate IPs, FCrDNS validation, which resolver answered | Forward/reverse agreement; a mismatch is itself a finding. |
| **ARP / neighbor table** | `Get-NetNeighbor` | MAC ↔ IP ↔ state; MAC → **OUI vendor lookup** from a vendored local database (offline-first — an enterprise diagnostic should not phone home). |
| **DHCP leases** | `Get-DhcpServerv4Lease` where reachable; AD-integrated DHCP otherwise | IP ↔ hostname ↔ MAC ↔ client-id. Often not permitted — degrade gracefully. |
| **Local host** | `Win32_ComputerSystem`, `Win32_OperatingSystem` | The scanner itself, as a baseline record. |

### 4.3 Layer 2 — active discovery (wave 2, broker-backed)

Host liveness sweep over CIDR (ICMP plus TCP connect against a candidate-port list), port scan, banner grab, service identification, and LLDP/CDP neighbour discovery to map switch-adjacent devices. SYN scans and LLDP need raw sockets → the broker. **Wave 2, not wave 1.**

### 4.4 Layer 3 — entity resolution (the "figure out what is what" layer)

One physical device appears as several observations: a Tailscale peer (`100.64.x`), a LAN IP + MAC from ARP, an AD computer object, a DNS PTR name.

- Correlation keys, in priority order: AD `dNSHostName` / `name` ↔ Tailscale `HostName` / first label of `DNSName` ↔ DNS PTR first label ↔ AD `ipv4Address` field ↔ DHCP lease ↔ MAC↔IP from ARP.
- Every link and every field carries a **confidence score**. Conflicting evidence is surfaced as a conflict, never silently resolved.
- **Classification**: server / workstation / printer / NAS / hypervisor / load-balancer / IoT / container host — from AD `operatingSystem`, Tailscale `OS`, hostname conventions, banner text, OUI vendor, and port profile.

### 4.5 Findings, not just a list

The inventory asserts against reality and reports discrepancies:

- AD object exists but the host does not respond → stale object, or a machine decommissioned but never removed from AD.
- Host responds but has no AD object → unmanaged device, shadow IT, or a lab box.
- **Duplicate NetBIOS names** across OUs → causes auth, DNS and SMB failures that look inexplicable.
- Tailscale peer offline for N days → stale device, expired node key.
- **Overlapping subnet routes advertised by two Tailscale subnet routers** → ambiguous routing; a genuinely nasty and hard-to-diagnose failure.
- Certificate on an AD host within 30 days of expiry.
- AD OU / description contradicts actual role (a "server" object running as a laptop).
- Device reachable from a network it should not be reachable from.

### 4.6 Credential model

- **Default: the current user's Kerberos ticket.** `NetworkCredential` + `AuthenticationTypes.Negotiate` → no password prompt, no credential storage.
- Explicit credentials optional, for cross-domain or non-domain-joined hosts. If persisted, they go to Windows Credential Manager / DPAPI — never plaintext config.
- **If the DC is unreachable, diagnose it with what we already have.** The effective-route lookup and the proxy/VPN/split-DNS checks (§3, #9 and #10) explain "the DC is at 10.x.x.x but your VPN routes don't include it". The discovery module reuses the core engine rather than duplicating it.

### 4.7 Scope, authorization, and safety (non-negotiable)

- Active scanning requires an explicit `--scope` (CIDR lists, host lists, or a named source such as `tailscale` / `ad-domain`). The tool **never widens scope from a discovered host — no pivot**.
- An explicit authorization acknowledgement is recorded with every scan, alongside a scan log.
- Conservative rate limits and connection budgets. No brute force, no authentication attempts.
- Layer 1 sources are read-only queries against infrastructure the operator already administers.

### 4.8 Output

JSON inventory (device records with observations, confidence, classification, findings), CSV for spreadsheet handoff, and an HTML report — `--json` consistent with the rest of the tool. The inventory also feeds the layered orchestrator: *"AD SRV records say this is a SQL Server, but 1433 is closed and the machine is only reachable over Tailscale as a tagged peer"* becomes one layered finding.

---

## 5. Explicitly excluded from wave 1

| Excluded | Why |
|---|---|
| **Baseline database, run loop, diff engine, alert hooks, scheduler** | Nagios/Icinga already do this. Building it would duplicate the customer's existing tooling. |
| **Fleet-sweep dashboard / multi-host comparison UI** | Same reason — Nagios drives the sweeping. |
| TLS MITM proxy (intercept/decrypt HTTPS) | Installs a root CA into the machine trust store — a privileged, security-sensitive mutation. High trust cost for a diagnostic tool. |
| Raw SYN port scanner | The broker can carry it in wave 2; wave 1 ships connect-scan semantics with refused/filtered distinction, which covers the diagnostic need. |
| Load / stress testing (k6-style, iperf3) | Different product category; `iperf3` exists as a standalone binary. |
| Bandwidth throughput measurement | Needs a cooperating peer; outbound speed tests measure the internet, not the thing being debugged. |
| SNMP / syslog / flow collection | Infrastructure monitoring, not debugging. |
| Wi-Fi survey, channel analysis, BSSID mapping | Needs `WlanApi` native binding plus location permission; separate product. |
| BGP / OSPF / routing-protocol inspection | Network-device domain, not endpoint. |
| Application-level profiling (allocations, GC, thread stacks) | Overlaps Profilers/dotnet-trace. |
| Linux container / toolbox image | Windows privileged containers are unsupported and Linux containers need WSL2. Contradicts the constraints. Revisit only if Linux tooling parity is demanded. |

---

## 6. Cross-cutting requirements (gates, not capabilities)

- **Shared engine, four shells.** `NetDx.Core` owns every diagnostic. CLI, GUI, helper service and a future MCP server are thin wrappers. The GUI never reimplements a check.
- **Target .NET 10, never .NET 8.** .NET 8 reaches end of support on 2026-11-10. Build on .NET 10 APIs (`NegotiatedCipherSuite`, `SslClientAuthenticationOptions.ApplicationProtocols`, the `System.Net.Http` phase metrics).
- **OS capability gating.** Every OS-specific API sits behind a capability abstraction, so a legacy Win7/8 build is additive rather than a refactor. See §9.
- **Discovery reuses the core engine.** `NetDx.Discovery` consumes the same routing, DNS, HTTP and TLS engines — no duplicated network logic, no second result model.
- **No plaintext credential storage, anywhere.** Domain access defaults to the current Kerberos ticket; anything persisted goes to Windows Credential Manager / DPAPI.
- **Offline-first.** OUI vendor data, service fingerprints and classification rules are vendored locally. An enterprise diagnostic must not phone home.
- **`--json` everywhere**, bounded output, stable schema. This makes the wave-2 MCP surface free.
- **Redaction applied to all output**, not only exports — secrets in headers and URLs must never reach stdout unredacted.
- **No third-party runtime *libraries* in wave 1.** DNS wire format, HTTP timing, TLS inspection and traceroute are all implementable on the BCL. Vendored *binaries* (nmap, capture driver) are a separate question from vendored libraries.
- **DPI-aware, themed, keyboard-navigable, accessible** shell, per team WPF standards.

---

## 7. Risks to validate early

| Risk | Mitigation |
|---|---|
| Service install friction on managed laptops (some orgs block service installs outright) | Portable tier covers most of Tier A; the service is an opt-in upgrade, and the capability matrix is published so the user knows exactly what they get and what they lose. |
| AV/EDR flags the broker or the vendored driver | Prefer the countersigned Npcap driver; give the service a stable signed identity; never write to arbitrary paths; keep the typed-operation surface small and auditable. |
| Capture on a locked-down host with no driver and no admin | Detect and report honestly with install guidance — never silently degrade. |
| Built-in triage scope creep toward reimplementing Wireshark | Hard cap: top talkers, protocol histogram, TCP retransmit/RST counts, DNS summary, TLS SNI, and a small heuristic set. Everything else is "open in Wireshark". |
| `IcmpSendEcho2Ex` TTL behavior and hop identity may not behave as assumed | Spike in the first three days; if it fails, traceroute degrades to wrapped `tracert`. |
| Exact TCP-vs-TLS phase timing accuracy varies across .NET versions | `ConnectCallback` + metrics, with a hand-rolled connect fallback for exact separation. |
| WinINET registry read misses policy-driven PAC | Also read HKLM policy keys and the active `AutoConfigURL`; document the gap rather than guessing. |
| Nagios plugin contract drift from the installed plugin version | Target the long-standing standard contract (exit codes, first line, perfdata) and verify against the customer's actual Nagios/Icinga version early. |
| Windows 10 1607/1809 LTSC is claimed as first-class but is effectively untestable in a normal test environment | Either rent/borrow an LTSC host for CI, or drop 1607 from the "full support" claim and state the supported floor precisely. Also note Win10 Home/Pro 22H2 falls outside Microsoft's servicing commitment. |
| .NET 8 EOL lands 2026-11-10, mid-development | Target .NET 10 from the first commit. Do not let a template or an inherited project default to .NET 8. |
| Discovery module touches other people's hosts | Layer 1 is read-only against infrastructure the operator already administers. Active scanning (Layer 2) requires an explicit `--scope`, an authorization acknowledgement recorded in a scan log, rate limits, and a hard no-pivot rule. |
| AD access denied or DC unreachable on a non-domain-joined host | Default to the current Kerberos ticket; fall back to explicit credentials; when the DC cannot be reached, reuse the existing route/proxy/VPN diagnostics to explain why instead of failing opaquely. |
| Hybrid / multi-trust AD, or split-DNS that routes only some namespaces to the DC | Enumerate multiple domains explicitly; read `Get-DnsClientNrptPolicy -Effective` to know which namespaces resolve where; report partial results with per-source coverage rather than a single pass/fail. |
| OUI vendor database size and licensing | Vendor a trimmed, offline dataset with a clear licence; keep it optional — classification must degrade to "unknown vendor" rather than break. |
| Tailscale JSON schema changes across client versions | Parse defensively into a minimal struct with every field optional; tolerate a missing `Peer` map or renamed fields without failing the whole run. |

---

## 8. Resolved — see ADR-001

All previously-open items are closed in **[adr-001-wave1.md](adr-001-wave1.md)**, which is the authoritative wave-1 decision record:

1. **Stack** — **WPF on .NET 10**, x64 only. WinUI 3 rejected (its Windows 10 1809 floor is above our 1607 commitment); Tauri/Electron rejected (a second language and runtime for the same product, and Electron's footprint is the opposite of the goal).
2. **Capture driver** — **WinDivert 2.2** (LGPL, pre-signed, sees loopback) as the bundled default, broker-backed. Npcap is detected and used opportunistically if the machine already has it, never required. Decisive factor: Npcap's licence is free for non-commercial use only.
3. **Broker** — Windows service `ToolboxNetDxBroker`, named pipe `\\.\pipe\toolbox-netdx.broker.v1`, client identity captured via `RunAsClient` and impersonated, a fixed typed-operation surface with no caller-supplied paths or command lines, read-only by default with explicit escalation for mutations, and a lease model where the connection that starts a capture owns it.
4. **Legacy Windows 7 / 8** — **dropped.** No legacy target, no legacy build, no placeholder. The capability-gated abstraction stays in the core because it is good engineering and cheap, but it is no longer justified by an OS floor.
5. **Discovery module** — `NetDx.Discovery` with source adapters, the Device/Observation/Confidence/Classification/Finding model, and the correlation-key priority order. Specified in §4 and in ADR-001.
6. **Naming** — resolved: Toolbox-NetDx in `toolbox-project`; CLI command/executable `tbndx`. Internal namespaces and project IDs stay `NetDx.*` for compatibility.
7. **Arm64** — **dropped.** x64 only.

---

## 9. OS support policy

### Decision

| Windows version | Wave-1 support | Notes |
|---|---|---|
| **Windows 11** (26H1, 25H2, 24H2, 23H2 Ent/Edu) | **Full** | First-class target. |
| **Windows 10 Enterprise / LTSC** (1607, 1809, 21H2) | **Full** | First-class target. Enterprise reality — Win10 22H2 consumer is EOL since 2025-10-14. |
| **Windows 10 Home / Pro 22H2** (build 19045) | **Full, best-effort** | Runs fine on .NET 10 (newer than the 21H2 floor) but is **outside Microsoft's servicing commitment**, which covers Windows 10 LTSC and Enterprise only. Not a tested target. |
| **Windows 8.x / 7.x** | **Not supported** | Deliberately dropped. No legacy build, no placeholder. |
| Windows Server 2019 / 2022 / 2025 | Out of scope for wave 1 | .NET 10 supports them; revisit. |
| **Architecture** | **x64 only** | Arm64 dropped for wave 1. |

### The .NET 10 constraint

**Target .NET 10.** Two forcing reasons:

- **.NET 8 reaches end of support on 2026-11-10 — two days from now.** Building on it means launching a product on a runtime that dies within the week.
- **No supported .NET version exists for Windows 7 / 8.1.** The last was .NET 6, support ended 2024-11-12. A .NET product therefore cannot run there on a supported runtime, at any effort level — which is why the legacy target is dropped rather than deferred.

.NET 10 supported Windows matrix: Windows 11 (26H1, 25H2, 24H2, 23H2 Ent/Edu) and Windows 10 (21H2, 1809, 1607 LTSC/Enterprise) on x64/x86/Arm64, plus Server 2025/23H2/2022/2019/2016/2012 R2/2012 and Nano Server.

### What survives from the legacy design

Only the **capability-gated abstraction** in `NetDx.Core` — capability flags such as `SupportsWinDivert`, `SupportsNpcapLoopback`, `SupportsHttp3`, `SupportsDoh`, `SupportsPerUserSocketAttribution` — with the rule that a capability check reports **"unsupported on this platform"** as a first-class result, never a crash and never a silent empty result. It is retained because it is cheap and makes the broker's optional presence a clean runtime concern, not because an old OS must be supported.

### Testing implication

Windows 10 1607/1809 LTSC is a genuinely niche configuration. Win10 22H2 (Home/Pro and Enterprise) is readily available in test environments; 1607/1809 LTSC are not. If we claim them as first-class, we need either a rented LTSC test host or an explicit note that LTSC-specific paths are untested. That is a risk to resolve, not to assume.
