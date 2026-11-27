# ADR-001 — Wave 1 Architecture Decision Record

**Status:** Accepted — final for wave 1
**Date:** 2026-11-08
**Supersedes:** all prior architectural exploration
**Companion:** [wave1-scope.md](wave1-scope.md) — the capability list and product rationale

This is the authoritative document. The developers implement from this; if something is ambiguous here, raise it rather than inventing.

---

## 1. Decisions

| # | Decision | Outcome |
|---|---|---|
| 1 | **Stack** | **WPF on .NET 10 (LTS), x64 only** |
| 2 | **Runtime target** | **.NET 10**, never .NET 8 (EOL 2026-11-10) |
| 3 | **Capture driver** | **WinDivert 2.2** bundled (LGPL, pre-signed); **Npcap opportunistic**, never required |
| 4 | **Privilege model** | **Broker service** `ToolboxNetDxBroker` — named pipe, fixed typed operations, read-only default |
| 5 | **Architecture** | **x64 only.** Arm64 dropped. |
| 6 | **OS support** | **Windows 10 + Windows 11, full.** Windows 7/8.x: **dropped**, no legacy target, no placeholder. |
| 7 | **Install model** | **Portable core (zero install) + optional broker service** |
| 8 | **Product shape** | CLI-first engine, WPF shell over the same core |
| 9 | **Naming** | Product `Toolbox-NetDx` in the `toolbox-project` family; command and executable `tbndx` |

---

## 2. Stack decision

**Chosen: WPF on .NET 10, x64.**

Rejected alternatives, and why each loses:

| Option | Why rejected |
|---|---|
| **WinUI 3** | Its floor is **Windows 10 1809 (build 17763)**, which is *above* the .NET 10 minimum of 1607. Our commitment is Windows 10 as a whole, including 1607/1809 LTSC. WinUI 3 would silently narrow the support matrix, and it carries a Windows App SDK runtime dependency that complicates self-contained deployment. |
| **Tauri** | The core library and broker are .NET — a Tauri shell means a second language and a second build system for one product, plus a WebView2 dependency. The engineering split is wrong for a native diagnostic tool. |
| **Electron** | ~150 MB install and 100+ MB resident RAM is the exact opposite of the footprint goal, and it ships a Chromium runtime we would have to keep patching. |
| **WPF** — chosen | Ships in-box with the Windows Desktop runtime, no WebView2 dependency, best density for a data-dense diagnostic UI, mature per-monitor-v2 DPI handling, no extra runtime pack to deploy, and .NET 10 supports it as LTS. |

**GUI in wave 1: yes, but narrow.** The persona is terminal-first, so the CLI is the primary interface and the WPF shell ships with three views only: **Dashboard** (the layered orchestrator result), **Sockets** (the live socket map), **Inventory** (the discovery module). Everything else stays CLI-first.

---

## 3. Capture driver decision

**Bundled default: WinDivert 2.2.**

- **Licence** — LGPL v3. Free for commercial distribution, with the obligation to allow relinking. We keep `WinDivert.dll` and `WinDivert64.sys` as **separate files** at a documented path (never merged into the exe) so the LGPL relinking obligation is satisfied, and ship the upstream notice.
- **Pre-signed** — the driver is already signed by its authors and passes Windows 10+ driver-signing policy. **We never sign a kernel driver.** This removes the single largest deployment risk in the whole product.
- **Loopback** — WinDivert sees loopback traffic natively; Npcap needs its own Loopback Adapter.
- **Cost** — `DivertOpen()` requires Administrator and installs the driver on demand, so **WinDivert capture requires the broker service**. This is stated plainly in the docs; it is not hidden.

**Npcap: opportunistic only.** If the machine already has Npcap installed, we detect it and use it for an **unelevated** capture path. We never bundle it and never require it — Npcap's own licence is free for non-commercial use only, which is disqualifying for a product we intend to ship commercially.

**Consequence, stated honestly:** the portable tier cannot capture unless Npcap is already present. The portable tier must detect the driver and, when absent, print a clear message with install guidance — **never a silent failure**.

---

## 4. Broker design

### 4.1 Identity and transport

- **Service:** `ToolboxNetDxBroker`, display name "Toolbox-NetDx Privileged Broker", binary `tbndx-broker.exe`.
- **Start mode:** **Manual (demand start).** The CLI starts it on demand via the SCM. It does not linger running on every machine, which keeps AV heuristics and enterprise policy objections down.
- **Account:** LocalSystem.
- **Pipe:** `\\.\pipe\toolbox-netdx.broker.v1`.
- **Pipe DACL:** SYSTEM and Administrators full control; **Authenticated Users read/write.** This is acceptable *because the operation surface is fixed and safe by construction* — there is no operation that accepts a path, a command line, or an arbitrary buffer to execute. Per-operation authorization then happens on the impersonated client identity.
- **Identity from the pipe, never from the message.** The broker calls `RunAsClient` on each connection to capture the caller's `WindowsIdentity` (SID + token). The caller may **not** assert its own identity in the request body.
- **Impersonation:** operations that must run as the user (reading the user's own sockets, reading the user-scoped WinINET registry) **impersonate the client**. Operations that are inherently system-level (starting a capture) do not.

### 4.2 Typed operation surface

No operation accepts a filesystem path to read or write, a command line, or an arbitrary executable. Parameters are a closed set of typed fields.

| Op | Kind | Parameters | Result | Privilege |
|---|---|---|---|---|
| `health` | read | — | broker version, uptime, driver presence/versions | — |
| `socket.map` | read | `state?`, `localPort?`, `remoteIp?` | `SocketRecord[]` with owning process | other users' processes need SYSTEM |
| `capture.start` | read | `adapter?`, `filter?`, `durationSeconds`, `maxBytes` | `{ handleId }` | SYSTEM (WinDivert) |
| `capture.stop` | read | `handleId` | `{ path, bytes, frames }` | SYSTEM |
| `trace.etw.start` | read | `providers[]`, `maxSizeMb` | `{ sessionName }` | SYSTEM |
| `trace.etw.stop` | read | `sessionName` | `{ path, sizeBytes }` | SYSTEM |
| `diag.collect` | read | — | `{ path }` to an evidence bundle the broker assembled | SYSTEM |
| `scan.syn` | read (active) | `target`, `ports[]`, `timeoutMs` | scan results — **wave 2** | SYSTEM (raw sockets) |
| `firewall.rules.read` | read | `direction?` | rules — **wave 2** | SYSTEM |
| `dns.cache.flush` | **mutating** | — | ok — **wave 2** | SYSTEM + `--allow-write` |

**Read-only is the default.** Mutating operations require the client to pass `--allow-write`; nothing is deleted in wave 1.

### 4.3 Lease model

A capture handle belongs to the connection that created it. **If the client disconnects, the broker stops the capture, closes the WinDivert handle, and removes the temporary file.** A crashed client never leaves a capture running.

### 4.4 Bundled asset verification

The SHA-256 of `WinDivert.dll` and `WinDivert64.sys` is compiled into the broker. The broker verifies both before loading. A mismatch is a hard refusal to start, with a clear error — never a load-and-hope.

---

## 5. Repository layout

Root: `E:\_2026-AI\Projects\MiniMaxCode`

```
docs/                       wave1-scope.md, adr-001-wave1.md, llms.txt
src/                        the .NET solution
  NetDx.sln                 classic solution format (not .slnx) for CI and IDE compatibility
  global.json               pins the .NET 10 SDK; the .NET 11 RC must never build a release
  Directory.Build.props     TargetFramework, Nullable, TreatWarningsAsErrors, Version, product name
  NetDx.Core/               engine — no UI, no service
  NetDx.Cli/                tbndx.exe
  NetDx.Service/            tbndx-broker.exe
  NetDx.Capture/            WinDivert wrapper, pcapng writer, triage analysis
  NetDx.Discovery/          source adapters + entity resolution
  NetDx.Ui/                 WPF shell (3 views)
  NetDx.Tests/              xunit test project
web/                        TypeScript packages
  tbndx-report/             offline interactive HTML report renderer
  tbndx-mcp/                MCP server exposing the tool surface
schemas/                    JSON Schema (contract) — authoritative
third-party/windivert/      vendored LGPL binaries + NOTICE + LICENSE
```

**Two build traps already hit and fixed — do not reintroduce them:**

1. **`global.json` pins SDK 10.0.403.** The machine also has the .NET 11 RC SDK, which is what `dotnet` resolves to by default. A release must never be built by a preview SDK.
2. **`<PlatformTarget>x64</PlatformTarget>`, not `<Platforms>x64</Platforms>`.** Declaring `Platforms` changes `$(Platform)`, which moves output to `bin\x64\...` and breaks the default `dotnet run` output path. `PlatformTarget` alone pins the binary to x64 while leaving the output path alone.

**File ownership is disjoint.** WinDev owns `src/` and `third-party/`. WebDev owns `web/` and `schemas/`. Neither edits the other's tree. Changes to `schemas/` are communicated by message, not by editing files in place.

---

## 6. The result model (shared contract)

This section is the single source of truth for both developers. WebDev transcribes it into JSON Schema; WinDev implements it as C# records.

### 6.1 Diagnostic result — `NetDx.Core.Model`

```csharp
public enum Verdict { Ok, Warning, Failed, Inconclusive, Skipped, Unsupported }
public enum Severity { Info, Warning, Error }

public sealed record DiagnosticFinding
{
    public required string Code { get; init; }   // stable, e.g. "DNS_NO_RESPONSE"
    public required Severity Severity { get; init; }
    public required string Message { get; init; }
    public string? Remedy { get; init; }         // what the user should do
    public IReadOnlyDictionary<string, object?> Evidence { get; init; }
}

public abstract record DiagnosticResult
{
    public required string Kind { get; init; }              // "dns", "http", "tls", "route", ...
    public required string Target { get; init; }
    public required Verdict Verdict { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required TimeSpan Duration { get; init; }
    public string? Summary { get; init; }
    public IReadOnlyList<DiagnosticFinding> Findings { get; init; }
    public IReadOnlyDictionary<string, object?> Data { get; init; }  // kind-specific payload
}

public sealed record LayerTimelineEntry
{
    public required string Layer { get; init; }   // interface | route | dns | port | tls | http
    public required Verdict Verdict { get; init; }
    public required TimeSpan Duration { get; init; }
    public string? Detail { get; init; }
}
```

### 6.2 Device model — `NetDx.Discovery.Model`

```csharp
public enum DeviceClassification {
    Unknown, Server, Workstation, Printer, Nas, Hypervisor,
    LoadBalancer, Router, Firewall, IotDevice, ContainerHost
}

public enum ObservationKind {
    TailscalePeer, AdComputer, AdServiceRecord, DnsPtr, ArpNeighbor,
    DhcpLease, PortScan, LocalHost
}

public sealed record Observation
{
    public required ObservationKind Kind { get; init; }
    public required string Source { get; init; }       // "tailscale", "ad", "dns", "arp", ...
    public required double Confidence { get; init; }    // 0..1
    public required IReadOnlyDictionary<string, object?> Attributes { get; init; }
}

public sealed record DeviceAddress
{
    public required string Address { get; init; }
    public required string Family { get; init; }        // ipv4 | ipv6
    public string? Mac { get; init; }
    public string? Scope { get; init; }                 // "lan" | "tailscale" | "public"
    public bool IsTailnet { get; init; }
}

public sealed record IdentityClaim
{
    public required string Type { get; init; }          // "owner", "ou", "domain", "tag", "vendor"
    public required string Value { get; init; }
    public required string Source { get; init; }
    public double Confidence { get; init; }
}

public sealed record Device
{
    public required string Id { get; init; }            // stable hash of the correlation keys
    public string? PrimaryName { get; init; }
    public DeviceClassification Classification { get; init; }
    public double Confidence { get; init; }             // 0..1
    public IReadOnlyList<Observation> Observations { get; init; }
    public IReadOnlyList<DeviceAddress> Addresses { get; init; }
    public IReadOnlyList<IdentityClaim> Identity { get; init; }
    public IReadOnlyList<DiagnosticFinding> Findings { get; init; }
}
```

**Correlation-key priority order** (highest confidence first): AD `dNSHostName`/`name` ↔ Tailscale `HostName` / first label of `DNSName` → DNS PTR first label → AD `ipv4Address` → DHCP lease → MAC↔IP from ARP. Conflicts are recorded as a finding on the device; they are never silently resolved.

### 6.3 JSON envelope

Every `--json` output is this envelope:

```json
{
  "schemaVersion": "1.0",
  "tool":   { "name": "tbndx", "version": "1.0.2" },
  "command": "diagnose",
  "timestampUtc": "2026-11-08T12:00:00.000Z",
  "verdict": "Failed",
  "durationMs": 1842,
  "result":   { "kind": "diagnosis", "...": "kind-specific" },
  "findings": [ { "code": "TLS_CERT_EXPIRED", "severity": "Error", "message": "…", "remedy": "…", "evidence": {} } ],
  "capabilities": { "capture": "unavailable", "broker": "installed", "etw": "unavailable" },
  "redaction": { "applied": true, "rules": ["header.authorization", "url.query.token"] }
}
```

Schema files: `schemas/diagnostic-result.schema.json`, `schemas/device.schema.json`, `schemas/inventory.schema.json`, `schemas/envelope.schema.json`, `schemas/check-output.schema.json` — JSON Schema draft 2020-12.

---

## 7. CLI surface

```
tbndx doctor
tbndx adapters
tbndx route show
tbndx route get <ip>
tbndx dns <name> [--type A|AAAA|CNAME|MX|TXT|NS|SOA|SRV|CAA] [--server <ip>]
                   [--transport dns|doh|dot] [--dnssec]
tbndx http <url> [--method <m>] [--header k=v] [--timeout <s>]
tbndx tls <host[:port]> [--sni <name>]
tbndx probe --target <host> [--ports 80,443,3389] [--timeout <ms>] [--concurrency <n>]
tbndx sockets [--watch] [--pid <pid>] [--port <port>]
tbndx capture --duration <sec> [--out <file.pcapng>] [--filter <bpf>]
tbndx triage <file.pcapng>
tbndx diagnose <target>
tbndx inventory [--source tailscale|ad|dns|arp|dhcp|all] [--domain <domain>]
tbndx report --in <file.json> --out <file.html>
tbndx export [--bundle] [--out <file.zip>]
tbndx check --target <host> --type http|tcp|dns|tls [--warning <ms>] [--critical <ms>]
```

**General exit codes:** `0` success / no problem · `1` diagnostic failure (the checked thing is broken) · `2` usage error · `3` inconclusive (partial result — e.g. the broker is absent) · `4` internal error.

**`tbndx check` uses the Nagios/Icinga contract instead:** `0` OK · `1` WARNING · `2` CRITICAL · `3` UNKNOWN. It is a separate command surface, so it does not collide with the general codes. Output is the standard plugin format: a first-line summary, optional multi-line detail, and long-format performance data (`label=value[UOM];warn;crit;min;max`).

---

## 8. Build order

Vertical slices, each independently runnable and verifiable. **Exit criteria are the acceptance test for that slice.**

| Slice | Owner | Scope | Exit criteria |
|---|---|---|---|
| **0 — Foundation** | WinDev | Solution + all projects, `Directory.Build.props`, result model, JSON envelope, redaction, structured logging, capability flags, CLI skeleton | `tbndx --version` and `tbndx doctor` run and print valid JSON envelopes; `dotnet build` clean with warnings as errors |
| **1 — Unelevated diagnostics** | WinDev | Adapter/route map, `route get`, DNS Explorer, HTTP phase timing, TLS inspector, layered orchestrator | `tbndx diagnose https://<host>` walks interface → route → DNS → port → TLS → HTTP and names the **first** failing layer with evidence |
| **2 — Reach and fleet** | WinDev | Reachability matrix (refused vs filtered vs unreachable), Nagios check surface, evidence export | `tbndx check --type http` emits valid Nagios output and perfdata; `tbndx export --bundle` produces a redacted zip |
| **3 — Broker and capture** | WinDev | Broker service, named pipe, typed ops, `socket.map`, WinDivert capture, pcapng writer, triage analysis | `tbndx capture --duration 10` produces a pcapng openable in Wireshark; `tbndx triage` returns top talkers, protocol histogram, retransmit/RST counts, DNS summary, TLS SNI, and the suspect heuristics |
| **4 — Discovery** | WinDev | Tailscale adapter, AD adapter (Kerberos ticket, paged search, SRV enumeration), DNS/ARP/DHCP adapters, entity resolution, findings | `tbndx inventory --source all` returns devices with confidence, classification and findings; duplicate NetBIOS names and overlapping Tailscale subnet routes are detected |
| **5 — Contract and report** | WebDev | JSON Schemas, offline interactive HTML report, CSV export | `tbndx report --in inventory.json --out report.html` renders a self-contained, offline, interactive report; the .NET output validates against the schemas in CI |
| **6 — Agent surface** | WebDev | MCP server over the JSON contract, read-only by default with tiered permissions | `tbndx-mcp` exposes the diagnostic tools; mutating tools require an explicit opt-in and are absent from the tool list otherwise |
| **7 — Desktop shell** | WinDev | WPF shell with Dashboard, Sockets and Inventory views over the same engine | The three views render live data from the core; the CLI and the GUI show identical results for the same target |

---

## 9. Packaging, signing, versioning

- **`tbndx.exe`** — self-contained, single file, `win-x64`. No runtime installation required on the target machine.
  `dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true`
- **`tbndx-broker.exe`** — same publish profile, installed as a Windows service by an **MSI built with the WiX Toolset v4+**. Service `ToolboxNetDxBroker`, LocalSystem, **Manual (demand) start**.
- **Signing** — Authenticode with an EV code-signing certificate on both executables and the MSI. The WinDivert binaries are pre-signed by their authors and are **never re-signed or merged**; they ship as separate files under `third-party/windivert/` with their LGPL notice, satisfying the relinking obligation.
- **Versioning** — SemVer, single source of truth in `Directory.Build.props`. `tbndx --version` prints `tbndx 1.0.2`.

---

## 10. Non-negotiables

1. **BCL only** in `NetDx.Core` — no third-party runtime dependencies. DNS wire format, HTTP phase timing, TLS inspection and traceroute are all implementable on the BCL.
2. **Async everywhere** in the engine, with cancellation tokens and explicit timeouts. Nothing blocks a caller.
3. **Every command supports `--json`**, with a stable schema validated against `schemas/` in CI.
4. **Redaction is applied to all output**, not only exports. Secrets in headers, URLs and cert subjects never reach stdout unredacted.
5. **Offline-first.** OUI vendor data, service fingerprints and classification rules are vendored locally. Nothing phones home.
6. **No plaintext credential storage.** Domain access uses the current Kerberos ticket by default; anything persisted goes to Windows Credential Manager / DPAPI.
7. **Honest degradation.** A missing driver, absent broker, unreachable DC or denied permission produces a clear, actionable message — never a crash and never a silent empty result.
8. **Discovery never pivots.** Active scanning is confined to the explicit `--scope`; the tool never widens scope from a discovered host.
9. **No silent capability loss.** The `capabilities` block in every JSON envelope states exactly which capabilities were available for that run.
