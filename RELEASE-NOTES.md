# Toolbox-NetDx 1.2.0 — support bundle review and proxy inspector

**State:** Candidate only; not externally published. Unsigned. CLI command/executable: `tbndx`. Desktop workbench: `Toolbox-NetDx.Workbench.exe`.

## Included

### Support bundle review (`tbndx sanitize`, new)

- `tbndx sanitize <envelope.json>` previews the identifying context in a saved tbndx envelope — the local username, the machine name and Windows paths — with the count and a real example for each category, then `--out <file>` writes a shareable copy where every occurrence is replaced by a stable placeholder (`[username]`, `[hostname]`, `[path1]`, `[path2]`, assigned in document order). The workbench gains a matching "Support bundle review" entry with a file picker and an optional destination field.
- The source file is never modified; writing the redacted copy over the source is refused explicitly. Unreadable, malformed and non-envelope inputs get the same readable explanations as `compare`. Exit codes: 0 when the review completed, 1 when the input cannot be read.
- Limitation stated on the record: whitespace-free paths are replaced as whole matches, so a path containing spaces inside prose is redacted only up to the first space — the preview shows exactly what will be replaced before anything is written.

### Proxy settings inspector (`tbndx proxy`, new)

- `tbndx proxy` shows the current user's proxy mode per source: the Windows user (WinINET) registry values (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigURL`) and the proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`), each labelled with the registry or variable name it came from.
- Direct, manual and auto-configuration are reported as distinct modes; when a configuration script URL is set it is printed but never downloaded or executed, and a leftover manual server beside an enabled script is called out. When the toggle is off but a server value remains, the stale value is still shown and the mode stays direct.
- No request is sent anywhere; the workbench gains a bare "Proxy settings inspector" entry.

### Fixed

- The sanitize service now falls back to the machine's username and hostname when no explicit override is passed; the first build silently inspected with both disabled and reported every file as clean.

### Tests

- 122 tests (was 110): sanitize fixtures for category detection, document-order placeholders, source-file integrity, refusal to overwrite the source and readable input failures; proxy fixtures for the three modes, script-over-manual precedence, environment variables with bypass rules and the no-traffic note.

## Verification performed

- `dotnet build src/NetDx.sln -c Release`: 0 warnings, 0 errors; `dotnet test`: 122 passed, 0 failed.
- Live probes on Windows 10 22H2: `sanitize` against a saved 1.1.0 report envelope found the `authorizedBy` username (1 occurrence), and the exported copy contains `[username]` with no trace of the original value; the source file stayed byte-identical. `proxy` matched the actual registry state (`ProxyEnable` 0, no `AutoConfigURL`, leftover `ProxyServer` shown, mode direct; no proxy environment variables).
- Workbench `--self-test` passes with both new catalog entries; argument-vector fixtures verify the sanitize form (positional file plus optional `--out`) and the bare proxy vector.

# Toolbox-NetDx 1.1.0 — comparison and outcome-accuracy release

**State:** Candidate only; not externally published. Unsigned. CLI command/executable: `tbndx`. Desktop workbench: `Toolbox-NetDx.Workbench.exe`.

## Included

### Report comparison (`tbndx compare`, new)

- `tbndx compare <baseline-envelope.json> <current-envelope.json>` opens two saved tbndx JSON envelopes of the same command and reports the facts that changed, with both run timestamps and tool versions in the header. The workbench gains a matching "Report compare" entry with two file fields.
- Comparisons are fact-based, not raw-text diffs: reordered JSON keys produce no differences, a changed resolver is reported once as `resolved address`, and per-layer verdicts/durations, DNS answers, HTTP phases and certificate dates are compared as separate facts.
- Incompatible inputs get a readable explanation instead of a diff: different `schemaVersion`s, different commands, non-tbndx files, unreadable or malformed JSON. Exit codes follow the envelope verdict: 0 when nothing changed, 1 when facts differ or the inputs cannot be compared.

### DNS outcome accuracy

- `tbndx dns` now distinguishes three outcomes on the Windows resolver path: a name that does not exist is a Failed result with finding `DNS_NAMEERROR` (exit 1), a resolver timeout is Inconclusive with `DNS_TIMEOUT` (exit 3), and an empty but valid answer stays Ok. The direct `--server` path distinguishes the same outcomes through wire parsing.
- Windows-resolver records now carry the same decoded keys (`address`, `name`) as direct-UDP records, so layered diagnosis resolves through the default resolver instead of reporting no address.

### Diagnosis timeline accuracy and presentation

- `tbndx diagnose` and the report diagnosis lead with `First failing layer: <layer>` and a one-line detail before the timeline, in text and Markdown output.
- The timeline always lists all six layers; layers not reached carry `SKIPPED` rows with the reason (previously the fill could duplicate the DNS row and misalign the table).
- Missing measurement phases explain themselves instead of printing invented zeros: HTTP text output shows each phase with `—` and a one-line reason (`not reached; the TLS handshake did not complete`, `not applicable; the URL is plain http without a TLS phase`, and similar); certificate validity is shown in UTC and local time.

### Environment and route presentation

- `tbndx doctor` explains what each unavailable component costs (`npcap: not-installed — capture features stay disabled; passive diagnostics and checks still work`).
- `tbndx adapters` annotates each adapter: active candidate (gateway present), up without a gateway (link-local or static-only), or not operational, plus `IPv6-only addressing` and `speed not reported` where applicable.
- `tbndx route get` leads with the route choice sentence (interface, metric, next hop, source address).

## Fixed

- JSON envelopes no longer mangle prose that merely looks like a URI. The redactor re-rendered any string whose leading `Word:` parsed as a URI scheme through `UriBuilder`, corrupting the route detail (`Ethernet: source ...` became `ethernet:%20source%20...`). Only real network URLs (http/https/ws/ftp and similar schemes) go through URL redaction now.
- Diagnose/report runs against the default (Windows) resolver previously always failed at the DNS layer because the resolver payload lacked the `address`/`name` keys the diagnosis service reads.
- The skipped-layer fill no longer duplicates the DNS row or drops the route row after an early failure.

### Tests

- 110 tests (was 58): DNS outcome fixtures for both resolver paths, presentation fixtures for every new formatter, compare fixtures covering reordered keys, resolver-once visibility, schema/command/tool/readability failures, and a redaction regression for prose that looks like a URI.

## Verification performed

- `dotnet build src/NetDx.sln -c Release`: 0 warnings, 0 errors; `dotnet test`: 110 passed, 0 failed; all six JSON schemas validated during packaging.
- Live probes on Windows 10 22H2: three DNS outcomes verified end to end; `diagnose` completed through HTTP against the default resolver (interface → dns → route → port → tls-skipped → http, exit 0) and the DNS-failure path leads with `First failing layer: dns` followed by four SKIPPED rows (exit 1).
- `tbndx compare` probes: identical envelope → no changes (exit 0); two live report envelopes → resolver change visible once plus per-layer duration facts (exit 1); report vs http envelope → readable kind-mismatch explanation; `--json` envelope well-formed.
- Workbench `--self-test` passes with the new catalog entry; argument-vector fixtures verify the compare form produces the two-positional CLI vector.

# Toolbox-NetDx 1.0.3 — workbench correctness release

**State:** Candidate only; not externally published. Unsigned. CLI command/executable: `tbndx`. Desktop workbench: `Toolbox-NetDx.Workbench.exe`.

## Fixed

### Desktop workbench

- Active tool forms now forward the authorization acknowledgement to the CLI. `diagnose`, the live URL report and `probe` previously always failed with a usage error because the form never passed `--ack-authorized`.
- Scan templates now match the CLI contract: `templates import <file>` and `templates export <name> --out <file>` take the file and name as positional values, so the form no longer produces an unusable `--file` flag.
- The suggested export extension follows the finished run's output: JSON envelopes suggest `.json`, Markdown reports `.md`, everything else `.txt`.
- Every run attempt clears the result panel first, so a failed or canceled run can never leave the previous run's report behind. Export is blocked when the visible result does not belong to a finished run, and a canceled run reports "Canceled" as the exit status.
- Changing the scope of a gated tool, or the CIDR in the discovery tab, clears the authorization checkbox so a stale acknowledgement cannot carry over to a different scope.

### Tests

- New argument-vector fixtures compare the workbench vector of every catalog entry against the CLI contract without running active operations.

# Toolbox-NetDx 1.0.2 — public release candidate

**State:** Candidate only; not externally published. Unsigned. CLI command/executable: `tbndx`. Desktop workbench: `Toolbox-NetDx.Workbench.exe`.

## Included

### Command line (`tbndx`)

- Self-contained Windows x64 CLI on .NET 10.
- Windows adapter map and effective route lookup using the OS route decision.
- DNS query command using the Windows DNS Client by default (NRPT-aware) and a direct UDP resolver mode via `--server`.
- HTTP request-phase timing (DNS, connect, TLS, server wait, total), TLS certificate inspection, and a layered `diagnose` command.
- Passive Tailscale peer inventory and local-host observations, plus a read-only ARP neighbour-cache source.
- Active Directory inventory via paged LDAP, Negotiate/current Windows credentials, optional Windows Credential Manager entry, and service SRV records.
- Entity correlation, confidence scores, owner/OU claims, duplicate NetBIOS and overlapping subnet-route findings.
- JSON envelopes, recursive redaction, inventory CSV export.
- Single-target TCP/HTTP/DNS/TLS Nagios/Icinga checks.
- Explicitly scoped, authorization-acknowledged TCP probe command with a local audit log.

### Scoped network discovery and assessment

- `tbndx report --scope <ipv4-cidr>` discovers hosts inside one explicit, canonical scope. Every active stage requires `--ack-authorized`; a CIDR scope is capped at 65,536 addresses and the tool never expands the scope or pivots to peers.
- Three budget profiles: `quick` (50,000 attempts / 5 min), `conservative` (1,000,000 / 30 min) and `extended` (10,000,000 / 2 h).
- Prioritized port sweep: the 100 most common ports are scanned first and the remaining range then continues in the background. Progress is reported every 100 ports with the ports found so far.
- Service fingerprinting with the product version read from the service banner, or from the response headers for web ports.
- Checkpoint and resume for both the discovery stage and the complete-port stage, so a run that hit its time or attempt budget continues instead of restarting.
- CSV export of the scan result, with optional DHCP lease enrichment (`--dhcp-server`) and Active Directory enrichment (`--domain`, `--dc`, `--credential-target`) of the discovered hosts.
- Credentials are read only from Windows Credential Manager; scan templates store Credential Manager target names, never secrets.

### Desktop workbench (`Toolbox-NetDx.Workbench.exe`)

- Windows front end over the same command line: a tool picker covering every CLI command, a dynamic parameter form, an authorization checkbox, live stdout/stderr capture with the exit status, and export to text, Markdown or JSON.
- Two-step discovery flow: quick discovery to find hosts, then complete discovery for the ticked hosts.
- Per-host service display, checkpoint/resume fields, and a headless `--self-test` mode used by the release pipeline.
- The workbench starts the CLI out of process with an argument list and parses the `@@TBNDX_PROGRESS` records; it never builds a shell command line.

### Release packaging

- Per-user MSI and portable ZIP produced by `packaging/publish.ps1`. The MSI installs both executables under the current user's LocalAppData Programs directory and adds that directory to the current user's PATH.
- The packaging run builds the solution, runs the test suite, validates the JSON schemas, publishes a self-contained single-file `tbndx.exe` and `Toolbox-NetDx.Workbench.exe`, and then smoke-tests the published artifacts. The run fails the release unless `tbndx --version`, `tbndx --help`, `tbndx doctor --json` and the workbench `--self-test` all pass, so a completed packaging run is itself the packaging verification.

## Not included

No packet capture, Nmap, raw SYN scan, privileged broker/service, ETW, WinDivert/Npcap, HTML report, MCP server, offline OUI vendor database, DHCP auto-discovery, ARP-based vendor inventory, or recurring monitoring scheduler. No telemetry or automatic upload. The DHCP source is read-only and only queries an explicitly named server. Inventory does not scan networks and is not a complete network scanner. Fleet scheduling and alerting remain the responsibility of Nagios/Icinga.

## Verification performed

- `dotnet build src/NetDx.sln -c Release --no-incremental`: succeeded, 0 warnings/errors.
- `dotnet test src/NetDx.Tests/NetDx.Tests.csproj -c Release`: 48 passed, 0 failed.
- All six JSON Schema files validated; live inventory, DNS, check payloads and complete envelopes were validated. Human-readable text is the default; `--json` emits the schema-validated envelope.
- Tailscale inventory tested on a local Tailscale-connected Windows 10 PC (three devices returned; peer details intentionally omitted from release notes).
- Live loopback verification of the complete-port stage: the sweep emitted 499 progress records, and the first record — after the first 100 ports — already listed the open ports, confirming that the prioritized list is scanned before the remainder. The run continued through the remaining ports in the background and finished inside the `quick` budget.
- The packaged executable reports `tbndx 1.0.2`.
- The exact .NET 10.0.15 win-x64 `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` are included in both packages.
- Portable ZIP extraction passed `tbndx --version`, `tbndx doctor --json` and the workbench `--self-test`; MSI administrative extraction passed `tbndx --version` and the workbench `--self-test`. Both packages contain both executables, and `SHA256SUMS.txt` matches the ZIP and the MSI.
- No MSI was installed into Windows, so PATH/registry upgrade/uninstall remain untested.

## Before public distribution

- Sign both executables and the MSI with a trusted Authenticode certificate (or explicitly release as an unsigned preview).
- Finalize the visual identity/icon and confirm copyright attribution for Toolbox-NetDx in `LICENSE`.
- Test the Windows 11 and Windows 10 support matrix; the current validation host is Windows 10 22H2.
- Run the AD adapter against an authorized test domain; the current machine is workgroup-joined.