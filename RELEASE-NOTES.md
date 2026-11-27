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