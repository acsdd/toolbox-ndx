# Toolbox-NetDx JSON contract

These files are the **authoritative wire contract** for everything Toolbox-NetDx emits. The .NET
implementation and every consumer (the desktop shell, the HTML report, the MCP server) must
agree with them.

## Files

| File | Root for | Exports `$defs` | Notes |
|---|---|---|---|
| `envelope.schema.json` | every `tbndx <command> --json` invocation | `Envelope`, `Tool`, `Capabilities`, `Redaction` | The wrapper: tool identity, timestamp, verdict, duration, findings, capability flags, redaction record. The command-specific payload lives in `result`. |
| `diagnostic-result.schema.json` | the `result` of a single diagnostic (`doctor`, `dns`, `http`, `tls`, `route`, …) | `DiagnosticResult`, `Verdict`, `Severity`, `DiagnosticFinding`, `LayerTimelineEntry` | The shared core. `Verdict` and `DiagnosticFinding` are referenced by the other files. |
| `device.schema.json` | one device in an inventory | `Device`, `Observation`, `DeviceAddress`, `IdentityClaim`, `DeviceClassification`, `ObservationKind` | Referenced by `inventory.schema.json`. |
| `inventory.schema.json` | the `result` of `tbndx inventory` | `InventoryDocument` | A list of devices, the sources queried, generation time, and any partial-source warnings. |
| `check-output.schema.json` | the `result` of `tbndx check` | `CheckOutput` | **Not** the envelope. This is the Nagios/Icinga plugin contract, where the exit code carries severity. |
| `scan-template.schema.json` | imported/exported user scan templates | `ScanTemplate` | The source template format; SNMP secrets must be Credential Manager references, never values. |

### Which schema applies to which command

Every `--json` invocation is validated against `envelope.schema.json`. The envelope's `result`
member is deliberately unconstrained, so **validating the envelope alone does not validate the
payload**. Validate the payload against the per-command schema as well:

| Command | Envelope | Payload schema for `result` |
|---|---|---|
| `doctor`, `dns`, `http`, `tls`, `probe`, `route`, `adapters`, `sockets`, `diagnose`, `report` | `envelope.schema.json` | `diagnostic-result.schema.json` |
| `inventory` | `envelope.schema.json` | `inventory.schema.json` |
| `check` | `envelope.schema.json` | `check-output.schema.json` |

`check-output.schema.json` describes the **structured** form of a check result — the same data
that the plain-text plugin output on stdout renders. The plain-text stdout itself is not JSON and
is not validated by any schema here; the structured form is what travels inside the envelope.

## Cross-file references

`$ref` values are either local (`#/$defs/Verdict`) or cross-file
(`diagnostic-result.schema.json#/$defs/DiagnosticFinding`). Cross-file references are resolved
against the files in this directory, so the directory is a unit — do not move a schema without
moving its references.

Each file is also exposed under a `$defs` entry that points back at its own root
(`"Envelope": { "$ref": "#" }`), so another schema can reference the whole document by name
(`envelope.schema.json#/$defs/Envelope`).

## `additionalProperties` policy

This is deliberate, not an oversight:

- **`envelope.schema.json` — `false`.** The envelope is a closed contract. A consumer can rely
  on exactly these ten properties.
- **`diagnostic-result.schema.json` — `true`.** Concrete result types extend the base shape.
  The `doctor` report, for example, adds `environment` and `drivers` to the base result. A
  closed base would reject every derived result.
- **`device.schema.json` — `false`.** A device record is fully described by this file.
- **`inventory.schema.json` — `false`.** The inventory document is fully described.
- **`check-output.schema.json` — `false`.** The plugin contract is fully described.
- **Free-form payloads** (`result.data`, `finding.evidence`, `observation.attributes`) are
  `additionalProperties: true` because their shape depends on `kind` or `code`, which vary per
  check. Consumers must tolerate unknown keys there.
- **The `capabilities` map** allows additional *named* capabilities, each still a string. New
  capabilities are surfaced rather than silently lost, which is the point of the block.

### Deliberately not constrained

Some values are described rather than pattern-matched, because a strict pattern would reject
legitimate producer output:

- **`perfdata` entries** are plain strings. The canonical form is Nagios long format
  (`label=value[UOM];warn;crit;min;max`), but every trailing field is optional in that format,
  so a pattern would be a false constraint.
- **`capabilities` values** are free-form strings. The well-known states are `available`,
  `unavailable` and `installed`; new states must not break older consumers.
- **`IdentityClaim.type`** and **`Observation.source`** are free-form strings. The known values
  are documented in each property's description.
- **`DeviceAddress.scope`** *is* an enum (`lan`, `tailscale`, `public`, `null`) because the set
  of network scopes is closed for wave 1. If wave 2 introduces a new scope, that is a MINOR
  change to this file.

## `schemaVersion` policy

`MAJOR.MINOR`, currently `1.0`.

- **MINOR** is bumped when a field is added, a description changes, or a new optional
  property appears. Consumers can keep working; a MINOR bump is always backward compatible.
- **MAJOR** is bumped when a field is removed, renamed, or its type changes, or when
  `additionalProperties` flips from `true` to `false` on a closed contract.

`schemaVersion` describes the *contract*, not the tool. The tool's own version is in `tool.version`.

A consumer should reject a document whose MAJOR version it does not recognise, and should
tolerate a MINOR version it does not recognise by ignoring unknown properties in open payloads.

### Duration encoding

`duration` is an **ISO-8601 duration** string, e.g. `PT1.842S`. The .NET side must serialise
`TimeSpan` accordingly (`XmlConvert.ToString(TimeSpan)` produces the canonical form). The
`TimeSpan` round-trip format (`"c"`, e.g. `00:00:01.8420000`) is **not** accepted by these
schemas. The pattern deliberately excludes year, month and week components, which a `TimeSpan`
can never express.

## Validation

`validate-schemas.mjs` is a dependency-free validator for the subset of JSON Schema these files
use. It does two things:

```bash
# 1. Check the schema files themselves: parse, meta fields, and that every $ref resolves.
node schemas/validate-schemas.mjs

# 2. Check a real document against a schema.
node schemas/validate-schemas.mjs --check path/to/document.json --against envelope.schema.json
```

Exit code is `0` when everything passes and `1` on any failure, so it can be dropped straight
into CI.

### Limits of the bundled validator

The bundled validator implements `$ref`, `$defs`, `type`, `required`, `properties`,
`additionalProperties`, `enum`, `items`, `minimum`, `maximum`, `minLength` and `pattern`.

- **`format` is not enforced.** `format: "date-time"` is an annotation in draft 2020-12; the
  bundled validator ignores it. A full validator (ajv with `ajv-formats`, or any JSON Schema
  library that asserts formats) will enforce it, and CI should use one if timestamp validity
  matters to it.
- **Only the keywords above are checked.** No other keyword is used in these files, so nothing
  is silently skipped today — but a future keyword must be added to the validator, or the
  check becomes a no-op for it.

All six files compile cleanly under ajv in draft 2020-12 **strict mode** with cross-file
references resolved, so they are valid documents and not just valid input to the bundled
subset validator.
