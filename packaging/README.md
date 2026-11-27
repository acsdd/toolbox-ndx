# Windows x64 release packaging

This directory builds a local Toolbox-NetDx release candidate only. The command/executable name is `tbndx`. The script never uploads, tags, publishes, installs, or signs anything unless an Authenticode certificate thumbprint is explicitly supplied.

## Build

From the repository root:

```powershell
./packaging/publish.ps1 -OutputRoot artifacts/toolbox-netdx-rc1.0.12
```

The script:

1. Uses the repository-pinned .NET 10 SDK.
2. Builds `src/NetDx.sln` and runs `src/NetDx.Tests`.
3. Validates the JSON Schemas.
4. Publishes a self-contained `win-x64` single-file `tbndx.exe` and a self-contained single-file `Toolbox-NetDx.Workbench.exe` into the same publish directory, so the workbench finds the CLI next to itself.
5. Smoke-tests `tbndx.exe --version`, `tbndx.exe --help`, `tbndx.exe doctor --json` and `Toolbox-NetDx.Workbench.exe --self-test`. The run fails if any of these checks fail.
6. Copies the project license, third-party notices, README and inventory quickstart into a staging directory, then creates a portable ZIP.
7. Builds a per-user MSI with WiX 6.0.2, which installs both executables under the current user’s LocalAppData Programs directory and adds that directory to the current user PATH. It does not install the privileged broker (not implemented in this candidate).
8. Writes `SHA256SUMS.txt` for the portable ZIP and MSI.

The portable ZIP and MSI are written beneath `<OutputRoot>/release/`; the self-contained publish tree is under `<OutputRoot>/publish/<version>/win-x64/`.

Outputs for an existing version are not overwritten. Choose a fresh output root or version for a new candidate.

## Code signing

The unsigned build is intended only as a release candidate. Windows SmartScreen may warn. To sign, install a trusted code-signing certificate in `CurrentUser\My` or `LocalMachine\My`, then set:

```powershell
$env:TOOLBOX_NETDX_SIGN_CERT_THUMBPRINT = '<certificate thumbprint>'
./packaging/publish.ps1 -OutputRoot artifacts/toolbox-netdx-rc1.0.12-signed
```

The script signs the executable and MSI, requires signature status `Valid`, and timestamps the signatures. It does not request, create, or install a certificate.

## Installer validation

The MSI can be extracted without installing it:

```powershell
msiexec /a artifacts/toolbox-netdx-rc1.0.2/release/Toolbox-NetDx-1.0.2-win-x64.msi /qn TARGETDIR=artifacts/msi-extract
```

The release-candidate smoke test used administrative extraction and ran `tbndx.exe --version` from the extracted payload. It did **not** perform a real MSI install/uninstall, modify the current user PATH, or verify upgrade/rollback behavior.

WiX reports ICE91 warnings because files intentionally install beneath the per-user LocalAppData tree. They are expected for the per-user package; other ICE errors must be treated as build failures.

## Remaining release gates

- The .NET 10.0.15 win-x64 runtime notices are included in this candidate. The packaging script locates them through NuGet’s configured global-packages path and verifies both files; repeat this check whenever the runtime version changes.
- Obtain and use a trusted Authenticode code-signing certificate before distributing a non-preview release.
- The product/command names are now **Toolbox-NetDx / `tbndx`**; final icon/visual branding is not yet present.
- Test on Windows 11 and the supported Windows 10 editions before claiming the full OS matrix; the current machine is Windows 10 22H2.
- Active Directory/LDAP was not exercised against a real domain in the current workgroup environment.
