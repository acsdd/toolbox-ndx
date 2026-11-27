# Third-party notices

This release candidate contains or restores the following third-party components.

## Distributed runtime

- **Microsoft .NET 10 Runtime** — MIT License. The portable executable is published self-contained and includes the .NET runtime. The exact `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` from the matching .NET 10 win-x64 runtime pack are bundled under `dotnet-runtime/` in the portable ZIP and under the matching folder in the per-user MSI. The upstream sources are <https://github.com/dotnet/runtime/blob/main/LICENSE.TXT> and <https://github.com/dotnet/runtime/blob/main/THIRD-PARTY-NOTICES.TXT>.
- **System.DirectoryServices.Protocols 10.0.0** — Microsoft .NET library, MIT License. Source and license: <https://github.com/dotnet/runtime/tree/main/src/libraries/System.DirectoryServices.Protocols>.

## Development/test-only dependencies

These are not included in the portable application package:

- Microsoft.NET.Test.Sdk 17.14.1
- xunit 2.9.3
- xunit.runner.visualstudio 3.1.5

## Not included

No packet-capture driver, Nmap binary, WinDivert, Npcap, or other third-party network tool is currently bundled.
