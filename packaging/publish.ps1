[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutputRoot,
    [string]$RuntimeNoticesDirectory,
    [string]$CertificateThumbprint = $env:TOOLBOX_NETDX_SIGN_CERT_THUMBPRINT
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$propsPath = Join-Path $repoRoot 'src\Directory.Build.props'
[xml]$props = Get-Content -LiteralPath $propsPath -Raw
$product = $props.Project.PropertyGroup | ForEach-Object { $_.Product } | Where-Object { $_ } | Select-Object -First 1
if (-not $product) { $product = 'Toolbox-NetDx' }
$commandName = $props.Project.PropertyGroup | ForEach-Object { $_.ToolCommandName } | Where-Object { $_ } | Select-Object -First 1
if (-not $commandName) { $commandName = 'tbndx' }
if (-not $Version) {
    $Version = $props.Project.PropertyGroup | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -First 1
}
if (-not $Version) { throw 'Could not determine the product version from src/Directory.Build.props.' }

$license = Join-Path $repoRoot 'LICENSE'
$notices = Join-Path $repoRoot 'THIRD-PARTY-NOTICES.md'
if (-not (Test-Path -LiteralPath $license)) { throw 'LICENSE is missing; refusing to assemble a public release package.' }
if (-not (Test-Path -LiteralPath $notices)) { throw 'THIRD-PARTY-NOTICES.md is missing; refusing to assemble a public release package.' }

$runtimeLine = dotnet --list-runtimes | Where-Object { $_ -match '^Microsoft\.NETCore\.App 10\.' } | Select-Object -Last 1
if (-not $runtimeLine) { throw 'Could not identify the installed .NET 10 runtime version for its bundled notices.' }
$runtimeVersion = ($runtimeLine -split '\s+')[1]
if (-not $RuntimeNoticesDirectory) {
    $nugetLine = dotnet nuget locals global-packages --list
    $nugetRoot = ($nugetLine -replace '^global-packages:\s*', '').Trim()
    if (-not $nugetRoot) { throw 'Could not locate the NuGet global package cache containing the .NET runtime pack.' }
    $RuntimeNoticesDirectory = Join-Path $nugetRoot "microsoft.netcore.app.runtime.win-x64\$runtimeVersion"
}
if (-not (Test-Path -LiteralPath $RuntimeNoticesDirectory)) {
    throw "Runtime notice directory not found: $RuntimeNoticesDirectory. Pass -RuntimeNoticesDirectory after verifying the correct .NET 10 runtime pack."
}
$runtimeLicense = Get-ChildItem -LiteralPath $RuntimeNoticesDirectory -Filter 'LICENSE.TXT' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
$runtimeThirdParty = Get-ChildItem -LiteralPath $RuntimeNoticesDirectory -Filter 'THIRD-PARTY-NOTICES.TXT' -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $runtimeLicense -or -not $runtimeThirdParty) {
    throw "The .NET runtime pack did not contain both LICENSE.TXT and THIRD-PARTY-NOTICES.TXT under $RuntimeNoticesDirectory. Refusing to assemble a public package."
}

Write-Host "Product: $product $Version"
Write-Host '==> Verifying build and tests'
dotnet build 'src\NetDx.sln' -c Release --no-incremental
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)." }
dotnet test 'src\NetDx.Tests\NetDx.Tests.csproj' -c Release --no-build
if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)." }
node 'schemas\validate-schemas.mjs'
if ($LASTEXITCODE -ne 0) { throw "Schema validation failed ($LASTEXITCODE)." }

if (-not $OutputRoot) { $OutputRoot = Join-Path $repoRoot 'artifacts' }
if (-not [System.IO.Path]::IsPathRooted($OutputRoot)) { $OutputRoot = Join-Path $repoRoot $OutputRoot }
$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
$publishDir = Join-Path $OutputRoot "publish\$Version\win-x64"
$workbenchPublishDir = Join-Path $OutputRoot "publish\$Version\win-x64-workbench"
$releaseDir = Join-Path $OutputRoot 'release'
$stageDir = Join-Path $releaseDir "$product-$Version-win-x64"
$zipPath = Join-Path $releaseDir "$product-$Version-win-x64-portable.zip"
$msiPath = Join-Path $releaseDir "$product-$Version-win-x64.msi"
if ((Test-Path -LiteralPath $publishDir) -or (Test-Path -LiteralPath $workbenchPublishDir) -or (Test-Path -LiteralPath $stageDir) -or (Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath $msiPath)) {
    throw "Release outputs for version $Version already exist. Choose a new version or remove only the generated artifacts for that version before rebuilding."
}
New-Item -ItemType Directory -Force -Path $publishDir, $releaseDir | Out-Null

Write-Host '==> Publishing self-contained win-x64 CLI'
dotnet publish 'src\NetDx.Cli\NetDx.Cli.csproj' -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false `
    -o $publishDir
if ($LASTEXITCODE -ne 0) { throw "Publish failed ($LASTEXITCODE)." }

$exe = Join-Path $publishDir "$commandName.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Publish output is missing $commandName.exe." }

Write-Host '==> Publishing self-contained win-x64 workbench'
# The workbench is published into its own directory and only then copied next to the
# CLI, so its output can never replace the self-contained CLI executable.
New-Item -ItemType Directory -Force -Path $workbenchPublishDir | Out-Null
dotnet publish 'src\NetDx.UI\NetDx.UI.csproj' -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false `
    -o $workbenchPublishDir
if ($LASTEXITCODE -ne 0) { throw "Workbench publish failed ($LASTEXITCODE)." }

$workbenchExe = Join-Path $workbenchPublishDir 'Toolbox-NetDx.Workbench.exe'
if (-not (Test-Path -LiteralPath $workbenchExe)) { throw 'Publish output is missing Toolbox-NetDx.Workbench.exe.' }

Get-ChildItem -LiteralPath $workbenchPublishDir -File | Where-Object { $_.Extension -ne '.pdb' } | ForEach-Object {
    $target = Join-Path $publishDir $_.Name
    if (Test-Path -LiteralPath $target) { throw "Workbench publish output would overwrite the existing file $target." }
    Copy-Item -LiteralPath $_.FullName -Destination $target
}

$signatureState = 'Unsigned'
if ($CertificateThumbprint) {
    $cert = Get-ChildItem "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
    if (-not $cert) { $cert = Get-ChildItem "Cert:\LocalMachine\My\$CertificateThumbprint" -ErrorAction SilentlyContinue }
    if (-not $cert) { throw "Signing certificate '$CertificateThumbprint' was not found in CurrentUser\My or LocalMachine\My." }
    $signature = Set-AuthenticodeSignature -FilePath $exe -Certificate $cert -TimestampServer 'http://timestamp.digicert.com'
    if ($signature.Status -ne 'Valid') { throw "Authenticode signing failed: $($signature.StatusMessage)" }
    $workbenchSignature = Set-AuthenticodeSignature -FilePath $workbenchExe -Certificate $cert -TimestampServer 'http://timestamp.digicert.com'
    if ($workbenchSignature.Status -ne 'Valid') { throw "Workbench Authenticode signing failed: $($workbenchSignature.StatusMessage)" }
    $signatureState = 'Signed'
}

Write-Host '==> Smoke-testing published executable'
$versionText = & $exe --version
if ($LASTEXITCODE -ne 0 -or $versionText -notmatch "^$([regex]::Escape($commandName)) $([regex]::Escape($Version))$") {
    throw "Published executable version smoke test failed: '$versionText' (exit $LASTEXITCODE)."
}
# Windows PowerShell 5.1 turns redirected native stderr into a terminating
# ErrorRecord under ErrorActionPreference=Stop; tbndx writes its banner to stderr.
$previousEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $helpText = & $exe --help 2>&1 | Out-String
} finally {
    $ErrorActionPreference = $previousEap
}
if ($LASTEXITCODE -ne 0 -or $helpText -notmatch 'Usage:') { throw 'Published executable help smoke test failed.' }
$doctorText = & $exe doctor --json
if ($LASTEXITCODE -ne 0) { throw 'Published doctor smoke test failed.' }
$doctor = $doctorText | ConvertFrom-Json
if ($doctor.command -ne 'doctor' -or $doctor.schemaVersion -ne '1.0') { throw 'Published doctor envelope is invalid.' }
# The workbench is a GUI-subsystem executable, so the shell does not wait for it and
# $LASTEXITCODE is not updated. Start it explicitly and read the real exit code.
$workbenchProbe = Start-Process -FilePath $workbenchExe -ArgumentList '--self-test' -WorkingDirectory $publishDir -Wait -PassThru -WindowStyle Hidden
if ($workbenchProbe.ExitCode -ne 0) { throw "Published workbench self-test failed ($($workbenchProbe.ExitCode))." }

if (Test-Path -LiteralPath $stageDir) { throw "Release staging directory already exists: $stageDir" }
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
Get-ChildItem -LiteralPath $publishDir -File | Where-Object { $_.Extension -ne '.pdb' } | Copy-Item -Destination $stageDir
Copy-Item -LiteralPath $license -Destination $stageDir
Copy-Item -LiteralPath $notices -Destination $stageDir
$runtimeNoticeDir = Join-Path $stageDir 'dotnet-runtime'
New-Item -ItemType Directory -Force -Path $runtimeNoticeDir | Out-Null
Copy-Item -LiteralPath $runtimeLicense.FullName -Destination (Join-Path $runtimeNoticeDir 'LICENSE.TXT')
Copy-Item -LiteralPath $runtimeThirdParty.FullName -Destination (Join-Path $runtimeNoticeDir 'THIRD-PARTY-NOTICES.TXT')
Copy-Item -LiteralPath (Join-Path $repoRoot 'README.md') -Destination $stageDir
Copy-Item -LiteralPath (Join-Path $repoRoot 'RELEASE-NOTES.md') -Destination $stageDir
New-Item -ItemType Directory -Force -Path (Join-Path $stageDir 'docs') | Out-Null
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\inventory-quickstart.md') -Destination (Join-Path $stageDir 'docs')

$hash = (Get-FileHash -LiteralPath (Join-Path $stageDir "$commandName.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
$workbenchHash = (Get-FileHash -LiteralPath (Join-Path $stageDir 'Toolbox-NetDx.Workbench.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
    product = $product
    command = $commandName
    workbench = 'Toolbox-NetDx.Workbench.exe'
    version = $Version
    runtime = 'self-contained .NET 10'
    runtimeVersion = $runtimeVersion
    rid = 'win-x64'
    signature = $signatureState
    sha256 = $hash
    workbenchSha256 = $workbenchHash
    builtUtc = [DateTimeOffset]::UtcNow.ToString('O')
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $stageDir 'release-manifest.json') -Encoding utf8

if (Test-Path -LiteralPath $zipPath) { throw "Release archive already exists: $zipPath" }
Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $zipPath -CompressionLevel Optimal
Write-Host "Portable candidate: $zipPath"
Write-Host "Signature: $signatureState"
Write-Host "SHA-256: $hash"

$wixProject = Join-Path $PSScriptRoot 'installer\NetDx.Installer.wixproj'
if (Test-Path -LiteralPath $wixProject) {
    Write-Host '==> Building per-user MSI'
    dotnet build $wixProject -c Release -p:ProductVersion=$Version -p:PublishDir=$publishDir -p:ReleaseOutput=$releaseDir -p:RuntimeLicensePath=$($runtimeLicense.FullName) -p:RuntimeThirdPartyNoticesPath=$($runtimeThirdParty.FullName)
    if ($LASTEXITCODE -ne 0) { throw "MSI build failed ($LASTEXITCODE)." }
    $msi = Join-Path $releaseDir "$product-$Version-win-x64.msi"
    if (-not (Test-Path -LiteralPath $msi)) { throw "MSI build reported success but did not create $msi." }
    Write-Host "Installer candidate: $msi"
    if ($CertificateThumbprint) {
        $msiSignature = Set-AuthenticodeSignature -FilePath $msi -Certificate $cert -TimestampServer 'http://timestamp.digicert.com'
        if ($msiSignature.Status -ne 'Valid') { throw "MSI signing failed: $($msiSignature.StatusMessage)" }
    }
    $sumFile = Join-Path $releaseDir 'SHA256SUMS.txt'
    @($zipPath, $msi) | ForEach-Object {
        $fileHash = Get-FileHash -LiteralPath $_ -Algorithm SHA256
        "{0}  {1}" -f $fileHash.Hash.ToLowerInvariant(), (Split-Path $_ -Leaf)
    } | Set-Content -LiteralPath $sumFile -Encoding ascii
    Write-Host "Checksums: $sumFile"
}

Write-Host 'Release-candidate packaging completed. No external publication was performed.'
