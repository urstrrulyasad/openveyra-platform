param(
    [Parameter(Mandatory)][psobject]$Config,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+-SNAPSHOT$')][string]$PlatformVersion,
    [Parameter(Mandatory)][ValidateSet('msi','exe')][string]$Format,
    [Parameter(Mandatory)][string]$AppJdkHome,
    [Parameter(Mandatory)][string]$MgmtRuntimeHome,
    [Parameter(Mandatory)][string]$OutputDir,
    [string]$PackageVersion = ""
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Major = [int]$Config.major
if ($Major -notin @(8,11,17,21,25)) { throw 'Unsupported application JDK.' }
$Wix = Get-Command wix -ErrorAction Stop
$Version = if ($PackageVersion) { $PackageVersion } else { $PlatformVersion -replace '-SNAPSHOT$','' }
if ($Version -notmatch '^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$') { throw 'Invalid MSI package version.' }
$Parts = $Version.Split('.') | ForEach-Object { [int]$_ }
if ($Parts[0] -gt 255 -or $Parts[1] -gt 255 -or $Parts[2] -gt 65535) { throw 'MSI version outside numeric bounds.' }
$Out = (New-Item -ItemType Directory -Path $OutputDir -Force).FullName
$Stage = Join-Path ([IO.Path]::GetTempPath()) ("ov-stage-" + [guid]::NewGuid())
$Modules = @('java.base','java.desktop','java.instrument','java.logging','java.management','java.naming','java.net.http','java.security.jgss','java.sql','java.xml','jdk.attach','jdk.crypto.ec','jdk.jfr','jdk.unsupported')
function Resolve-SafeTree([string]$Path) {
    $Item = Get-Item -LiteralPath $Path -Force
    if (-not $Item.PSIsContainer -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Runtime must be a physical directory.' }
    $Bad = Get-ChildItem -LiteralPath $Item.FullName -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | Select-Object -First 1
    if ($Bad) { throw 'Runtime contains non-relocatable reparse points.' }
    return $Item.FullName
}
function Probe-JavaMajor([string]$Tree) {
    $Java = Join-Path $Tree 'bin\java.exe'
    if (-not (Test-Path -LiteralPath $Java -PathType Leaf)) { throw 'Missing java.exe.' }
    $Text = (& $Java -version 2>&1) -join ' '
    if ($LASTEXITCODE -ne 0 -or $Text -notmatch 'version "(?:1\.)?(\d+)') { throw 'Java version probe failed.' }
    return [int]$Matches[1]
}
function Assert-Runtimes([string]$App,[string]$Mgmt) {
    if ((Probe-JavaMajor $App) -ne $Major -or (Probe-JavaMajor $Mgmt) -lt 17) { throw 'Runtime major mismatch.' }
    $Javac = Join-Path $App 'bin\javac.exe'
    if (-not (Test-Path -LiteralPath $Javac -PathType Leaf)) { throw 'Missing application javac.' }
    $Compiler = (& $Javac -version 2>&1) -join ' '
    if ($LASTEXITCODE -ne 0 -or $Compiler -notmatch 'javac\s+(?:1\.)?(\d+)' -or [int]$Matches[1] -ne $Major) { throw 'Application compiler major mismatch.' }
    $ImageModules = & (Join-Path $Mgmt 'bin\java.exe') --list-modules
    if ($LASTEXITCODE -ne 0) { throw 'Private runtime module probe failed.' }
    $Names = @($ImageModules | ForEach-Object { ($_ -split '@')[0] })
    foreach ($Module in $Modules) { if ($Module -notin $Names) { throw "Missing management module: $Module" } }
}
# No user-supplied Java environment injection into live build probes.
foreach ($Name in @('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS','CLASSPATH')) {
    Remove-Item "Env:$Name" -ErrorAction SilentlyContinue
}
$App = Resolve-SafeTree $AppJdkHome
$Mgmt = Resolve-SafeTree $MgmtRuntimeHome
Assert-Runtimes $App $Mgmt
try {
    New-Item -ItemType Directory -Path "$Stage\bin" -Force | Out-Null
    Copy-Item -LiteralPath $App -Destination "$Stage\app-jdk" -Recurse -Force
    Copy-Item -LiteralPath $Mgmt -Destination "$Stage\mgmt-runtime" -Recurse -Force
    Assert-Runtimes "$Stage\app-jdk" "$Stage\mgmt-runtime"
    Copy-Item -LiteralPath (Join-Path $Root $Config.agentArtifact) -Destination "$Stage\bin\openveyra-agent.jar"
    foreach ($Module in @('cli','collector','enterprise','security-core','shield-core','ai-gateway','agent-flow')) {
        Copy-Item -LiteralPath (Join-Path $Root "$Module\target\openveyra-$Module-$PlatformVersion.jar") -Destination "$Stage\bin\openveyra-$Module.jar"
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    & (Join-Path $Root 'packaging\sandbox\windows\stage-heap.ps1') -Stage $Stage
    $Zip = [IO.Compression.ZipFile]::OpenRead("$Stage\bin\openveyra-enterprise.jar")
    try {
        $Index = $Zip.GetEntry('BOOT-INF/classes/web/console/index.html')
        if (-not $Index -or $Index.Length -eq 0) { throw 'Studio is not embedded in the platform JAR.' }
    } finally { $Zip.Dispose() }
    Copy-Item -LiteralPath (Join-Path $Root 'LICENSE') -Destination "$Stage\LICENSE"
    @("selectedJdkMajor=$Major","buildMode=dev","packageVersion=$Version","appJdkDir=app-jdk","qualificationStatus=DEV-FIXTURE-NOT-FOR-RELEASE") |
        Set-Content -Encoding ascii -LiteralPath "$Stage\openveyra-runtime.properties"
    @(
        '@echo off',
        ('if not defined OPENVEYRA_PORT set "OPENVEYRA_PORT={0}"' -f $Config.defaultPort),
        '"%~dp0mgmt-runtime\bin\java.exe" "-Dopenveyra.home=%~dp0." -cp "%~dp0bin\*" org.openveyra.cli.OpenVeyraCli %*'
    ) | Set-Content -Encoding ascii -LiteralPath "$Stage\openveyra.cmd"
    $Msi = Join-Path $Out "DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-$Version-jdk$Major-windows-x64.msi"
    & $Wix.Source build -arch x64 (Join-Path $PSScriptRoot 'bundled.wxs') -d "ProductVersion=$Version" -d "JdkVersion=$Major" -d "UpgradeCode=$($Config.windowsUpgradeCode)" -d "StageDir=$Stage" -o $Msi
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Msi -PathType Leaf)) { throw 'WiX MSI build failed.' }
    if ($Format -eq 'exe') {
        $Exe = [IO.Path]::ChangeExtension($Msi,'.exe')
        # Distinct bundle upgrade code, stable and unique for every selected major.
        $BundleCode = $Config.windowsUpgradeCode -replace '^D4B2C9A0-', 'D4B2C9A1-'
        if ($BundleCode -eq $Config.windowsUpgradeCode) { throw 'Missing distinct bundle upgrade code.' }
        & $Wix.Source build -arch x64 -ext WixToolset.BootstrapperApplications.wixext (Join-Path $PSScriptRoot 'bundle.wxs') -d "ProductVersion=$Version" -d "JdkVersion=$Major" -d "BundleUpgradeCode=$BundleCode" -d "MsiPath=$Msi" -d "PreviewLicense=$(Join-Path $PSScriptRoot 'preview-license.rtf')" -o $Exe
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw 'WiX Burn EXE build failed.' }
        Write-Host "Unsigned DEV offline Burn installer: $Exe"
    }
    Write-Host "Unsigned DEV bundled MSI: $Msi"
} finally {
    if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
}
