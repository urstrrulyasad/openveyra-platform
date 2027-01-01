param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern("^[0-9]{1,3}$")]
    [string]$JdkVersion,

    [ValidateSet("dev", "package-only", "source", "release")]
    [string]$Mode = "dev",

    [string]$PlatformVersion = "0.1.0-SNAPSHOT",
    [string]$PackageVersion = "",

    # Explicitly separate dev portable bundle / dev app-image launcher from real Windows MSI/EXE installers.
    [ValidateSet("bundle", "app-image", "msi", "exe")]
    [string]$Format = "bundle",

    [string]$OutputDir = "",
    [string]$JdkArtifact = "",
    [string]$AppJdkHome = "",
    [string]$MgmtRuntimeHome = "",
    [string]$OpenJdkSourceDir = "",
    [switch]$SkipMaven,
    [switch]$Offline
)
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $Root "target\dist\jdk$JdkVersion"
}

function Resolve-Python {
    foreach ($cand in @("python3", "python", "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($cmd) {
            try {
                $ver = & $cmd.Source --version 2>&1
                if ($LASTEXITCODE -eq 0 -and "$ver" -match "Python 3") { return $cmd.Source }
            } catch {}
        }
    }
    throw "Python 3 required to validate build/config/jdk-versions.yaml"
}

function Copy-PlatformJars([string]$DestDir, [string]$AgentPath, [string]$PlatVer) {
    Copy-Item $AgentPath "$DestDir\openveyra-agent.jar" -Force
    Copy-Item (Join-Path $Root "cli\target\openveyra-cli-$PlatVer.jar") "$DestDir\openveyra-cli.jar" -Force
    Copy-Item (Join-Path $Root "security-core\target\openveyra-security-core-$PlatVer.jar") "$DestDir\openveyra-security-core.jar" -Force
    Copy-Item (Join-Path $Root "shield-core\target\openveyra-shield-core-$PlatVer.jar") "$DestDir\openveyra-shield-core.jar" -Force
    Copy-Item (Join-Path $Root "ai-gateway\target\openveyra-ai-gateway-$PlatVer.jar") "$DestDir\openveyra-ai-gateway.jar" -Force
    Copy-Item (Join-Path $Root "agent-flow\target\openveyra-agent-flow-$PlatVer.jar") "$DestDir\openveyra-agent-flow.jar" -Force
    Copy-Item (Join-Path $Root "collector\target\openveyra-collector-$PlatVer.jar") "$DestDir\openveyra-collector.jar" -Force
    Copy-Item (Join-Path $Root "enterprise\target\openveyra-enterprise-$PlatVer.jar") "$DestDir\openveyra-enterprise.jar" -Force
}

$Py = Resolve-Python
$RequirePin = @()
if ($Mode -eq "release" -or $Mode -eq "source") {
    $RequirePin = @("--require-pinned")
}
$ConfigJson = & $Py (Join-Path $Root "scripts\validate_build_registry.py") --jdk-version $JdkVersion @RequirePin
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$Cfg = $ConfigJson | ConvertFrom-Json

Write-Host "=== OpenVeyra Parameterized Build ===" -ForegroundColor Cyan
Write-Host "  Mode                  : $Mode"
Write-Host "  Platform version      : $PlatformVersion"
Write-Host "  Role 1 - Boot JDK     : JDK $($Cfg.bootJdkMajor) (or $($Cfg.altBootJdkMajor)) [compile OpenJDK only]"
Write-Host "  Role 2 - App JDK      : JDK $($Cfg.major) ($($Cfg.securityUpdate), commit=$($Cfg.pinnedCommit))"
Write-Host "  Role 3 - Mgmt Runtime : Private JDK 17+ jlink runtime [isolated; never overrides JAVA_HOME]"
Write-Host "  Agent artifact        : $($Cfg.agentArtifact)"
Write-Host "  Default service port  : $($Cfg.defaultPort) (side-by-side safe)"
Write-Host "  WiX UpgradeCode       : $($Cfg.windowsUpgradeCode)"
Write-Host "  Artifact format       : $Format"

if ($Mode -eq "release" -or $Mode -eq "package-only") {
    throw "Verified app-JDK archive and private management-runtime installer packaging is not yet implemented on Windows; refusing to generate a release or package-only artifact."
}
if (-not [string]::IsNullOrWhiteSpace($JdkArtifact)) {
    throw "-JdkArtifact is not consumed by the current development/source build; refusing to ignore it."
}
if ($Format -in @("msi", "exe") -and ($Format -eq "exe" -or $AppJdkHome -or $MgmtRuntimeHome)) {
    if ($Mode -ne "dev" -or -not $AppJdkHome -or -not $MgmtRuntimeHome) {
        throw "Bundled Windows MSI/EXE requires dev mode and explicit -AppJdkHome and -MgmtRuntimeHome. Production release remains blocked."
    }
    if (-not $SkipMaven) {
        mvn -f (Join-Path $Root "pom.xml") -B clean verify
        if ($LASTEXITCODE -ne 0) { throw "Maven build failed" }
    }
    & (Join-Path $Root "packaging\windows\build-bundled-windows.ps1") -Config $Cfg -PlatformVersion $PlatformVersion -Format $Format -AppJdkHome $AppJdkHome -MgmtRuntimeHome $MgmtRuntimeHome -OutputDir $OutputDir -PackageVersion $PackageVersion
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    return
}
if ($PackageVersion) { throw "-PackageVersion is supported only for bundled DEV MSI/EXE." }
if ($MgmtRuntimeHome) {
    throw "-MgmtRuntimeHome is currently supported only for bundled dev MSI/EXE."
}
if ($Mode -eq "source") {
    throw "Full native Windows OpenJDK source build requires VS Build Tools + Cygwin/MSYS2 + boot JDK $($Cfg.bootJdkMajor)/$($Cfg.altBootJdkMajor). Use GitHub Actions workflow 'installers-and-jdk.yml' or a configured Windows build runner."
}

# Validate explicit -AppJdkHome if provided (never infer from folder name/registry).
$VerifiedAppJdkHome = ""
$ProbedAppJdkVersion = "MISSING"
if (-not [string]::IsNullOrWhiteSpace($AppJdkHome)) {
    $JavaExe = Join-Path $AppJdkHome "bin\java.exe"
    if (-not (Test-Path $JavaExe)) {
        throw "-AppJdkHome '$AppJdkHome' does not contain bin\java.exe"
    }
    $VerOut = (& $JavaExe -version 2>&1) -join " "
    if ($VerOut -match 'version "([^"]+)"') {
        $ProbedAppJdkVersion = $matches[1]
    }
    if ($LASTEXITCODE -ne 0 -or $ProbedAppJdkVersion -eq "MISSING") {
        throw "App JDK executable version probe failed."
    }
    $versionParts = $ProbedAppJdkVersion -split '[._+-]'
    $actualMajor = if ($versionParts[0] -eq "1" -and $versionParts.Length -gt 1) { $versionParts[1] } else { $versionParts[0] }
    if ($actualMajor -ne [string]$Cfg.major) {
        throw "App JDK major mismatch: selected $($Cfg.major), actual $ProbedAppJdkVersion."
    }
    $VerifiedAppJdkHome = (Resolve-Path $AppJdkHome).Path
    Write-Host "  Bundled App JDK probe : $ProbedAppJdkVersion ($VerifiedAppJdkHome)" -ForegroundColor Green
} else {
    Write-Host "  Bundled App JDK probe : NONE PROVIDED (artifact will be marked INCOMPLETE_DEV_PACKAGE)" -ForegroundColor Yellow
}

if (-not $SkipMaven) {
    Write-Host "Building shared OpenVeyra platform modules..."
    mvn -f (Join-Path $Root "pom.xml") -B package -DskipTests
    if ($LASTEXITCODE -ne 0) { throw "Maven build failed" }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$AgentPath = Join-Path $Root $Cfg.agentArtifact
if (-not (Test-Path $AgentPath)) {
    throw "Expected agent artifact missing: $AgentPath"
}

$AppJdkBundled = -not [string]::IsNullOrWhiteSpace($VerifiedAppJdkHome)
$Label = if (-not $AppJdkBundled) {
    "INCOMPLETE_DEV_PACKAGE"
} elseif ($Mode -eq "dev") {
    "DEV-FIXTURE-NOT-FOR-RELEASE"
} else {
    "QUALIFIED-CANDIDATE"
}

$Manifest = [ordered]@{
    product = "OpenVeyra"
    artifactKind = $Format
    label = $Label
    mode = $Mode
    platformVersion = $PlatformVersion
    applicationJdkMajor = [int]$Cfg.major
    applicationJdkBundled = $AppJdkBundled
    applicationJdkProbedVersion = $ProbedAppJdkVersion
    securityUpdate = $Cfg.securityUpdate
    upstreamRepository = $Cfg.repository
    pinnedCommit = $Cfg.pinnedCommit
    os = "windows"
    arch = "x64"
    agentArtifact = $Cfg.agentArtifact
    defaultPort = [int]$Cfg.defaultPort
    windowsUpgradeCode = $Cfg.windowsUpgradeCode
    capabilities = ($Cfg.capabilities -split ",")
    limitations = $Cfg.limitations
    offline = [bool]$Offline
}
$ManifestPath = Join-Path $OutputDir "openveyra-$PlatformVersion-jdk$($Cfg.major)-$Format-windows-x64.manifest.json"
$Manifest | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $ManifestPath

if ($Format -eq "msi" -or $Format -eq "exe") {
    # NEVER silently substitute an app-image for a real Windows installer!
    $WixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $WixCmd) {
        throw "Real Windows '$Format' installer requires WiX Toolset CLI ('wix'). No silent fallback to app-image is allowed. Use '-Format app-image' explicitly for a development launcher."
    }
    $MsiArgs = @{
        Version = ($PlatformVersion -replace "-SNAPSHOT$", "")
        JdkVersion = $Cfg.major
        JdkUpdate = $Cfg.securityUpdate
        UpgradeCode = $Cfg.windowsUpgradeCode
        DefaultPort = $Cfg.defaultPort
        AgentJar = $AgentPath
        OutputDir = $OutputDir
    }
    if ($Offline) { $MsiArgs["Offline"] = $true }
    & (Join-Path $Root "packaging\windows\build-windows.ps1") @MsiArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} elseif ($Format -eq "app-image") {
    $Jlink = Get-Command jlink -ErrorAction SilentlyContinue
    $Jpackage = Get-Command jpackage -ErrorAction SilentlyContinue
    if (-not $Jlink) { $Jlink = Get-ChildItem "C:\Program Files\Java\jdk-*\bin\jlink.exe" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1 }
    if (-not $Jpackage) { $Jpackage = Get-ChildItem "C:\Program Files\Java\jdk-*\bin\jpackage.exe" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1 }
    if (-not $Jlink -or -not $Jpackage) {
        throw "jlink.exe and jpackage.exe (JDK 17+) are required for -Format app-image."
    }
    $JlinkExe = if ($Jlink.Source) { $Jlink.Source } else { $Jlink.FullName }
    $JpackageExe = if ($Jpackage.Source) { $Jpackage.Source } else { $Jpackage.FullName }
    $MgmtRuntime = Join-Path $Root "target\mgmt-runtime"
    if (-not (Test-Path (Join-Path $MgmtRuntime "bin\java.exe"))) {
        Write-Host "Creating trimmed private JDK 17+ management runtime with jlink..."
        & $JlinkExe --add-modules java.base,java.logging,java.xml,java.sql,java.naming,java.management,java.instrument,java.net.http,java.security.jgss,java.desktop,jdk.attach,jdk.crypto.ec,jdk.jfr,jdk.unsupported `
            --strip-debug --no-man-pages --no-header-files --compress=2 --output $MgmtRuntime
        if ($LASTEXITCODE -ne 0) { throw "jlink failed" }
    }
    $AppInput = Join-Path $OutputDir "app-input"
    $OutBase = Join-Path $OutputDir "app-image"
    $AppName = "OpenVeyra-jdk$($Cfg.major)-dev-launcher"
    $CleanVer = ($PlatformVersion -replace "-SNAPSHOT$", "")
    if (Test-Path $AppInput) { Remove-Item -Recurse -Force $AppInput }
    if (Test-Path (Join-Path $OutBase $AppName)) { Remove-Item -Recurse -Force (Join-Path $OutBase $AppName) }
    New-Item -ItemType Directory -Force -Path $AppInput, $OutBase | Out-Null
    Copy-PlatformJars -DestDir $AppInput -AgentPath $AgentPath -PlatVer $PlatformVersion
    Copy-Item $ManifestPath "$AppInput\manifest.json"
    Copy-Item (Join-Path $Root "LICENSE") "$AppInput\LICENSE"
    & $JpackageExe --type app-image --name $AppName --app-version $CleanVer --vendor "OpenVeyra Project" `
        --input $AppInput --main-jar openveyra-cli.jar --main-class org.openveyra.cli.OpenVeyraCli `
        --runtime-image $MgmtRuntime --dest $OutBase --win-console
    if ($LASTEXITCODE -ne 0) { throw "jpackage failed" }

    $AppRoot = Join-Path $OutBase $AppName
    if ($AppJdkBundled) {
        Write-Host "Physically bundling application JDK into $AppRoot\app-jdk ..."
        Copy-Item -Recurse -Force $VerifiedAppJdkHome (Join-Path $AppRoot "app-jdk")
    }
    $RuntimeProps = @(
        "selectedJdkMajor=$($Cfg.major)"
        "buildMode=$Mode"
        "appJdkDir=app-jdk"
        "qualificationStatus=$Label"
    )
    $RuntimeProps | Set-Content -Encoding ASCII (Join-Path $AppRoot "openveyra-runtime.properties")

    $ZipPath = Join-Path $OutBase "$AppName-$CleanVer-windows-x64.zip"
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    Compress-Archive -Path $AppRoot -DestinationPath $ZipPath -Force
    $Hash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLower()
    "$Hash  $(Split-Path -Leaf $ZipPath)" | Set-Content -Encoding ASCII "$ZipPath.sha256"
    Write-Host "PASS: Built DEV app-image launcher (NOT an installer!): $AppRoot ($Label)" -ForegroundColor Green
    Write-Host "Portable ZIP: $ZipPath (sha256=$Hash)"
} else {
    $Stage = Join-Path $OutputDir "portable-bundle"
    if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
    New-Item -ItemType Directory -Force -Path "$Stage\bin", "$Stage\docs" | Out-Null
    Copy-PlatformJars -DestDir "$Stage\bin" -AgentPath $AgentPath -PlatVer $PlatformVersion
    Copy-Item $ManifestPath "$Stage\manifest.json"
    Copy-Item (Join-Path $Root "LICENSE") "$Stage\LICENSE"
    if ($AppJdkBundled) {
        Copy-Item -Recurse -Force $VerifiedAppJdkHome "$Stage\app-jdk"
    }
    @(
        "selectedJdkMajor=$($Cfg.major)"
        "buildMode=$Mode"
        "appJdkDir=app-jdk"
        "qualificationStatus=$Label"
    ) | Set-Content -Encoding ASCII "$Stage\openveyra-runtime.properties"
    Write-Host "PASS: Staged portable dev bundle (NOT an installer!) at $Stage ($Label)" -ForegroundColor Green
}
Write-Host "Manifest: $ManifestPath"
