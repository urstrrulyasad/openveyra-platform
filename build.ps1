param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern("^[0-9]{1,3}$")]
    [string]$JdkVersion,

    [ValidateSet("dev", "package-only", "source", "release")]
    [string]$Mode = "dev",

    [string]$PlatformVersion = "0.1.0-SNAPSHOT",

    [ValidateSet("bundle", "msi", "exe")]
    [string]$Format = "bundle",

    [string]$OutputDir = "",
    [string]$JdkArtifact = "",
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
Write-Host "  Output format         : $Format"

if ($Mode -eq "release") {
    if ([string]::IsNullOrWhiteSpace($JdkArtifact) -or -not (Test-Path $JdkArtifact)) {
        throw "Release mode requires -JdkArtifact pointing to an independently compiled, verified OpenVeyra JDK $($Cfg.major) archive."
    }
}
if ($Mode -eq "package-only") {
    if ([string]::IsNullOrWhiteSpace($JdkArtifact) -or -not (Test-Path $JdkArtifact)) {
        throw "Package-only mode requires -JdkArtifact <path>."
    }
}
if ($Mode -eq "source") {
    throw "Full native Windows OpenJDK source build requires VS Build Tools + Cygwin/MSYS2 + boot JDK $($Cfg.bootJdkMajor)/$($Cfg.altBootJdkMajor). Use GitHub Actions workflow 'installers-and-jdk.yml' or a configured Windows build runner."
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

$Label = if ($Mode -eq "dev") { "DEV-FIXTURE-NOT-FOR-RELEASE" } else { "QUALIFIED-CANDIDATE" }
$Manifest = [ordered]@{
    product = "OpenVeyra"
    label = $Label
    mode = $Mode
    platformVersion = $PlatformVersion
    applicationJdkMajor = [int]$Cfg.major
    securityUpdate = $Cfg.securityUpdate
    upstreamRepository = $Cfg.repository
    pinnedCommit = $Cfg.pinnedCommit
    managementRuntimeMajor = 17
    os = "windows"
    arch = "x64"
    agentArtifact = $Cfg.agentArtifact
    defaultPort = [int]$Cfg.defaultPort
    windowsUpgradeCode = $Cfg.windowsUpgradeCode
    capabilities = ($Cfg.capabilities -split ",")
    limitations = $Cfg.limitations
    offline = [bool]$Offline
}
$ManifestPath = Join-Path $OutputDir "openveyra-$PlatformVersion-jdk$($Cfg.major)-windows-x64.manifest.json"
$Manifest | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $ManifestPath

if ($Format -eq "msi" -or $Format -eq "exe") {
    $WixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if ($WixCmd) {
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
    } elseif ($Format -eq "exe" -and $Mode -ne "release") {
        Write-Host "WiX Toolset not found; building DEV app-image EXE + ZIP using jlink + jpackage (DEV-FIXTURE-NOT-FOR-RELEASE)..." -ForegroundColor Yellow
        $Jlink = Get-Command jlink -ErrorAction SilentlyContinue
        $Jpackage = Get-Command jpackage -ErrorAction SilentlyContinue
        if (-not $Jlink) {
            $Cand = Get-ChildItem "C:\Program Files\Java\jdk-*\bin\jlink.exe" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($Cand) { $Jlink = $Cand }
        }
        if (-not $Jpackage) {
            $Cand = Get-ChildItem "C:\Program Files\Java\jdk-*\bin\jpackage.exe" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($Cand) { $Jpackage = $Cand }
        }
        if (-not $Jlink -or -not $Jpackage) {
            throw "jlink.exe and jpackage.exe (JDK 17+) are required to build the Windows app-image EXE."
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
        $InstallerOut = Join-Path $OutputDir "installer"
        $AppName = "OpenVeyra-jdk$($Cfg.major)"
        $CleanVer = ($PlatformVersion -replace "-SNAPSHOT$", "")
        if (Test-Path $AppInput) { Remove-Item -Recurse -Force $AppInput }
        if (Test-Path (Join-Path $InstallerOut $AppName)) { Remove-Item -Recurse -Force (Join-Path $InstallerOut $AppName) }
        New-Item -ItemType Directory -Force -Path $AppInput, $InstallerOut | Out-Null
        Copy-Item $AgentPath "$AppInput\openveyra-agent.jar"
        Copy-Item (Join-Path $Root "cli\target\openveyra-cli-$PlatformVersion.jar") "$AppInput\openveyra-cli.jar"
        Copy-Item (Join-Path $Root "security-core\target\openveyra-security-core-$PlatformVersion.jar") "$AppInput\openveyra-security-core.jar"
        Copy-Item (Join-Path $Root "shield-core\target\openveyra-shield-core-$PlatformVersion.jar") "$AppInput\openveyra-shield-core.jar"
        Copy-Item (Join-Path $Root "ai-gateway\target\openveyra-ai-gateway-$PlatformVersion.jar") "$AppInput\openveyra-ai-gateway.jar"
        Copy-Item (Join-Path $Root "agent-flow\target\openveyra-agent-flow-$PlatformVersion.jar") "$AppInput\openveyra-agent-flow.jar"
        Copy-Item (Join-Path $Root "collector\target\openveyra-collector-$PlatformVersion.jar") "$AppInput\openveyra-collector.jar"
        Copy-Item (Join-Path $Root "enterprise\target\openveyra-enterprise-$PlatformVersion.jar") "$AppInput\openveyra-enterprise.jar"
        Copy-Item $ManifestPath "$AppInput\manifest.json"
        Copy-Item (Join-Path $Root "LICENSE") "$AppInput\LICENSE"
        & $JpackageExe --type app-image --name $AppName --app-version $CleanVer --vendor "OpenVeyra Project" `
            --input $AppInput --main-jar openveyra-cli.jar --main-class org.openveyra.cli.OpenVeyraCli `
            --runtime-image $MgmtRuntime --dest $InstallerOut --win-console
        if ($LASTEXITCODE -ne 0) { throw "jpackage failed" }
        $ZipPath = Join-Path $InstallerOut "$AppName-$CleanVer-dev-windows-x64.zip"
        if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
        Compress-Archive -Path (Join-Path $InstallerOut $AppName) -DestinationPath $ZipPath -Force
        $Hash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLower()
        "$Hash  $(Split-Path -Leaf $ZipPath)" | Set-Content -Encoding ASCII "$ZipPath.sha256"
        Write-Host "PASS: Built $AppName.exe app-image + ZIP ($ZipPath, sha256=$Hash)" -ForegroundColor Green
    } else {
        throw "WiX Toolset CLI ('wix') is required for format '$Format' in mode '$Mode'."
    }
} else {
    $Stage = Join-Path $OutputDir "stage"
    if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
    New-Item -ItemType Directory -Force -Path "$Stage\bin", "$Stage\docs" | Out-Null
    Copy-Item $AgentPath "$Stage\bin\openveyra-agent.jar"
    Copy-Item (Join-Path $Root "cli\target\openveyra-cli-$PlatformVersion.jar") "$Stage\bin\openveyra-cli.jar"
    Copy-Item (Join-Path $Root "security-core\target\openveyra-security-core-$PlatformVersion.jar") "$Stage\bin\openveyra-security-core.jar"
    Copy-Item (Join-Path $Root "shield-core\target\openveyra-shield-core-$PlatformVersion.jar") "$Stage\bin\openveyra-shield-core.jar"
    Copy-Item (Join-Path $Root "ai-gateway\target\openveyra-ai-gateway-$PlatformVersion.jar") "$Stage\bin\openveyra-ai-gateway.jar"
    Copy-Item (Join-Path $Root "agent-flow\target\openveyra-agent-flow-$PlatformVersion.jar") "$Stage\bin\openveyra-agent-flow.jar"
    Copy-Item (Join-Path $Root "collector\target\openveyra-collector-$PlatformVersion.jar") "$Stage\bin\openveyra-collector.jar"
    Copy-Item (Join-Path $Root "enterprise\target\openveyra-enterprise-$PlatformVersion.jar") "$Stage\bin\openveyra-enterprise.jar"
    Copy-Item $ManifestPath "$Stage\manifest.json"
    Copy-Item (Join-Path $Root "LICENSE") "$Stage\LICENSE"
    Write-Host "PASS: Staged $Label bundle at $Stage" -ForegroundColor Green
}
Write-Host "Manifest: $ManifestPath"
