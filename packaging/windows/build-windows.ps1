param(
    [string]$Version = "0.1.0",
    [string]$JdkVersion = "21",
    [string]$JdkUpdate = "21.0.13+9",
    [string]$UpgradeCode = "D4B2C9A0-5A18-4F6D-9B72-3C8C4E120021",
    [string]$DefaultPort = "18021",
    [string]$AgentJar = "",
    [string]$OutputDir = "",
    [switch]$Offline
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Stage = Join-Path $Root "target\msi-stage-jdk$JdkVersion"
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $Root "target\installers"
}
New-Item -ItemType Directory -Force -Path "$Stage\bin", $OutputDir | Out-Null

$wix = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wix) {
    Write-Error "WiX Toolset CLI ('wix') not found. Install via: dotnet tool install --global wix"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($AgentJar)) {
    $AgentJar = if ([int]$JdkVersion -lt 17) {
        Get-Item "$Root\agent-java8\target\openveyra-agent-java8-*.jar" | Select-Object -First 1 -ExpandProperty FullName
    } else {
        Get-Item "$Root\agent\target\openveyra-agent-*.jar" | Select-Object -First 1 -ExpandProperty FullName
    }
}

Copy-Item $AgentJar "$Stage\bin\openveyra-agent.jar" -Force
Copy-Item "$Root\collector\target\openveyra-collector-*.jar" "$Stage\bin\openveyra-collector.jar" -Force
Copy-Item "$Root\enterprise\target\openveyra-enterprise-*.jar" "$Stage\bin\openveyra-enterprise.jar" -Force
Copy-Item "$Root\cli\target\openveyra-cli-*.jar" "$Stage\bin\openveyra-cli.jar" -Force
Copy-Item "$Root\security-core\target\openveyra-security-core-*.jar" "$Stage\bin\openveyra-security-core.jar" -Force
Copy-Item "$Root\shield-core\target\openveyra-shield-core-*.jar" "$Stage\bin\openveyra-shield-core.jar" -Force
Copy-Item "$Root\ai-gateway\target\openveyra-ai-gateway-*.jar" "$Stage\bin\openveyra-ai-gateway.jar" -Force
Copy-Item "$Root\agent-flow\target\openveyra-agent-flow-*.jar" "$Stage\bin\openveyra-agent-flow.jar" -Force

$Suffix = if ($Offline) { "-offline" } else { "" }
$MsiName = "OpenVeyra-$Version-jdk$JdkVersion$Suffix-windows-x64.msi"
$MsiPath = Join-Path $OutputDir $MsiName

wix build (Join-Path $PSScriptRoot "openveyra.wxs") `
    -d "ProductVersion=$Version" `
    -d "JdkVersion=$JdkVersion" `
    -d "UpgradeCode=$UpgradeCode" `
    -d "StageDir=$Stage" `
    -o $MsiPath

Write-Host "Built $MsiPath (defaultPort=$DefaultPort, jdkUpdate=$JdkUpdate)"
Write-Host "NOTE: Production releases MUST be Authenticode-signed with signtool.exe before distribution."
