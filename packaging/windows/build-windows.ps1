param(
    [string]$Version = "0.1.0",
    [switch]$Offline
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Stage = Join-Path $Root "target\msi-stage"
$OutDir = Join-Path $Root "target\installers"
New-Item -ItemType Directory -Force -Path "$Stage\bin", $OutDir | Out-Null

# Explicit prerequisite verification — never silently skip signing or tooling.
$wix = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wix) {
    Write-Error "WiX Toolset v4 CLI ('wix') not found. Install WiX v4 (dotnet tool install --global wix) on a Windows packaging runner."
    exit 1
}

Copy-Item "$Root\agent\target\openveyra-agent-*.jar" "$Stage\bin\openveyra-agent.jar" -Force
Copy-Item "$Root\agent-java8\target\openveyra-agent-java8-*.jar" "$Stage\bin\openveyra-agent-java8.jar" -Force
Copy-Item "$Root\collector\target\openveyra-collector-*.jar" "$Stage\bin\openveyra-collector.jar" -Force
Copy-Item "$Root\enterprise\target\openveyra-enterprise-*.jar" "$Stage\bin\openveyra-enterprise.jar" -Force
Copy-Item "$Root\cli\target\openveyra-cli-*.jar" "$Stage\bin\openveyra-cli.jar" -Force
Copy-Item "$Root\security-core\target\openveyra-security-core-*.jar" "$Stage\bin\openveyra-security-core.jar" -Force

# Check jpackage/WiX compatibility explicitly
Write-Host "Checking WiX version:"
wix --version
$MsiName = if ($Offline) { "OpenVeyra-$Version-offline-windows-x64.msi" } else { "OpenVeyra-$Version-windows-x64.msi" }
$MsiPath = Join-Path $OutDir $MsiName

wix build (Join-Path $PSScriptRoot "openveyra.wxs") `
    -d "ProductVersion=$Version" `
    -d "StageDir=$Stage" `
    -o $MsiPath

Write-Host "Built $MsiPath"
Write-Host "NOTE: Production releases MUST be Authenticode-signed with signtool.exe before distribution."
