param([Parameter(Mandatory)][string]$ArtifactRoot, [Parameter(Mandatory)][string]$UpgradeArtifactRoot)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Requires a disposable GitHub-hosted runner.'
}
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ArtifactRoot = (Resolve-Path -LiteralPath $ArtifactRoot).Path
$Upgrade = @(Get-ChildItem -LiteralPath $UpgradeArtifactRoot -Recurse -File -Filter 'DEV-BUNDLED-NOT-FOR-RELEASE-*jdk8-windows-x64.msi')
if ($Upgrade.Count -ne 1) { throw 'Expected exactly one upgrade fixture for JDK 8.' }
$Temp = Join-Path $env:RUNNER_TEMP ("ov-win-coexist-" + [guid]::NewGuid())
$Items = @{}
$Majors = @('8','17','21')
foreach ($Major in $Majors) {
    $Format = if ($Major -eq '17') { 'exe' } else { 'msi' }
    $Files = @(Get-ChildItem -LiteralPath $ArtifactRoot -Recurse -File -Filter "DEV-BUNDLED-NOT-FOR-RELEASE-*jdk$Major-windows-x64.$Format")
    if ($Files.Count -ne 1) { throw "Expected one JDK $Major $Format fixture." }
    $Install = Join-Path $env:ProgramFiles ("OpenVeyra\jdk-$Major")
    if (Test-Path -LiteralPath $Install) { throw 'Pre-existing installation: refusing coexistence test.' }
    $Cfg = python "$Root\scripts\validate_build_registry.py" --jdk-version $Major | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Registry check failed.' }
    $Items[$Major] = @{
        Major=$Major; Format=$Format; Installer=$Files[0].FullName
        Install=$Install; Port=[int]$Cfg.defaultPort
        Work=(Join-Path $Temp "jdk-$Major")
        Read=("test-read-" + [guid]::NewGuid().ToString('N'))
        Ingest=("test-ingest-" + [guid]::NewGuid().ToString('N'))
        Id=[guid]::NewGuid().ToString()
        Process=$null; Attempted=$false
    }
}
if (@($Items.Values | ForEach-Object { $_.Port } | Select-Object -Unique).Count -ne 3) { throw 'Expected unique ports.' }
New-Item -ItemType Directory -Path $Temp | Out-Null

function Invoke-Package($Item, [ValidateSet('install','uninstall','repair')][string]$Action) {
    $Log = Join-Path $Item.Work "$Action.log"
    if ($Item.Format -eq 'msi') {
        $Verb = switch ($Action) { install { '/i' } uninstall { '/x' } repair { '/fa' } }
        $File = 'msiexec.exe'
        $Arguments = @($Verb, ('"{0}"' -f $Item.Installer), '/qn','/norestart','/l*v', ('"{0}"' -f $Log))
    } else {
        if ($Action -eq 'repair') { throw 'This repair test is MSI-only.' }
        $File = $Item.Installer
        $Verb = if ($Action -eq 'install') { '/install' } else { '/uninstall' }
        $Arguments = @($Verb,'/quiet','/norestart','/log', ('"{0}"' -f $Log))
    }
    $P = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru
    if ($P.ExitCode -ne 0) { throw "JDK $($Item.Major) $Action returned $($P.ExitCode)." }
}

function Stop-Management($Item) {
    if ($Item.Process -and -not $Item.Process.HasExited) {
        Stop-Process -Id $Item.Process.Id
        $Item.Process.WaitForExit()
    }
    $Item.Process = $null
}
function Start-Management($Item) {
    # This explicitly starts local management processes, not Windows services.
    # Distinct per-major work directories produce independent embedded H2 stores.
    $env:OPENVEYRA_PORT = [string]$Item.Port
    $env:OPENVEYRA_BIND_ADDRESS = '127.0.0.1'
    $env:OPENVEYRA_INGEST_TOKEN = $Item.Ingest
    $env:OPENVEYRA_READ_TOKEN = $Item.Read
    $env:OPENVEYRA_BANKING_MODE = 'true'
    $env:OPENVEYRA_DB_URL = 'jdbc:h2:file:./data/openveyra;AUTO_SERVER=FALSE'
    $env:OPENVEYRA_DB_USER = 'sa'
    Remove-Item Env:OPENVEYRA_DB_PASSWORD -ErrorAction SilentlyContinue
    $Java = Join-Path $Item.Install 'mgmt-runtime\bin\java.exe'
    $Jar = Join-Path $Item.Install 'bin\openveyra-enterprise.jar'
    $Item.Process = Start-Process -FilePath $Java -ArgumentList @('-jar', ('"{0}"' -f $Jar)) -WorkingDirectory $Item.Work -RedirectStandardOutput (Join-Path $Item.Work 'server.out') -RedirectStandardError (Join-Path $Item.Work 'server.err') -PassThru
    $Base = "http://127.0.0.1:$($Item.Port)"
    for ($i=0; $i -lt 60; $i++) {
        if ($Item.Process.HasExited) { throw "JDK $($Item.Major) management process exited." }
        try {
            $Health = Invoke-WebRequest "$Base/health" -TimeoutSec 2
            if ($Health.StatusCode -eq 200) { return }
        } catch { }
        Start-Sleep -Seconds 1
    }
    throw "JDK $($Item.Major) management process did not become ready."
}
function Assert-Installed($Item) {
    $Java = Join-Path $Item.Install 'app-jdk\bin\java.exe'
    $Version = (& $Java -version 2>&1) -join ' '
    if ($LASTEXITCODE -ne 0 -or $Version -notmatch 'version "(?:1\.)?(\d+)') { throw 'Installed JVM probe failed.' }
    if ($Matches[1] -ne $Item.Major) { throw 'Wrong installed JVM major.' }
    $Doctor = & (Join-Path $Item.Install 'openveyra.cmd') doctor --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not ($Doctor.healthy -and $Doctor.appJdkBundled -and $Doctor.managementRuntimeBundled -and $Doctor.studioBundled) -or $Doctor.externalDepsRequired) {
        throw "JDK $($Item.Major) installed package is incomplete."
    }
}
function Assert-Isolated($Item) {
    if (-not $Item.Process -or $Item.Process.HasExited) { throw 'Management process not alive.' }
    $Base = "http://127.0.0.1:$($Item.Port)"
    $Headers = @{Authorization=('Bearer ' + $Item.Read)}
    $Studio = Invoke-WebRequest "$Base/console/index.html" -TimeoutSec 10
    if ($Studio.StatusCode -ne 200 -or -not $Studio.Content) { throw 'Studio unavailable.' }
    $Fleet = Invoke-RestMethod "$Base/api/v1/instances" -Headers $Headers -TimeoutSec 10
    $Observed = @($Fleet.instances | ForEach-Object { $_.latest.instanceId })
    if ($Observed.Count -ne 1 -or $Observed[0] -ne $Item.Id) { throw "JDK $($Item.Major) fleet leaked or lost data." }
    foreach ($Other in ($Items.Values | Where-Object { $_.Major -ne $Item.Major })) {
        $Denied = Invoke-WebRequest "$Base/api/v1/instances" -Headers @{Authorization=('Bearer ' + $Other.Read)} -TimeoutSec 10 -SkipHttpErrorCheck
        if ($Denied.StatusCode -ne 401) { throw 'Cross-instance read credential accepted.' }
    }
    $License = Invoke-RestMethod "$Base/api/v1/platform/license" -Headers $Headers -TimeoutSec 10
    if ($License.edition -ne 'Community' -or -not ($License.standardJvmAllowed -and $License.essentialSecurityAllowed -and $License.auditReadAllowed)) {
        throw 'Community invariants failed.'
    }
}

try {
    foreach ($Major in $Majors) {
        $Item = $Items[$Major]
        New-Item -ItemType Directory -Path $Item.Work | Out-Null
        $Item.Attempted = $true
        Invoke-Package $Item install
        Assert-Installed $Item
        Start-Management $Item
        $Payload = @{
            schemaVersion=1; instanceId=$Item.Id; timestampEpochMs=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            uptimeMs=10; heapUsedBytes=10; heapCommittedBytes=20; heapMaxBytes=100
            liveThreads=1; gcCollections=0; gcCollectionTimeMs=0; processCpuTimeNs=10
        } | ConvertTo-Json -Compress
        $Result = Invoke-WebRequest "http://127.0.0.1:$($Item.Port)/api/v1/metrics" -Method POST -Body $Payload -ContentType 'application/json' -Headers @{Authorization=('Bearer ' + $Item.Ingest)} -TimeoutSec 10
        if ($Result.StatusCode -ne 204) { throw 'Synthetic telemetry ingest failed.' }
    }
    foreach ($Major in $Majors) { Assert-Isolated $Items[$Major] }
    $Pid17 = $Items['17'].Process.Id
    $Pid21 = $Items['21'].Process.Id

    # Same-version MSI repair must preserve this major's independent H2 state
    # and must not stop the other two installed management processes.
    Stop-Management $Items['8']
    Invoke-Package $Items['8'] repair
    Assert-Installed $Items['8']
    Start-Management $Items['8']
    foreach ($Major in $Majors) { Assert-Isolated $Items[$Major] }
    if ($Items['17'].Process.Id -ne $Pid17 -or $Items['21'].Process.Id -ne $Pid21) { throw 'Unrelated process restarted.' }

    # A real MSI major upgrade from 0.1.1 to 0.1.2 using identical code.
    # Keep the old source MSI for the downgrade-denial check; uninstall only the current one.
    $Old = $Items['8'].Installer
    Stop-Management $Items['8']
    $Items['8'].Installer = $Upgrade[0].FullName
    Invoke-Package $Items['8'] install
    $Registered = @(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.DisplayName -eq 'OpenVeyra JDK 8 Community (DEV preview)' -and $_.WindowsInstaller -eq 1 })
    if ($Registered.Count -ne 1 -or $Registered[0].DisplayVersion -ne '0.1.2') { throw 'Upgrade did not replace the original MSI registration.' }
    if ('packageVersion=0.1.2' -notin (Get-Content -LiteralPath (Join-Path $Items['8'].Install 'openveyra-runtime.properties'))) { throw 'Upgrade payload version mismatch.' }
    $DowngradeLog = Join-Path $Items['8'].Work 'downgrade.log'
    $Rejected = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', ('"{0}"' -f $Old), '/qn', '/norestart', '/l*v', ('"{0}"' -f $DowngradeLog)) -Wait -PassThru
    if ($Rejected.ExitCode -ne 1603) { throw "Expected Windows Installer downgrade rejection, got $($Rejected.ExitCode)." }
    if ('packageVersion=0.1.2' -notin (Get-Content -LiteralPath (Join-Path $Items['8'].Install 'openveyra-runtime.properties'))) { throw 'Rejected downgrade modified installed version.' }
    Assert-Installed $Items['8']
    Start-Management $Items['8']
    foreach ($Major in $Majors) { Assert-Isolated $Items[$Major] }
    if ($Items['17'].Process.Id -ne $Pid17 -or $Items['21'].Process.Id -ne $Pid21) { throw 'Upgrade restarted an unrelated process.' }

    # Selectively remove the Burn-installed variant while the other two run.
    Stop-Management $Items['17']
    Invoke-Package $Items['17'] uninstall
    if (Test-Path -LiteralPath $Items['17'].Install) { throw 'Selective uninstall left installed files.' }
    if (-not (Test-Path -LiteralPath (Join-Path $Items['17'].Work 'data\openveyra.mv.db'))) { throw 'Selective uninstall lost H2 data.' }
    $Items['17'].Attempted = $false
    Assert-Isolated $Items['8']
    Assert-Isolated $Items['21']
    if ($Items['21'].Process.Id -ne $Pid21) { throw 'Unrelated JDK 21 process restarted.' }
    Write-Host 'Windows JDK 8/17/21 co-install, authenticated fleet isolation, independent H2, MSI repair, versioned upgrade, downgrade rejection and selective Burn uninstall passed.'
} catch {
    Get-ChildItem -LiteralPath $Temp -Recurse -File | Where-Object { $_.Name -in @('server.out','server.err') } | ForEach-Object {
        Get-Content -LiteralPath $_.FullName -Tail 20
    }
    throw
} finally {
    foreach ($Major in $Majors) { Stop-Management $Items[$Major] }
    foreach ($Major in @('21','17','8')) {
        $Item = $Items[$Major]
        if ($Item.Attempted -and (Test-Path -LiteralPath $Item.Install)) { Invoke-Package $Item uninstall }
        if (Test-Path -LiteralPath $Item.Install) { throw "JDK $Major installed files remain." }
    }
    Remove-Item -LiteralPath $Temp -Recurse -Force
}
