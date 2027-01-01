param([Parameter(Mandatory)][string]$ArtifactRoot)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required.' }
$File = @(Get-ChildItem -LiteralPath $ArtifactRoot -Recurse -File -Filter 'DEV-BUNDLED-NOT-FOR-RELEASE-*jdk21-windows-x64.msi')
if ($File.Count -ne 1) { throw 'Exactly one JDK 21 MSI required.' }
$Install = Join-Path $env:ProgramFiles 'OpenVeyra\jdk-21'
$StateRoot = Join-Path $env:LOCALAPPDATA 'OpenVeyraStudio'
$State = Join-Path $StateRoot 'jdk-21'
$Shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'OpenVeyra\OpenVeyra JDK 21 Studio.lnk'
if ((Test-Path -LiteralPath $Install) -or (Test-Path -LiteralPath $StateRoot) -or (Test-Path -LiteralPath $Shortcut)) { throw 'Pre-existing installation/state; refusing test.' }
$Temp = Join-Path $env:RUNNER_TEMP ('ov-local-studio-'+[guid]::NewGuid())
New-Item -ItemType Directory -Path $Temp | Out-Null
$Port=18021
$Base="http://127.0.0.1:$Port"
$Attempted=$false
function Call-Msi([string]$Verb) {
    $p=Start-Process msiexec.exe -ArgumentList @($Verb,('"{0}"' -f $File[0].FullName),'/qn','/norestart','/l*v',('"{0}"' -f (Join-Path $Temp "$($Verb.TrimStart('/')).log"))) -Wait -PassThru
    if ($p.ExitCode -ne 0) {throw "MSI returned $($p.ExitCode)"}
}
function Assert-Private([string]$Path) {
    $Acl=Get-Acl -LiteralPath $Path
    $Caller=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $Owner=([Security.Principal.NTAccount]::new($Acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
    if ($Owner -ne $Caller) {throw 'State owner mismatch.'}
    foreach ($Rule in $Acl.Access) {
        if ($Rule.AccessControlType -eq 'Allow') {
            $Sid=$Rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($Sid -notin @($Caller,'S-1-5-18','S-1-5-32-544')) {throw 'Unexpected allow ACL on private state.'}
        }
    }
}
try {
    $Attempted=$true
    Call-Msi '/i'
    if (-not (Test-Path -LiteralPath $Shortcut)) {throw 'Installed Start Menu shortcut missing.'}
    $env:OPENVEYRA_PORT=[string]$Port
    $Cmd=Join-Path $Install 'openveyra.cmd'
    # First run starts actual bundled management JVM with no manually supplied secrets.
    Remove-Item Env:OPENVEYRA_READ_TOKEN,Env:OPENVEYRA_INGEST_TOKEN -ErrorAction SilentlyContinue
    $Output=(& $Cmd studio --start --no-browser) -join ' '
    if ($LASTEXITCODE -ne 0 -or $Output -notlike '*Started local OpenVeyra Studio*' -or $Output -notlike "*$Base/console/index.html*") {throw "Studio first run failed."}
    foreach ($Path in @($StateRoot,$State,(Join-Path $State 'read-token'),(Join-Path $State 'ingest-token'))) {Assert-Private $Path}
    $Read=(Get-Content -LiteralPath (Join-Path $State 'read-token') -Raw).Trim()
    $Ingest=(Get-Content -LiteralPath (Join-Path $State 'ingest-token') -Raw).Trim()
    if ($Read -notmatch '^[A-Za-z0-9_-]{43}$' -or $Ingest -notmatch '^[A-Za-z0-9_-]{43}$' -or $Read -eq $Ingest -or $Output.Contains($Read) -or $Output.Contains($Ingest)) {throw 'Credential generation or redaction failed.'}
    $Headers=@{Authorization="Bearer $Read"}
    $Overview=Invoke-RestMethod "$Base/api/v1/platform/overview" -Headers $Headers -TimeoutSec 10
    if ($Overview.storageEngine -ne 'h2-embedded' -or -not $Overview.bankingMode) {throw 'Local default storage/security policy failed.'}
    $Denied=Invoke-WebRequest "$Base/api/v1/instances" -Headers @{Authorization="Bearer $Ingest"} -SkipHttpErrorCheck -TimeoutSec 10
    if ($Denied.StatusCode -ne 401) {throw 'Ingest credential read accepted.'}
    $Id=[guid]::NewGuid().ToString()
    $Payload=@{schemaVersion=1;instanceId=$Id;timestampEpochMs=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();uptimeMs=10;heapUsedBytes=10;heapCommittedBytes=20;heapMaxBytes=100;liveThreads=1;gcCollections=0;gcCollectionTimeMs=0;processCpuTimeNs=10}|ConvertTo-Json -Compress
    $Result=Invoke-WebRequest "$Base/api/v1/metrics" -Method POST -Headers @{Authorization="Bearer $Ingest"} -ContentType 'application/json' -Body $Payload -TimeoutSec 10
    if ($Result.StatusCode -ne 204) {throw 'Local ingest failed.'}
    $Identity=Get-Content -LiteralPath (Join-Path $State 'studio.process') -Raw
    $Output=(& $Cmd studio --start --no-browser)-join ' '
    if ($LASTEXITCODE -ne 0 -or $Output -notlike '*already running*' -or $Identity -ne (Get-Content -LiteralPath (Join-Path $State 'studio.process') -Raw)) {throw 'Duplicate Studio startup.'}
    $Output=(& $Cmd studio --rotate-token read 2>&1)-join ' '
    if ($LASTEXITCODE -eq 0 -or $Output.Contains($Read) -or $Output.Contains($Ingest)) {throw 'Live rotation allowed or token disclosed.'}
    & $Cmd studio --stop --no-browser
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath (Join-Path $State 'studio.process'))) {throw 'Studio stop failed.'}
    $OldRead=$Read
    $OldIngest=$Ingest
    $Output=(& $Cmd studio --rotate-token read)-join ' '
    if ($LASTEXITCODE -ne 0) {throw 'Read token rotation failed.'}
    $Read=(Get-Content -LiteralPath (Join-Path $State 'read-token') -Raw).Trim()
    if ($OldRead -ceq $Read -or $Output.Contains($Read) -or $Output.Contains($OldRead) -or $Ingest -cne (Get-Content -LiteralPath (Join-Path $State 'ingest-token') -Raw).Trim()) {throw 'Read rotation isolation failed.'}
    $Output=(& $Cmd studio --rotate-token ingest)-join ' '
    if ($LASTEXITCODE -ne 0) {throw 'Ingest token rotation failed.'}
    $Ingest=(Get-Content -LiteralPath (Join-Path $State 'ingest-token') -Raw).Trim()
    if ($OldIngest -ceq $Ingest -or $Output.Contains($Ingest) -or $Output.Contains($OldIngest) -or $Read -cne (Get-Content -LiteralPath (Join-Path $State 'read-token') -Raw).Trim()) {throw 'Ingest rotation isolation failed.'}
    foreach ($Path in @((Join-Path $State 'read-token'),(Join-Path $State 'ingest-token'))) {Assert-Private $Path}
    $Headers=@{Authorization="Bearer $Read"}
    # Refuse unrelated listeners without exposing local credentials.
    $Listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$Port)
    try {
        $Listener.Start()
        $Output=(& $Cmd studio --start --no-browser 2>&1)-join ' '
        if ($LASTEXITCODE -eq 0 -or $Output.Contains($Read) -or $Output.Contains($Ingest)) {throw 'Port conflict did not fail closed.'}
    } finally {$Listener.Stop()}
    & $Cmd studio --start --no-browser
    if ($LASTEXITCODE -ne 0) {throw 'Studio restart failed.'}
    $Denied=Invoke-WebRequest "$Base/api/v1/instances" -Headers @{Authorization="Bearer $OldRead"} -SkipHttpErrorCheck -TimeoutSec 10
    if ($Denied.StatusCode -ne 401) {throw 'Retired read token still accepted.'}
    $Denied=Invoke-WebRequest "$Base/api/v1/metrics" -Method POST -Headers @{Authorization="Bearer $OldIngest"} -ContentType 'application/json' -Body $Payload -SkipHttpErrorCheck -TimeoutSec 10
    if ($Denied.StatusCode -ne 401) {throw 'Retired ingest token still accepted.'}
    $Instances=Invoke-RestMethod "$Base/api/v1/instances" -Headers $Headers -TimeoutSec 10
    if (@($Instances.instances).Count -ne 1 -or $Instances.instances[0].latest.instanceId -ne $Id) {throw 'H2 state not retained.'}
    & $Cmd studio --stop --no-browser
    if ($LASTEXITCODE -ne 0) {throw 'Final Studio stop failed.'}
    Call-Msi '/x'
    if ((Test-Path -LiteralPath $Install) -or (Test-Path -LiteralPath $Shortcut) -or -not (Test-Path -LiteralPath (Join-Path $State 'data\openveyra.mv.db'))) {throw 'Uninstall/retention invariant failed.'}
    $Attempted=$false
    Write-Host 'Windows first-run Studio, private ACLs/credentials, listener ownership, reuse, stop/restart, persistent H2 and shortcut uninstall passed.'
} finally {
    if (Test-Path -LiteralPath (Join-Path $Install 'openveyra.cmd')) {
        & (Join-Path $Install 'openveyra.cmd') studio --stop --no-browser
    }
    if ($Attempted -and (Test-Path -LiteralPath $Install)) {Call-Msi '/x'}
    if (Test-Path -LiteralPath $StateRoot) {Remove-Item -LiteralPath $StateRoot -Recurse -Force}
    Remove-Item -LiteralPath $Temp -Recurse -Force
}
