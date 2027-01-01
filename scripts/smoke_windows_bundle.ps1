param(
    [Parameter(Mandatory)][ValidateSet('8','11','17','21','25')][string]$JdkVersion,
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][ValidateSet('msi','exe')][string]$Format,
    [string]$ExpectedPackageVersion = ''
)
# Disposable CI machines only; never automatically remove a customer installation.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires a disposable GitHub-hosted runner.' }
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Install = Join-Path $env:ProgramFiles "OpenVeyra\jdk-$JdkVersion"
if (Test-Path -LiteralPath $Install) { throw 'Preexisting installation; refusing smoke test.' }
$Installer = (Resolve-Path $Installer).Path
$Temp = Join-Path $env:RUNNER_TEMP ("ov-win-smoke-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Temp | Out-Null
$Server = $null
$InstallAttempted = $false
function Invoke-Installer([switch]$Uninstall) {
    if ($Format -eq 'msi') {
        $Verb = if ($Uninstall) { '/x' } else { '/i' }
        $Path = 'msiexec.exe'
        $Args = @($Verb, ('"{0}"' -f $Installer), '/qn', '/norestart', '/l*v', ('"{0}"' -f (Join-Path $Temp 'msi.log')))
    } else {
        $Verb = if ($Uninstall) { '/uninstall' } else { '/install' }
        $Path = $Installer
        $Args = @($Verb, '/quiet', '/norestart', '/log', ('"{0}"' -f (Join-Path $Temp 'bundle.log')))
    }
    $P = Start-Process -FilePath $Path -ArgumentList $Args -Wait -PassThru
    if ($P.ExitCode -ne 0) { throw "Installer returned $($P.ExitCode)" }
}
try {
    $InstallAttempted = $true
    Invoke-Installer
    if ($ExpectedPackageVersion) {
        $Registered = @(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
            Where-Object { $_.DisplayName -eq "OpenVeyra JDK $JdkVersion Community (DEV preview)" -and $_.WindowsInstaller -eq 1 })
        if ($Registered.Count -ne 1 -or $Registered[0].DisplayVersion -ne $ExpectedPackageVersion) {
            throw 'Installed MSI registration does not match expected candidate version.'
        }
        if ("packageVersion=$ExpectedPackageVersion" -notin (Get-Content -LiteralPath "$Install\openveyra-runtime.properties")) {
            throw 'Installed runtime metadata does not match package version.'
        }
    }
    Remove-Item Env:JAVA_HOME -ErrorAction SilentlyContinue
    $Java = Join-Path $Install 'app-jdk\bin\java.exe'
    $Javac = Join-Path $Install 'app-jdk\bin\javac.exe'
    @'
class Smoke {
    public static void main(String[] args) {
        String v = System.getProperty("java.specification.version");
        int major = Integer.parseInt(v.startsWith("1.") ? v.substring(2) : v);
        if (major != Integer.parseInt(args[0])) throw new AssertionError("Wrong JDK");
    }
}
'@ | Set-Content -Encoding ascii -LiteralPath "$Temp\Smoke.java"
    & $Javac "$Temp\Smoke.java"
    if ($LASTEXITCODE -ne 0) { throw 'Installed compiler failed.' }
    & $Java -cp $Temp Smoke $JdkVersion
    if ($LASTEXITCODE -ne 0) { throw 'Installed application JVM failed.' }
    $Doctor = & "$Install\openveyra.cmd" doctor --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not ($Doctor.healthy -and $Doctor.appJdkBundled -and $Doctor.managementRuntimeBundled -and $Doctor.studioBundled) -or $Doctor.externalDepsRequired -or $Doctor.qualificationStatus -ne 'DEV-FIXTURE-NOT-FOR-RELEASE') { throw 'Installed doctor checks failed.' }
    # Exercise the actual installed launcher, not a direct java -cp test.
    # The CLI jar is thin and requires the bundled security-core dependency.
    $Heap = & "$Install\openveyra.cmd" diagnose --isolated-heap 90 100 --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $Heap.isolated -or $Heap.heapPercent -ne 90 -or $Heap.pressure -ne 'HIGH') { throw 'AppContainer heap diagnostic failed.' }
    $CliLicense = & "$Install\openveyra.cmd" manage license --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $CliLicense.edition -ne 'Community' -or -not $CliLicense.standardJvmAllowed) { throw 'Installed launcher cannot load its security dependencies.' }
    # Read-only ownership check against the actual fixture, with no maintenance key or activation.
    $Ownership = & "$Install\openveyra.cmd" update bundle-status $JdkVersion --json | ConvertFrom-Json
    $ExpectedOwner = if ($Format -eq 'exe') { 'RELATED_BUNDLE' } else { 'NONE_DETECTED' }
    if ($LASTEXITCODE -ne 0 -or $Ownership.bundleRegistration -cne $ExpectedOwner -or
        $Ownership.jdkMajor -ne [int]$JdkVersion -or $Ownership.activationPerformed -ne $false) {
        throw 'Unexpected Windows EXE registration evidence.'
    }
    $CliProviders = & "$Install\openveyra.cmd" manage ai providers
    if ($LASTEXITCODE -ne 0 -or ($CliProviders -join ' ') -notlike '*ollama*') { throw 'Installed launcher cannot start optional local AI commands.' }
    $Cfg = python "$Root\scripts\validate_build_registry.py" --jdk-version $JdkVersion | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Registry validation failed.' }
    $env:OPENVEYRA_PORT = $Cfg.defaultPort
    $StudioUrl = & "$Install\openveyra.cmd" studio --no-browser
    if ($LASTEXITCODE -ne 0 -or ($StudioUrl -join ' ') -notlike "*http://127.0.0.1:$($Cfg.defaultPort)/console/index.html*") { throw 'Wrong installed Studio URL.' }
    $env:OPENVEYRA_BANKING_MODE = 'true'
    $env:OPENVEYRA_BIND_ADDRESS = '127.0.0.1'
    $env:OPENVEYRA_INGEST_TOKEN = 'synthetic-ci-only-ingest-token'
    $env:OPENVEYRA_READ_TOKEN = 'synthetic-ci-only-read-token'
    $MgmtJava = Join-Path $Install 'mgmt-runtime\bin\java.exe'
    $Jar = Join-Path $Install 'bin\openveyra-enterprise.jar'
    $Server = Start-Process -FilePath $MgmtJava -ArgumentList @('-jar', ('"{0}"' -f $Jar)) -WorkingDirectory $Temp -RedirectStandardOutput "$Temp\server.out" -RedirectStandardError "$Temp\server.err" -PassThru
    $Base = "http://127.0.0.1:$($Cfg.defaultPort)"
    $Ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        if ($Server.HasExited) { throw 'Private management runtime exited.' }
        try { $Health = Invoke-WebRequest "$Base/health" -TimeoutSec 2; if ($Health.StatusCode -eq 200) { $Ready = $true; break } } catch { Start-Sleep -Seconds 1 }
    }
    if (-not $Ready) { throw 'Private management service did not start.' }
    $Studio = Invoke-WebRequest "$Base/console/index.html" -TimeoutSec 10
    if ($Studio.StatusCode -ne 200 -or -not $Studio.Content) { throw 'Missing installed Studio.' }
    $Headers = @{ Authorization = 'Bearer synthetic-ci-only-read-token' }
    $License = Invoke-RestMethod "$Base/api/v1/platform/license" -Headers $Headers -TimeoutSec 10
    if ($License.edition -ne 'Community' -or $License.enterpriseActive -or -not ($License.standardJvmAllowed -and $License.essentialSecurityAllowed -and $License.auditReadAllowed)) {
        throw 'Installed Community license/security invariant failed.'
    }
    $Agents = Invoke-RestMethod "$Base/api/v1/platform/agents" -Headers $Headers -TimeoutSec 10
    if ($Agents.Count -ne 9 -or @($Agents | Where-Object { $_.edition -ne 'Community' }).Count -ne 0) { throw 'Community agent catalog invariant failed.' }
    $env:OV_SMOKE_READ_TOKEN = $env:OPENVEYRA_READ_TOKEN
    $env:OV_SMOKE_INGEST_TOKEN = $env:OPENVEYRA_INGEST_TOKEN
    try {
        python "$Root\scripts\smoke_installed_community.py" --install $Install --major $JdkVersion --port $Cfg.defaultPort
        if ($LASTEXITCODE -ne 0) { throw 'Installed Community application acceptance failed.' }
    } finally { Remove-Item Env:OV_SMOKE_READ_TOKEN,Env:OV_SMOKE_INGEST_TOKEN -ErrorAction SilentlyContinue }
    Write-Host "Installed $Format development fixture: Java $JdkVersion, compiler, doctor, live Studio and Community invariants passed."
} catch {
    Get-ChildItem -LiteralPath $Temp -File | Where-Object { $_.Extension -in @('.log','.out','.err') } | ForEach-Object { Get-Content -LiteralPath $_.FullName -Tail 40 }
    throw
} finally {
    if ($Server -and -not $Server.HasExited) { Stop-Process -Id $Server.Id; $Server.WaitForExit() }
    if ($InstallAttempted -and (Test-Path -LiteralPath $Install)) { Invoke-Installer -Uninstall }
    if (Test-Path -LiteralPath $Install) { throw 'Installed files remained after uninstall.' }
    Remove-Item -LiteralPath $Temp -Recurse -Force
}
