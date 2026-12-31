# For isolated Github-hosted Windows runners only.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This setup is restricted to disposable GitHub-hosted runners.'
}
$Root = 'C:\ov-cygwin'
if (Test-Path -LiteralPath $Root) { throw 'Cygwin install path already exists.' }
$Work = Join-Path $env:RUNNER_TEMP 'ov-cygwin-setup'
New-Item -ItemType Directory -Path $Work | Out-Null
$Setup = Join-Path $Work 'setup-x86_64.exe'
$Sig = "$Setup.sig"
$Key = Join-Path $Work 'cygwin.asc'
$GpgHome = Join-Path $Work 'gnupg'
New-Item -ItemType Directory -Path $GpgHome | Out-Null
# Trust only the primary fingerprint published on https://cygwin.com/install.html.
$Fingerprint = '56405CF6FCC81574682A5D561A698DE9E2E56300'
Invoke-WebRequest 'https://www.cygwin.com/setup-x86_64.exe' -OutFile $Setup
Invoke-WebRequest 'https://www.cygwin.com/setup-x86_64.exe.sig' -OutFile $Sig
Invoke-WebRequest 'https://www.cygwin.com/key/pubring.asc' -OutFile $Key
$Gpg = Get-Command gpg.exe -ErrorAction Stop
& $Gpg.Source --homedir $GpgHome --batch --import $Key
if ($LASTEXITCODE -ne 0) { throw 'Cygwin key import failed.' }
# Use machine-readable signature status, not a localized human-readable message.
$Status = & $Gpg.Source --homedir $GpgHome --batch --status-fd 1 --verify $Sig $Setup 2>$null
if ($LASTEXITCODE -ne 0 -or -not ($Status -match "^\[GNUPG:\] VALIDSIG $Fingerprint ")) {
    throw 'Cygwin installer signature or pinned fingerprint verification failed.'
}
$Packages = 'autoconf,make,zip,unzip,git,patch,diffutils,findutils,gawk,grep,sed,perl,tar,gzip,which,ca-certificates'
$Process = Start-Process -FilePath $Setup -ArgumentList @(
    '--quiet-mode','--no-admin','--no-desktop','--no-startmenu','--root',$Root,
    '--local-package-dir',(Join-Path $Work 'cache'),'--site','https://mirrors.kernel.org/sourceware/cygwin/',
    '--packages',$Packages
) -Wait -PassThru
if ($Process.ExitCode -ne 0) { throw "Cygwin setup failed: $($Process.ExitCode)" }
if (-not (Test-Path "$Root\bin\bash.exe")) { throw 'Cygwin bash not installed.' }
& "$Root\bin\bash.exe" --noprofile --norc -c 'export PATH=/usr/bin:/bin; command -v git && command -v make && command -v autoconf && make --version'
if ($LASTEXITCODE -ne 0) { throw 'Cygwin toolchain probe failed.' }
