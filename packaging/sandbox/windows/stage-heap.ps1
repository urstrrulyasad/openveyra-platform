# Build-time only. Embed digests in the same management JAR that verifies them.
param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference = 'Stop'
$Out = Join-Path $Stage 'bin\heap'
$Build = Join-Path ([IO.Path]::GetTempPath()) ('ov-heap-build-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Build | Out-Null
Push-Location $Build
try {
    & (Join-Path $PSScriptRoot 'build-heap.cmd')
    if ($LASTEXITCODE -ne 0) { throw 'Windows heap worker needs the VS 2022 x64 C++ toolchain.' }
    New-Item -ItemType Directory -Path $Out | Out-Null
    $Image = [IO.Compression.ZipFile]::Open((Join-Path $Stage 'bin\openveyra-security-core.jar'),[IO.Compression.ZipArchiveMode]::Update)
    try {
        foreach ($Name in @('boundary-worker.exe','openveyra-heap.exe')) {
            $Target = Join-Path $Out $Name
            Copy-Item -LiteralPath (Join-Path $Build $Name) -Destination $Target
            $Hash = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash
            $Entry = "META-INF/openveyra-heap/$Name.sha256"
            if ($null -ne $Image.GetEntry($Entry)) { throw 'Duplicate worker identity.' }
            $Stream = $Image.CreateEntry($Entry).Open()
            try { $Stream.Write([Text.Encoding]::ASCII.GetBytes($Hash),0,64) }
            finally { $Stream.Dispose() }
        }
    } finally { $Image.Dispose() }
} finally {
    Pop-Location
    Remove-Item -LiteralPath $Build -Recurse -Force
}
