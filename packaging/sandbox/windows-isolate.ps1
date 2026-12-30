<#
.SYNOPSIS
  OpenVeyra Sentinel Windows Job Object resource-lifecycle helper.
  NOTE: Job Objects enforce process count, memory, and kill-on-close ONLY.
  They are NOT a full filesystem/network security boundary on their own;
  untrusted agent workers additionally require AppContainer / restricted token
  provisioning before OPENVEYRA_SANDBOX_VERIFIED_APPCONTAINER=1 is set.
#>
param(
    [Parameter(Mandatory = $true)][string]$WorkspaceDir,
    [Parameter(Mandatory = $true)][string]$Executable,
    [string[]]$Arguments = @(),
    [int]$MaxMemoryMb = 256,
    [int]$MaxProcesses = 8,
    [int]$TimeoutSeconds = 30
)
$ErrorActionPreference = "Stop"

if ($env:OPENVEYRA_SANDBOX_VERIFIED_APPCONTAINER -ne "1") {
    Write-Error "FAIL-CLOSED: AppContainer/restricted-token boundary not verified; refusing untrusted execution."
    exit 126
}

New-Item -ItemType Directory -Force -Path $WorkspaceDir | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class OpenVeyraJobObject {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

    [DllImport("kernel32.dll")]
    public static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbInfo);

    [DllImport("kernel32.dll")]
    public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
}
"@

$hJob = [OpenVeyraJobObject]::CreateJobObject([IntPtr]::Zero, $null)
if ($hJob -eq [IntPtr]::Zero) { throw "CreateJobObject failed" }

try {
    $info = New-Object OpenVeyraJobObject+JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    # KILL_ON_JOB_CLOSE (0x2000) | ACTIVE_PROCESS (0x8) | PROCESS_MEMORY (0x100)
    $info.BasicLimitInformation.LimitFlags = 0x2000 -bor 0x8 -bor 0x100
    $info.BasicLimitInformation.ActiveProcessLimit = [uint32]$MaxProcesses
    $info.ProcessMemoryLimit = [UIntPtr]::new([uint64]$MaxMemoryMb * 1024 * 1024)

    $size = [Runtime.InteropServices.Marshal]::SizeOf($info)
    $ptr = [Runtime.InteropServices.Marshal]::AllocHGlobal($size)
    try {
        [Runtime.InteropServices.Marshal]::StructureToPtr($info, $ptr, $false)
        if (-not [OpenVeyraJobObject]::SetInformationJobObject($hJob, 9, $ptr, [uint32]$size)) {
            throw "SetInformationJobObject failed"
        }
    } finally {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($ptr)
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Executable
    $psi.WorkingDirectory = $WorkspaceDir
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables.Clear()
    $psi.EnvironmentVariables["OPENVEYRA_SANDBOX"] = "1"
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add($a) }

    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not [OpenVeyraJobObject]::AssignProcessToJobObject($hJob, $proc.Handle)) {
        $proc.Kill($true)
        throw "AssignProcessToJobObject failed"
    }
    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        $proc.Kill($true)
        exit 124
    }
    exit $proc.ExitCode
} finally {
    [void][OpenVeyraJobObject]::CloseHandle($hJob)
}
