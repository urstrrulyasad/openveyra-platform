# Windows untrusted-agent execution remains disabled until AppContainer,
# restricted access, process creation in a job before execution, and escape
# tests are implemented. An environment flag cannot establish isolation.
param(
    [string]$WorkspaceDir,
    [string]$Executable,
    [string[]]$Arguments = @(),
    [int]$MaxMemoryMb = 256,
    [int]$MaxProcesses = 8,
    [int]$TimeoutSeconds = 30
)
[Console]::Error.WriteLine('FAIL-CLOSED: Windows AppContainer isolation is not qualified; untrusted agents disabled.')
exit 126
