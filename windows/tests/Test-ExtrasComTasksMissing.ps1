# Check of the ComTasks repair in CP-Extras.ps1: a task whose COM handler DLL is outside Windows or unsigned is removed; one whose
# handler file is missing (a fresh Windows has stock tasks like that) is kept and reported. No tasks at all change nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasComTasksMissing.ps1   (no admin rights; a task service that exists only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$s32 = 'C:\Windows\System32'
$handlers = [ordered]@{ Stock = "$s32\stock.dll"; Vendor = 'C:\Program Files\Vendor\vendor.dll'; Outside = 'C:\ProgramData\Example\h.dll'; Missing = "$s32\gone.dll"; Unsigned = "$s32\odd.dll" }
$script:Trust["$s32\stock.dll"] = 'Microsoft'; $script:Trust['C:\Program Files\Vendor\vendor.dll'] = 'Signed'; $script:Trust["$s32\odd.dll"] = 'Unsigned'; $script:Trust['C:\ProgramData\Example\h.dll'] = 'Unsigned'
$script:Tasks = [Collections.ArrayList]@(foreach ($n in $handlers.Keys) {
    $id = '{00000000-0000-0000-0000-00000000000' + @($handlers.Keys).IndexOf($n) + '}'
    Add-Reg "HKLM:\SOFTWARE\Classes\CLSID\$id\InprocServer32" @{ '(default)' = $handlers[$n] }
    [pscustomobject]@{ Name = $n; Path = "\Microsoft\Windows\Example\$n"; Definition = [pscustomobject]@{ Actions = @([pscustomobject]@{ Type = 5; ClassId = $id }); Settings = [pscustomobject]@{ Hidden = $true } } } })
$folder = [pscustomobject]@{ Path = '\Microsoft\Windows\Example' } | Add-Member ScriptMethod GetFolders { param($x) @() } -PassThru | Add-Member ScriptMethod GetTasks { param($x) @($script:Tasks) } -PassThru | Add-Member ScriptMethod DeleteTask { param($n, $f) if (-not $n) { throw 'DeleteTask: no name' }; $t = @($script:Tasks | Where-Object { $_.Name -eq $n }); foreach ($x in $t) { $script:Tasks.Remove($x) }; $script:Did.Add("delete task $n") } -PassThru
$service = [pscustomobject]@{} | Add-Member ScriptMethod Connect { } -PassThru | Add-Member ScriptMethod GetFolder { param($p) $folder } -PassThru
function New-Object { [CmdletBinding()] param([Parameter(Position = 0)]$TypeName, $ComObject) if ($ComObject -eq 'Schedule.Service') { $service } else { Microsoft.PowerShell.Utility\New-Object $TypeName } }
function Invoke-ExtraAsSystem([Parameter(Mandatory)][string]$Command) { $script:Did.Add("system $Command") }
try {
    Repair-Extra ComTasks
    Check ((Test-Did '^delete task Outside$') -and (Test-Did '^delete task Unsigned$')) "outside and unsigned handlers go: $($script:Did -join ' | ')"
    Check (-not (Test-Did '^delete task (Missing|Stock|Vendor)$|gone\.dll$|CRASH')) "the missing handler's task stays: $($script:Did -join ' | ')"
    Check (Test-Did '^! Scheduled task \\Microsoft\\Windows\\Example\\Missing: .*missing - kept') "and is reported: $($script:Did -join ' | ')"
    $script:Did.Clear(); $script:Tasks.Clear(); Repair-Extra ComTasks
    Check (-not $script:Did.Count) "no tasks: nothing ($($script:Did -join ' | '))"
} finally { $env:windir, $env:ProgramFiles = $oldEnv }
Complete-Test 'COM handler tasks: a missing handler file is reported, outside or unsigned handlers are removed'
