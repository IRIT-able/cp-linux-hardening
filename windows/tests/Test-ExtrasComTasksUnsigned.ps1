# Check of the ComTasks repair in CP-Extras.ps1 for a COM handler that exists but is not signed: it goes even in the folder of an
# installed program (that rule is for a missing file only); only the config keeps it (KeepTasks, KeepPaths), and a kept one is a
# warning to check, not an all-clear. A missing handler in an installed program's folder still stays.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasComTasksUnsigned.ps1   (no admin rights; a task service that exists only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$s32 = 'C:\Windows\System32'
$script:ExtraInstallDate = [datetime]'2026-01-01'
# name, folder, hidden, author, registration date, handler
$specs = @(
    @('Unsigned', '\Example', $false, 'alice', '', 'C:\Program Files\Vendor Tool\bin\helper.dll'),
    @('KeptByName', '\Example', $false, 'alice', '', 'C:\Program Files\Vendor Tool\bin\keep1.dll'),
    @('KeptByPath', '\Example', $false, 'alice', '', 'C:\Program Files\Kept\keep2.dll'),
    @('Gone', '\Example', $true, 'alice', '2026-03-01T10:00:00', 'C:\Program Files\Vendor Tool\bin\gone.dll'))
foreach ($f in 'C:\Program Files\Vendor Tool\bin\helper.dll', 'C:\Program Files\Vendor Tool\bin\keep1.dll', 'C:\Program Files\Kept\keep2.dll') { $script:Trust[$f] = 'Unsigned' }
$script:Saved = [Collections.Generic.List[string]]::new()
function Save-ExtraTaskXml($c) { $script:Saved.Add($c.Name) }
$Cfg.KeepTasks = @('KeptByName'); $Cfg.KeepPaths = @('C:\Program Files\Kept')
Add-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VendorTool' @{ DisplayName = 'Vendor Tool'; InstallLocation = 'C:\Program Files\Vendor Tool\' }
$script:Tasks = [Collections.ArrayList]@(for ($i = 0; $i -lt $specs.Count; $i++) {
    $x = $specs[$i]; $id = "{00000000-0000-0000-0000-0000000000$('{0:D2}' -f $i)}"
    Add-Reg "HKLM:\SOFTWARE\Classes\CLSID\$id\InprocServer32" @{ '(default)' = $x[5] }
    [pscustomobject]@{ Name = $x[0]; Path = "$($x[1].TrimEnd('\'))\$($x[0])"; Xml = '<Task/>'; Definition = [pscustomobject]@{ Actions = @([pscustomobject]@{ Type = 5; ClassId = $id })
        Settings = [pscustomobject]@{ Hidden = $x[2] }; RegistrationInfo = [pscustomobject]@{ Author = $x[3]; Date = $x[4] } } } })
$folder = [pscustomobject]@{ Path = '\' } | Add-Member ScriptMethod GetFolders { param($x) @() } -PassThru | Add-Member ScriptMethod GetTasks { param($x) @($script:Tasks) } -PassThru |
    Add-Member ScriptMethod DeleteTask { param($n, $f) $script:Did.Add("delete task $n"); $script:Tasks.Remove(@($script:Tasks | Where-Object { $_.Name -eq $n })[0]) } -PassThru
$service = [pscustomobject]@{} | Add-Member ScriptMethod Connect { } -PassThru | Add-Member ScriptMethod GetFolder { param($p) $folder } -PassThru
function New-Object { [CmdletBinding()] param([Parameter(Position = 0)]$TypeName, $ComObject) if ($ComObject -eq 'Schedule.Service') { $service } else { Microsoft.PowerShell.Utility\New-Object $TypeName } }
function Invoke-ExtraAsSystem([Parameter(Mandatory)][string]$Command) { $script:Did.Add("system $Command") }
try {
    Repair-Extra ComTasks
    $all = $script:Did -join ' | '
    Check (Test-Did '^delete task Unsigned$') "an unsigned handler in an installed program's folder goes: $all"
    Check (-not (Test-Did '^delete task (KeptByName|KeptByPath|Gone)$|CRASH')) "kept ones and the missing one stay: $all"
    Check ((Test-Did '^! Kept scheduled task \\Example\\KeptByName.*KeepTasks') -and (Test-Did '^! Kept scheduled task \\Example\\KeptByPath.*KeepPaths')) "a kept suspicious task is a warning: $all"
    Check (-not (Test-Did '^\+ Kept scheduled task')) "no kept task is reported as fine: $all"
    Check (Test-Did '^! Kept scheduled task \\Example\\Gone.*installed program') "a missing handler in an installed program's folder stays, as a warning: $all"
} finally { $env:windir, $env:ProgramFiles = $oldEnv }
Complete-Test 'COM handler tasks with an unsigned handler: only the config keeps them, and a kept one is a warning'
