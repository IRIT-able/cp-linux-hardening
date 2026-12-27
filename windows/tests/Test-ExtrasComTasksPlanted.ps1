# Check of the ComTasks repair in CP-Extras.ps1 for tasks whose COM handler file is missing: a stock-looking one stays and is
# reported; one with two signs of a planted task (hidden, registered after Windows was set up, author or folder not Microsoft's) is
# removed after its definition is saved; one the config keeps (KeepTasks, KeepPaths) and one whose handler lies in an installed
# program's folder stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasComTasksPlanted.ps1   (no admin rights; a task service that exists only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$s32 = 'C:\Windows\System32'
$script:ExtraInstallDate = [datetime]'2026-01-01'
# name, folder, hidden, author, registration date, handler (every file is missing)
$specs = @(
    @('Stock', '\Microsoft\Windows\Example', $true, 'Microsoft Corporation', '2025-06-01T10:00:00', "$s32\gone1.dll"),
    @('Planted', '\Microsoft\Windows\Example', $true, 'Microsoft Corporation', '2026-03-01T10:00:00', "$s32\gone2.dll"),
    @('Odd', '\Example', $false, 'alice', '2026-03-01T10:00:00', "$s32\gone3.dll"),
    @('Lone', '\Example', $false, 'alice', '', "$s32\gone7.dll"),
    @('KeptByName', '\Example', $true, 'alice', '2026-03-01T10:00:00', "$s32\gone4.dll"),
    @('KeptByPath', '\Example', $true, 'alice', '2026-03-01T10:00:00', 'C:\Program Files\Kept\gone5.dll'),
    @('Installed', '\Example', $true, 'alice', '2026-03-01T10:00:00', 'C:\Program Files\Vendor Tool\bin\gone6.dll'))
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
    Check ((Test-Did '^delete task Planted$') -and (Test-Did '^delete task Odd$')) "a task with two signs goes: $all"
    Check (($script:Saved -contains 'Planted') -and ($script:Saved -contains 'Odd')) "its definition is saved first: $($script:Saved -join ', ')"
    Check (-not (Test-Did '^delete task (Stock|Lone|KeptByName|KeptByPath|Installed)$|CRASH')) "stock, kept and installed ones stay: $all"
    Check (Test-Did '^! Scheduled task \\Microsoft\\Windows\\Example\\Stock: .*missing - kept') "the stock-looking one is reported: $all"
    Check ((Test-Did 'Kept scheduled task \\Example\\KeptByName.*KeepTasks') -and (Test-Did 'Kept scheduled task \\Example\\KeptByPath.*KeepPaths') -and (Test-Did 'Kept scheduled task \\Example\\Installed.*installed program')) "kept ones say why: $all"
} finally { $env:windir, $env:ProgramFiles = $oldEnv }
Complete-Test 'COM handler tasks with a missing handler: removed only with two signs of a planted task, kept when the config or an installed program keeps them'
