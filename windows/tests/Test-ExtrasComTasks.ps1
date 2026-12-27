# Check of ComTasks in CP-Extras.ps1: a scheduled task (hidden ones too) whose COM handler DLL is outside Windows, missing, or
# unsigned (also in System32) is found; one whose DLL is Windows' own signed file, or a vendor's signed one, is not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasComTasks.ps1   (no admin rights; a task service that exists only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$s32 = 'C:\Windows\System32'
$handlers = [ordered]@{ Stock = "$s32\stock.dll"; Vendor = 'C:\Program Files\Vendor\vendor.dll'; Outside = 'C:\ProgramData\Example\h.dll'; Missing = "$s32\gone.dll"; Unsigned = "$s32\odd.dll" }
$script:Trust["$s32\stock.dll"] = 'Microsoft'; $script:Trust['C:\Program Files\Vendor\vendor.dll'] = 'Signed'; $script:Trust["$s32\odd.dll"] = 'Unsigned'; $script:Trust['C:\ProgramData\Example\h.dll'] = 'Unsigned'
$tasks = foreach ($n in $handlers.Keys) {
    $id = '{00000000-0000-0000-0000-00000000000' + @($handlers.Keys).IndexOf($n) + '}'
    Add-Reg "HKLM:\SOFTWARE\Classes\CLSID\$id\InprocServer32" @{ '(default)' = $handlers[$n] }
    [pscustomobject]@{ Name = $n; Path = "\Microsoft\Windows\Example\$n"; Definition = [pscustomobject]@{ Actions = @([pscustomobject]@{ Type = 5; ClassId = $id }); Settings = [pscustomobject]@{ Hidden = $true } } } }
$folder = [pscustomobject]@{ Path = '\Microsoft\Windows\Example' } | Add-Member ScriptMethod GetFolders { param($x) @() } -PassThru | Add-Member ScriptMethod GetTasks { param($x) $tasks } -PassThru
$service = [pscustomobject]@{} | Add-Member ScriptMethod Connect { } -PassThru | Add-Member ScriptMethod GetFolder { param($p) $folder } -PassThru
function New-Object { [CmdletBinding()] param([Parameter(Position = 0)]$TypeName, $ComObject) if ($ComObject -eq 'Schedule.Service') { $service } else { Microsoft.PowerShell.Utility\New-Object $TypeName } }
try {
    $f = @(Find-Extra ComTasks)
    foreach ($n in 'Outside', 'Missing', 'Unsigned') { Check (@($f -match "\\$n ").Count -eq 1) "found: $n ($($f -join ' / '))" }
    foreach ($n in 'Stock', 'Vendor') { Check (-not ($f -match "\\$n ")) "not found: $n ($($f -join ' / '))" }
} finally { $env:windir, $env:ProgramFiles = $oldEnv }
Complete-Test 'COM handler tasks: a DLL outside Windows, a missing one and an unsigned one in System32 are found, signed ones are not'
