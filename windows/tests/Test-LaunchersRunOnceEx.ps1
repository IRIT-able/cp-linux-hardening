# Check of Get-Launchers and RunOnceEx: an entry counts as a launcher of a file only when its command starts that file, not every
# RunOnceEx entry for every file.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-LaunchersRunOnceEx.ps1   (no admin rights; stand-ins, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ErrorActionPreference = 'Stop'; $fail = 0
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Test-StartsFile', 'Get-Launchers') { . ([scriptblock]::Create($s.Extent.Text)) }
}
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) }
function Get-ScheduledTask { [CmdletBinding()] param() }
$RunKeys = @()
function Get-RunOnceExEntries {
    [pscustomobject]@{ Name = 'Setup1'; Cmd = '"C:\Program Files\ExampleCo\setup.exe" /quiet'; Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001' }
    [pscustomobject]@{ Name = 'Helper'; Cmd = 'C:\ProgramData\Example\helper.exe -k'; Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0002' }
}
function Check($ok, $what) { if ($ok) { "  ok   $what" } else { "  FAIL $what"; $script:fail++ } }
$l = @(Get-Launchers 'C:\ProgramData\Example\helper.exe')
Check ($l.Count -eq 1 -and $l[0].Name -eq 'Helper') "only the entry that starts the file counts: $(($l | ForEach-Object Name) -join ',')"
$l = @(Get-Launchers 'C:\ProgramData\Example\other.exe')
Check ($l.Count -eq 0) "a file no entry starts has no launcher: $(($l | ForEach-Object Name) -join ',')"
if ($fail) { "$fail FAIL"; exit 1 } else { 'all passed' }
