# Check of Remove-LaunchTarget / Get-ScriptCallees in CyberPatriot-Toolkit.ps1 for second stages: when a planted start-up script is
# removed, a program or script it names in ProgramData, a user's folder or a Temp folder goes too even when the line only sets a
# variable (set P=..., $exe = '...'), and paths written as $env:ProgramData, ${env:TEMP} or %~dp0 are followed. A line that only
# prints a path, and a path it names elsewhere without calling it, stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-SecondStages.ps1   (no admin rights; the files exist only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-LaunchPaths', 'Test-ReadmeNamesItem', 'Get-ScriptCallees', 'Expand-ScriptPathVars', 'Test-SecondStageLine', 'Remove-ScriptCallees', 'Get-StillRunPaths', 'Remove-LaunchTarget', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$LaunchTrusted', '$ScriptExtRx', '$ScriptCallRx')) { . ([scriptblock]::Create($s.Extent.Text)) } }
$oldPd = $env:ProgramData; $env:ProgramData = 'C:\ProgramData'
$d = 'C:\ProgramData\ExampleApp'
$Files = @{
    "$d\run.cmd"     = "@echo off`r`nset P=$d\beacon.exe`r`nstart `"`" %P%`r`necho C:\ProgramData\ExampleApp\shown.exe`r`nset T=C:\Tools\report.exe`r`ncall %~dp0next.ps1`r`n"
    "$d\next.ps1"    = "`$exe = `"`$env:ProgramData\ExampleApp\agent.exe`"`n& `$exe`n"
    "$d\beacon.exe"  = 'MZ'; "$d\agent.exe" = 'MZ'; "$d\shown.exe" = 'MZ'; 'C:\Tools\report.exe' = 'MZ'
}
$script:Did = [Collections.Generic.List[string]]::new()
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $Files.ContainsKey("$Path$LiteralPath") }
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $TotalCount, [switch]$Raw) "$($Files["$Path$LiteralPath"])" -split "`r?`n" }
function Get-FileTrust($File) { 'Unsigned' }
function Get-CimInstance { }; function Get-ScheduledTask { }
function Move-ToQuarantine($Path) { $script:Did.Add("quarantine $Path") }
function Warn($m) { $script:Did.Add("warn $m") }
function Test-Required { $false }
$script:Cfg = @{ KeepPaths = @(); RequiredApps = @(); Shares = @() }
try {
    Remove-LaunchTarget "C:\Windows\System32\cmd.exe /c $d\run.cmd"
    $got = @($script:Did)
    foreach ($w in "$d\run.cmd", "$d\beacon.exe", "$d\next.ps1", "$d\agent.exe") { if ($got -notcontains "quarantine $w") { throw "second stage $w not removed: $($got -join ' | ')" } }
    foreach ($w in "$d\shown.exe", 'C:\Tools\report.exe') { if ($got -contains "quarantine $w") { throw "$w removed, the script only printed or named it: $($got -join ' | ')" } }
} finally { $env:ProgramData = $oldPd }
'Second stages: programs a removed script names in ProgramData, Users or Temp go too, also through variables and %~dp0'
