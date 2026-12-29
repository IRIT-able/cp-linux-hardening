# Check of Remove-LaunchTarget in CyberPatriot-Toolkit.ps1 with scripts that start further scripts: when a start-up command is
# removed, what its script calls (call, start, powershell -File, Start-Process, &) goes too, two levels deep, when it is from no
# publisher and the README does not keep it; a signed one is reported. A kept script stays and what it calls is reported.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ScriptCallees.ps1   (no admin rights; the files exist only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-LaunchPaths', 'Test-ReadmeNamesItem', 'Get-ScriptCallees', 'Expand-ScriptPathVars', 'Test-SecondStageLine', 'Remove-ScriptCallees', 'Get-StillRunPaths', 'Remove-LaunchTarget', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$LaunchTrusted', '$ScriptExtRx', '$ScriptCallRx')) { . ([scriptblock]::Create($s.Extent.Text)) } }
$d = 'C:\ProgramData\Sync'
$Files = @{
    "$d\start.cmd"   = "@echo off`r`nrem C:\ProgramData\Sync\notes.cmd`r`n:: C:\ProgramData\Sync\old.cmd`r`necho C:\ProgramData\Sync\log.cmd`r`ncall $d\stage2.ps1`r`n"
    "$d\stage2.ps1"  = "# C:\ProgramData\Sync\commented.exe`nStart-Process $d\agent.exe -WindowStyle Hidden`npowershell -NoProfile -File `"$d\stage3.ps1`"`n"
    "$d\agent.exe"   = 'MZ'; "$d\stage3.ps1" = "& $d\deep.exe`n"; "$d\deep.exe" = 'MZ'; "$d\notes.cmd" = ''; "$d\old.cmd" = ''; "$d\log.cmd" = ''; "$d\commented.exe" = 'MZ'
    "$d\second.cmd"  = "start `"`" C:\ProgramData\Vendor\tool.exe`r`n"; 'C:\ProgramData\Vendor\tool.exe' = 'MZ'
    'C:\Scripts\nightly.cmd' = "call $d\other.cmd`r`n"; "$d\other.cmd" = ''
}
$Trust = @{ 'C:\ProgramData\Vendor\tool.exe' = 'Signed' }
$script:Did = [Collections.Generic.List[string]]::new()
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) if ($PSBoundParameters.ContainsKey('LiteralPath') -and $null -eq $LiteralPath) { throw "Cannot bind argument to parameter 'LiteralPath' because it is null." }; $Files.ContainsKey("$Path$LiteralPath") }
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $TotalCount, [switch]$Raw) "$($Files["$Path$LiteralPath"])" -split "`r?`n" }
function Get-FileTrust($File) { if ($Trust.ContainsKey("$File")) { $Trust["$File"] } else { 'Unsigned' } }
function Move-ToQuarantine($Path) { $script:Did.Add("quarantine $Path") }
function Warn($m) { $script:Did.Add("warn $m") }
function Test-Required { $false }
$script:Cfg = @{ KeepPaths = @('C:\Scripts'); RequiredApps = @(); Shares = @() }
function Expect($What, $Want) { $got = $script:Did -join ' | '; if ($got -ne ($Want -join ' | ')) { throw "${What}:`n  got  $got`n  want $($Want -join ' | ')" }; $script:Did.Clear() }

Remove-LaunchTarget "C:\Windows\System32\cmd.exe /c $d\start.cmd"
Expect 'a removed start-up script and what it calls, two levels' "quarantine $d\start.cmd", "quarantine $d\stage2.ps1", "quarantine $d\agent.exe", "quarantine $d\stage3.ps1"
Remove-LaunchTarget "$d\second.cmd"
Expect 'a signed program it starts is reported' "quarantine $d\second.cmd", "warn Left in place, it is signed - check it: C:\ProgramData\Vendor\tool.exe, called by $d\second.cmd"
Remove-LaunchTarget 'C:\Scripts\nightly.cmd'
Expect 'a kept script stays, what it calls is reported' 'warn Kept, check it: C:\Scripts\nightly.cmd (a kept path or a required program in the config)', "warn Kept script C:\Scripts\nightly.cmd calls $d\other.cmd - check it against the README"
# A start-up script that calls nothing: an if/else assignment turns its empty list into $null, and nothing may be tried.
$none = if ($true) { @(Get-ScriptCallees "$d\other.cmd") } else { @() }
Remove-ScriptCallees $none
Expect 'a script that calls nothing' @()
Remove-ScriptCallees $null
Expect 'no callee list at all' @()
$c = @(Get-ScriptCallees "$d\start.cmd" 1); if ($c.Count -ne 1 -or $c[0].Path -ne "$d\stage2.ps1") { throw "one level: $($c.Path -join ', ')" }
'Script callees: what a removed start-up script calls goes too (two levels), a kept one''s calls are reported'
