# Check of Remove-LaunchTarget in CyberPatriot-Toolkit.ps1 when what a removed script calls is still started by something that
# stays: the program of an installed service, an action of a scheduled task or a Run entry is reported, not quarantined; a
# callee nothing else starts still goes. With no services, tasks or Run entries at all nothing breaks.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ScriptCalleesStillRun.ps1   (no admin rights; the files exist only in memory)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-LaunchPaths', 'Test-ReadmeNamesItem', 'Get-ScriptCallees', 'Expand-ScriptPathVars', 'Test-SecondStageLine', 'Remove-ScriptCallees', 'Get-StillRunPaths', 'Remove-LaunchTarget', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$LaunchTrusted', '$ScriptExtRx', '$ScriptCallRx')) { . ([scriptblock]::Create($s.Extent.Text)) } }
$d = 'C:\ProgramData\Sync'
$Files = @{ "$d\start.cmd" = "call $d\a.cmd`r`nstart `"`" $d\svc.exe`r`ncall $d\job.ps1`r`ncall $d\tray.exe`r`ncall $d\gone.exe`r`n"
    "$d\a.cmd" = ''; "$d\svc.exe" = 'MZ'; "$d\job.ps1" = ''; "$d\tray.exe" = 'MZ'; "$d\gone.exe" = 'MZ' }
$script:Did = [Collections.Generic.List[string]]::new()
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) if ($PSBoundParameters.ContainsKey('LiteralPath') -and [string]::IsNullOrEmpty($LiteralPath)) { throw "Cannot bind argument to parameter 'LiteralPath' because it is null." }; $Files.ContainsKey("$Path$LiteralPath") }
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath, $TotalCount, [switch]$Raw) "$($Files["$Path$LiteralPath"])" -split "`r?`n" }
function Get-FileTrust([Parameter(Mandatory)][string]$File) { 'Unsigned' }
function Move-ToQuarantine([Parameter(Mandatory)][string]$Path) { $script:Did.Add("quarantine $Path") }
function Warn($m) { $script:Did.Add("warn $m") }
function Test-Required { $false }
$script:Svc = @([pscustomobject]@{ Name = 'ExampleSvc'; PathName = "`"$d\svc.exe`" -run" })
$script:Tasks = @([pscustomobject]@{ TaskPath = '\'; TaskName = 'Nightly'; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = "-File $d\job.ps1" }, [pscustomobject]@{ Execute = $null; Arguments = $null }) })
$script:Run = [pscustomobject]@{ Tray = "$d\tray.exe /min"; PSPath = 'x' }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0, Mandatory)][string]$ClassName) $script:Svc }
function Get-ScheduledTask { [CmdletBinding()] param() $script:Tasks }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Mandatory)][string]$LiteralPath) if ($LiteralPath -eq 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') { $script:Run } }
$script:Cfg = @{ KeepPaths = @(); RequiredApps = @(); Shares = @() }
function Expect($What, $Want) { $got = $script:Did -join ' | '; if ($got -ne ($Want -join ' | ')) { throw "${What}:`n  got  $got`n  want $($Want -join ' | ')" }; $script:Did.Clear() }

Remove-LaunchTarget "$d\start.cmd"
Expect 'what a service, a task and a Run entry still start stays' "quarantine $d\start.cmd", "quarantine $d\a.cmd", "warn Left in place, service ExampleSvc still runs it - check it: $d\svc.exe, called by $d\start.cmd",
    "warn Left in place, task \Nightly still runs it - check it: $d\job.ps1, called by $d\start.cmd", "warn Left in place, Run entry Tray still runs it - check it: $d\tray.exe, called by $d\start.cmd", "quarantine $d\gone.exe"
$script:Svc = @(); $script:Tasks = @(); $script:Run = $null
Remove-LaunchTarget "$d\start.cmd"
Expect 'nothing else on the machine' "quarantine $d\start.cmd", "quarantine $d\a.cmd", "quarantine $d\svc.exe", "quarantine $d\job.ps1", "quarantine $d\tray.exe", "quarantine $d\gone.exe"
Remove-ScriptCallees @(); Remove-ScriptCallees $null; Expect 'empty input' @()
'Script callees: what a kept service, task or Run entry still starts is reported, not quarantined'
