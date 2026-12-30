# Check of what happens to the program a removed Image File Execution Options Debugger, or a removed SilentProcessExit
# MonitorProcess, named: it is quarantined when it lies outside Windows and Program Files and nothing else starts it; it stays
# when another start point (a Run entry, another Debugger or monitor) still names it, or when it is under a KeepPaths folder.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-IfeoTargets.ps1   (no admin rights; stand-in registry, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Remove-LaunchTarget', 'Test-StartsFile', 'Get-Launchers', 'Get-IfeoDebuggers', 'Get-OtherStartPoints', 'Remove-DebuggerTarget', 'Remove-IfeoDebugger') { . ([scriptblock]::Create($s.Extent.Text)) } }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) }
function Get-ScheduledTask { [CmdletBinding()] param() }
function Get-RunOnceExEntries { }
function Get-ScriptCallees($f) { }
function Remove-ScriptCallees($c) { }
function Test-ReadmeNamesItem { $false }
function Test-KeptFile($Path) { [bool]@($Cfg.KeepPaths | Where-Object { "$Path".StartsWith("$_\", 'OrdinalIgnoreCase') }).Count }
$RunKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'; $spe = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
$Cfg.KeepPaths = @('C:\Data\Example')
function Debug-Ifeo { $script:Did.Clear(); try { foreach ($d in @(Get-IfeoDebuggers)) { Remove-IfeoDebugger $d } } catch { $script:Did.Add("CRASH $($_.Exception.Message)") } }

# a Debugger outside Windows that nothing else names: the value goes, the program is quarantined
Reset-Test; Add-Reg "$ifeo\sethc.exe" @{ Debugger = 'C:\ProgramData\Example\helper.exe' }
Debug-Ifeo
Check ($null -eq (Get-Reg "$ifeo\sethc.exe" 'Debugger')) 'the Debugger value goes'
Check (Test-Did '^file C:\\ProgramData\\Example\\helper\.exe$') 'the program it named is quarantined'
# a Debugger in Windows or Program Files: the file stays
Reset-Test; Add-Reg "$ifeo\osk.exe" @{ Debugger = 'C:\Windows\System32\cmd.exe' }; Add-Reg "$ifeo\notepad.exe" @{ Debugger = '"C:\Program Files\ExampleCo\editor.exe" -z' }
Debug-Ifeo
Check (-not (Test-Did '^file ')) "Windows and Program Files files stay: $($script:Did -join ' | ')"
# another start point still names it: kept with a line
Reset-Test; Add-Reg "$ifeo\utilman.exe" @{ Debugger = 'C:\ProgramData\Example\helper.exe' }; Add-Reg $RunKeys[0] @{ ExampleTool = '"C:\ProgramData\Example\helper.exe" /tray' }
Debug-Ifeo
Check (-not (Test-Did '^file ')) 'a program a Run entry starts stays'
Check (Test-Did '^! Kept, check it: C:\\ProgramData\\Example\\helper\.exe .*run ExampleTool') "the kept line names the Run entry: $($script:Did -join ' | ')"
# two Debuggers name the same program: quarantined once the last is gone
Reset-Test; Add-Reg "$ifeo\sethc.exe" @{ Debugger = 'C:\ProgramData\Example\helper.exe' }; Add-Reg "$ifeo\osk.exe" @{ Debugger = 'C:\ProgramData\Example\helper.exe' }
Debug-Ifeo
Check (@($script:Did -match '^file C:\\ProgramData\\Example\\helper\.exe$').Count -eq 1) "two Debuggers, one quarantine: $($script:Did -join ' | ')"
# a program under KeepPaths stays
Reset-Test; Add-Reg "$ifeo\sethc.exe" @{ Debugger = 'C:\Data\Example\tool.exe' }
Debug-Ifeo
Check (-not (Test-Did '^file ') -and (Test-Did '^! Kept, check it: C:\\Data\\Example\\tool\.exe')) "a KeepPaths program stays: $($script:Did -join ' | ')"

# SilentProcessExit (CP-Extras SilentExit): the monitor and the flag go, the program is quarantined
Reset-Test; Add-Reg "$ifeo\notepad.exe" @{ GlobalFlag = 512 }; Add-Reg "$spe\notepad.exe" @{ ReportingMode = 1; MonitorProcess = 'C:\Users\Public\Example\watch.exe -q' }
Repair-Extra 'SilentExit'
Check (-not (Test-Reg "$spe\notepad.exe") -and $null -eq (Get-Reg "$ifeo\notepad.exe" 'GlobalFlag')) 'monitor and flag go'
Check (Test-Did '^file C:\\Users\\Public\\Example\\watch\.exe$') "the monitor program is quarantined: $($script:Did -join ' | ')"
# a monitor program another Debugger names stays
Reset-Test; Add-Reg "$ifeo\notepad.exe" @{ GlobalFlag = 512 }; Add-Reg "$spe\notepad.exe" @{ MonitorProcess = 'C:\Users\Public\Example\watch.exe' }; Add-Reg "$ifeo\calc.exe" @{ Debugger = 'C:\Users\Public\Example\watch.exe' }
Repair-Extra 'SilentExit'
Check (-not (Test-Did '^file ')) "a program a Debugger still names stays: $($script:Did -join ' | ')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'IFEO Debugger and SilentProcessExit monitor programs outside Windows are quarantined with the value, unless another start point or KeepPaths keeps them'
