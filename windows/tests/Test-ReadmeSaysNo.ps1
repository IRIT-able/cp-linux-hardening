# Check of the README rule's ways of saying no (Get-ReadmeItemWord in CyberPatriot-Toolkit.ps1): a sentence that names an item only to
# forbid it (against our policy, violates, suspicious, infected (not what a scanner looks for), no longer needed, must not be installed / used / run / played / had,
# and before the name "no <words> such as / like / including / e.g. / : / (") keeps nothing; the same item in a sentence that keeps
# it is kept, "do not remove" still wins, and "no other" after the name keeps it. "replaced" and a bare "not used" say no to nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReadmeSaysNo.ps1   (no admin rights, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-ReadmeItemWord' }, $true)
if (-not $f) { [Console]::Out.WriteLine('FAILED: the toolkit has no Get-ReadmeItemWord'); exit 1 }
. ([scriptblock]::Create($f.Extent.Text))
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$fail = 0
function Expect([bool]$Kept, [string]$Text, [string]$Name = 'ExampleApp') {
    $w = Get-ReadmeItemWord @($Name) '' "Welcome. $Text Thank you."
    if ([bool]$w -ne $Kept) { $script:fail++; [Console]::Out.WriteLine("FAILED: $Name should $(if ($Kept) { 'stay' } else { 'not be kept' }): $Text") } }
# says no: nothing kept
foreach ($t in 'Installing ExampleApp is against our policy.', 'ExampleApp is against company policy.', 'Running ExampleApp is against the acceptable use rules.',
        'ExampleApp violates the licence terms.', 'The use of ExampleApp is a violation of the rules.', 'A suspicious program called ExampleApp was seen.',
        'Staff report that ExampleApp is infected.', 'ExampleApp is no longer needed.', 'ExampleApp is no longer used here.', 'ExampleApp is no longer supported.',
        'ExampleApp is no longer allowed.', 'ExampleApp must not be installed on this computer.', 'Staff may not use ExampleApp.', 'ExampleApp should not run on this PC.',
        'Users shall not play ExampleApp at work.', 'Staff do not have ExampleApp on their PCs.', 'Staff must not be using ExampleApp.', 'ExampleApp must not be played here.',
        'There are no torrent clients like ExampleApp here.', 'Staff need no file sharing programs such as ExampleApp.', 'We allow no games including ExampleApp.',
        'We have no remote tools, e.g. ExampleApp.', 'We want no games: ExampleApp.', 'There must be no media players (ExampleApp) here.',
        'There are no torrent clients like OtherApp or ExampleApp here.') { Expect $false $t }
# keeps: the same item said the other way round
foreach ($t in 'Installing ExampleApp is in line with our policy.', 'ExampleApp is part of company policy.', 'ExampleApp follows the licence terms.',
        'ExampleApp scans for anything suspicious.', 'ExampleApp cleans infected files.', 'ExampleApp is still needed.', 'ExampleApp is used every day.',
        'ExampleApp is supported by the vendor.', 'ExampleApp is allowed.', 'ExampleApp must be installed on this computer.', 'Staff may use ExampleApp.',
        'ExampleApp should run on this PC.', 'Users play ExampleApp at lunch.', 'Staff have ExampleApp on their PCs.', 'ExampleApp must not run as an administrator.',
        'ExampleApp must not be removed, and staff must not be using OtherApp.', 'Do not remove ExampleApp even though it is no longer supported.',
        'Staff use ExampleApp and no other remote tool.', 'Staff use ExampleApp, so there are no torrent clients like OtherApp.',
        'There are no torrent clients here, and staff use ExampleApp daily.', 'There are no games such as OtherApp installed, and staff need ExampleApp.',
        'There are no other remote tools like ExampleApp.', 'ExampleApp replaced the old tool.', 'The old tool is not used; staff use ExampleApp.') { Expect $true $t }
# an item with two words and a path, the way a start-up item is named
Expect $false 'The Example Remote agent is no longer needed.' 'ExampleRemote'
Expect $true 'The Example Remote agent is needed by alice.' 'ExampleRemote'
# a registry setting's own name in a README sentence names no program (Command Processor AutoRun, Windows Load)
Expect $false 'We start no program by an AutoRun entry of the command prompt.' 'AutoRun'
Expect $false 'No program of ours starts through the Windows Load value.' 'Load'
Expect $true 'The AutoCAD viewer is used by alice and must stay.' 'AutoCAD'
if ($fail) { exit 1 }
[Console]::Out.WriteLine('PASSED: the README rule knows its ways of saying no, and the same item said the other way round stays')
