# Check of a screen saver forced by the user Group Policy (Software\Policies\Microsoft\Windows\Control Panel\Desktop SCRNSAVE.EXE):
# one from outside System32 and SysWOW64 is found, Remove-BadPolEntries takes it out of the user Registry.pol and
# every account's policy key and quarantines the file; one the README names, a kept one and Windows' own stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolScreenSaver.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-BadPolEntries', 'Remove-BadPolEntries') { . ([scriptblock]::Create($s.Extent.Text)) } }
function Copy-Item { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$Path, [Parameter(Position = 1)]$Destination, [switch]$Force) }
function Remove-LaunchTarget($c) { }
function Test-KeptCommand { $false }
$script:Kept = ''
function Test-KeptFile($f) { [bool]($script:Kept -and $f -like "$script:Kept*") }
$script:Readme = ''
function Test-ReadmeNamesItem([string]$What, [string[]]$Name, [string]$Cmd) { [bool]($script:Readme -and @($Name | Where-Object { $_ -and $script:Readme -match "(?<![\w.-])$([regex]::Escape($_))(?![\w-])" }).Count) }
$u = [Text.Encoding]::Unicode
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
[void][IO.Directory]::CreateDirectory((Join-Path $Tmp 'User')); $pol = Join-Path (Join-Path $Tmp 'User') 'Registry.pol'
function Set-Pol([byte[][]]$Entries) { $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0); foreach ($e in $Entries) { $b += $e }; [IO.File]::WriteAllBytes($pol, $b) }
function Found([string]$Scr) { Set-Pol @(, (S $dk 'SCRNSAVE.EXE' $Scr)); (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { $_.Name }) -join ' ' }
$Cfg.RemoteDesktop = 'leave'
$dk = 'Software\Policies\Microsoft\Windows\Control Panel\Desktop'
Check ((Found 'C:\Data\Example\saver.scr') -eq 'SCRNSAVE.EXE') 'a screen saver outside Windows is found'
Check ((Found '%SystemRoot%\Temp\saver.scr') -eq 'SCRNSAVE.EXE') 'a screen saver in a Windows folder other than System32 is found'
Check (-not (Found '%SystemRoot%\System32\Mystify.scr')) "Windows' own screen saver stays"
Check (-not (Found 'scrnsave.scr')) 'a name without a folder (looked up in System32) stays'
$script:Readme = 'ExampleCo staff keep the saver.scr screen saver.'
Check (-not (Found 'C:\Data\Example\saver.scr')) 'a screen saver the README names stays'
$script:Readme = ''
# out of the file, every account's policy key, and the file quarantined
Set-Pol @((S $dk 'SCRNSAVE.EXE' 'C:\Data\Example\saver.scr'), (S $dk 'ScreenSaveTimeOut' '600'))
Add-Reg "$Hku\$dk" @{ 'SCRNSAVE.EXE' = 'C:\Data\Example\saver.scr'; ScreenSaveTimeOut = '600' }
Check (Remove-BadPolEntries 'Security' $pol) 'the file is changed'
$left = @(Read-PolFile $pol | ForEach-Object { $_.Name }) -join ','
Check ($left -eq 'ScreenSaveTimeOut') "policy file afterwards: $left"
Check ($null -eq (Get-Reg "$Hku\$dk" 'SCRNSAVE.EXE') -and (Get-Reg "$Hku\$dk" 'ScreenSaveTimeOut') -eq '600') 'the account policy key loses only the screen saver'
Check (Test-Did '^file C:\\Data\\Example\\saver\.scr$') 'the screen saver file is quarantined'
# a kept folder: the value goes, the file stays
$script:Did.Clear(); $script:Kept = 'C:\Data\Example'
Set-Pol @(, (S $dk 'SCRNSAVE.EXE' 'C:\Data\Example\saver.scr'))
[void](Remove-BadPolEntries 'Security' $pol)
Check (-not (Test-Did '^file ') -and (Test-Did '^! Kept')) 'a kept screen saver file stays'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Registry.pol: a forced screen saver from outside System32 leaves the user policy file and the registry, its file is quarantined unless kept or named'
