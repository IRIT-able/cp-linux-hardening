# Check of the TaskCallOut finding of CP-Extras.ps1 for job scripts no scheduled task starts: a .cmd / .bat / .ps1 a README sentence
# names as a job, and a path in KeepTasks, are read too. A line that calls a script in ProgramData, a user's folder or Temp goes; when
# the README says the job "calls only" some scripts, every call to another script goes, also one in the job's own folder, and the
# named ones stay. A script the README names in a sentence about no job is not read.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasTaskCallReadmeJob.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $oldTemp = $env:TEMP; $env:ProgramData = 'C:\ProgramData'; $env:TEMP = 'C:\Users\alice\AppData\Local\Temp'
$j = 'C:\ExampleCo\Jobs'
$script:Files = @{
    "$j\nightly.cmd" = "@echo off`r`ncall $j\steps\a.cmd`r`nif exist %ProgramData%\ExampleApp\y.cmd call %ProgramData%\ExampleApp\y.cmd`r`ncall %~dp0b.cmd`r`n`"C:\Program Files\ExampleApp\app.exe`" /sync`r`necho done`r`n"
    "$j\steps\a.cmd" = 'x'; 'C:\ProgramData\ExampleApp\y.cmd' = 'x'; "$j\b.cmd" = 'x'
    'C:\Scripts\sync.ps1' = "Get-Date`n& `"`$env:TEMP\u.ps1`"`n& `"C:\Scripts\helper.ps1`"`n"; 'C:\Users\alice\AppData\Local\Temp\u.ps1' = 'x'; 'C:\Scripts\helper.ps1' = 'x'
    'C:\Docs\notes.cmd' = "call C:\ProgramData\ExampleApp\z.cmd`r`n"; 'C:\ProgramData\ExampleApp\z.cmd' = 'x' }
$script:Saved = @{}
function Get-ScheduledTask { [CmdletBinding()] param($TaskPath, $TaskName) }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $script:Files.ContainsKey("$Path$LiteralPath") }
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) "$($script:Files["$Path$LiteralPath"])" -replace '(\r?\n)$', '' -split "`r?`n" }
function Copy-ExtraFile([string]$File) { "copy of $File" }
function Read-ExtraText([string]$Path) { [pscustomobject]@{ Text = $script:Files[$Path]; Encoding = [Text.Encoding]::ASCII } }
function Save-ExtraText([string]$File, [string]$Text, $Encoding) { $script:Saved[$File] = $Text }
function Get-ReadmeText { "The nightly job is $j\nightly.cmd; it calls only $j\steps\a.cmd.`r`nThe notes in C:\Docs\notes.cmd are for the staff." }
$Cfg.KeepTasks = @('C:\Scripts\sync.ps1', 'ExampleApp Update')
try {
    $f = @(Find-Extra 'TaskCallOut')
    Check ($f.Count -eq 4) "four calls expected: $($f -join ' / ')"
    Check (@($f -match '^README job .*a\.cmd \[the README names it: kept\]$').Count -eq 1 -and -not @($f -match 'helper|notes|z\.cmd')) "calls: $($f -join ' / ')"
    Repair-Extra 'TaskCallOut'
    Check ($script:Saved["$j\nightly.cmd"] -ceq "@echo off`r`ncall $j\steps\a.cmd`r`n`"C:\Program Files\ExampleApp\app.exe`" /sync`r`necho done`r`n") "nightly.cmd: $($script:Saved["$j\nightly.cmd"])"
    Check ($script:Saved['C:\Scripts\sync.ps1'] -ceq "Get-Date`n& `"C:\Scripts\helper.ps1`"`n") "sync.ps1: $($script:Saved['C:\Scripts\sync.ps1'])"
    Check ((Test-Did '^\+ Removed from C:\\ExampleCo\\Jobs\\nightly\.cmd: if exist') -and (Test-Did '^file C:\\ProgramData\\ExampleApp\\y\.cmd$') -and (Test-Did '^file C:\\ExampleCo\\Jobs\\b\.cmd$') -and (Test-Did '^file C:\\Users\\alice\\AppData\\Local\\Temp\\u\.ps1$')) "not reported or not quarantined: $($script:Did -join ' / ')"
    Check (-not (Test-Did '^file .*(a\.cmd|helper|z\.cmd)') -and -not $script:Saved.ContainsKey('C:\Docs\notes.cmd')) "a kept script or a script of no job touched: $($script:Did -join ' / ')"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd; $env:TEMP = $oldTemp }
Complete-Test 'TaskCallOut: job scripts the README or KeepTasks names are read; their calls out go, and "calls only" keeps only the named scripts'
