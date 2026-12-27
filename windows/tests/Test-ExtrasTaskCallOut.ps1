# Check of the TaskCallOut finding of CP-Extras.ps1: a line in a scheduled task's script that calls a script or program in ProgramData,
# a user's folder or a Temp folder (written as a path, %ProgramData%, $env:TEMP or %~dp0) is found; the fix takes the line out (line ends
# kept) and quarantines the callee, unless the README names it. Comments, echo lines and programs in Program Files are not calls, and
# without a README nothing is removed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasTaskCallOut.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $oldTemp = $env:TEMP; $env:ProgramData = 'C:\ProgramData'; $env:TEMP = 'C:\Users\alice\AppData\Local\Temp'
$d = 'C:\ProgramData\ExampleCo'
function Set-Files {
    $script:Files = @{
        "$d\nightly.cmd" = "@echo off`r`nrem call C:\ProgramData\old\gone.cmd`r`necho Running C:\ProgramData\ExampleCo\note.exe`r`ncall %~dp0helper.cmd`r`n`"C:\Program Files\ExampleApp\app.exe`" /sync`r`nstart `"`" `"%ProgramData%\ExampleCo\report.exe`"`r`necho done`r`n"
        "$d\helper.cmd"  = "@echo off`r`n"
        "$d\report.exe"  = 'x'
        "$d\sync.ps1"    = "Get-Date`n& `"`$env:TEMP\upd.ps1`" -Quiet`n"
        'C:\Users\alice\AppData\Local\Temp\upd.ps1' = 'x' }
    $script:Saved = @{}
    $script:Tasks = @(
        [pscustomobject]@{ TaskPath = '\'; TaskName = 'Nightly'; Actions = @([pscustomobject]@{ Execute = 'cmd.exe'; Arguments = "/c $d\nightly.cmd" }) },
        [pscustomobject]@{ TaskPath = '\ExampleCo\'; TaskName = 'Sync'; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = "-NoProfile -File $d\sync.ps1" }) }) }
function Get-ScheduledTask { [CmdletBinding()] param($TaskPath, $TaskName) $script:Tasks }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $script:Files.ContainsKey("$Path$LiteralPath") }
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) "$($script:Files["$Path$LiteralPath"])" -split "`r?`n" }
function Copy-ExtraFile([string]$File) { "copy of $File" }
function Read-ExtraText([string]$Path) { [pscustomobject]@{ Text = $script:Files[$Path]; Encoding = [Text.Encoding]::ASCII } }
function Save-ExtraText([string]$File, [string]$Text, $Encoding) { $script:Saved[$File] = $Text }
$script:Readme = 'The nightly job runs helper.cmd to tidy the shared folder.'
function Get-ReadmeText { $script:Readme }
try {
    Set-Files
    $f = @(Find-Extra 'TaskCallOut')
    Check ($f.Count -eq 3) "three calls expected: $($f -join ' / ')"
    Check (@($f -match 'helper\.cmd \[the README names it: kept\]$').Count -eq 1 -and @($f -match '-> C:\\ProgramData\\ExampleCo\\report\.exe$').Count -eq 1 -and @($f -match 'sync\.ps1.*-> C:\\Users\\alice\\AppData\\Local\\Temp\\upd\.ps1$').Count -eq 1) "calls: $($f -join ' / ')"
    Check (-not @($f -match 'gone\.cmd|note\.exe|Program Files')) "a comment, an echo line or a Program Files program counted: $($f -join ' / ')"
    Repair-Extra 'TaskCallOut'
    $n = $script:Saved["$d\nightly.cmd"]
    Check ($n -and $n -notmatch 'report\.exe' -and $n -match 'helper\.cmd' -and $n -match "app\.exe`" /sync`r`necho done") "nightly.cmd: $n"
    Check ($script:Saved["$d\sync.ps1"] -ceq "Get-Date`n") "sync.ps1: $($script:Saved["$d\sync.ps1"])"
    Check ((Test-Did '^file C:\\ProgramData\\ExampleCo\\report\.exe$') -and (Test-Did '^file C:\\Users\\alice\\AppData\\Local\\Temp\\upd\.ps1$') -and -not (Test-Did '^file .*helper')) 'callees not quarantined, or the README one was'
    Set-Files; $script:Readme = ''; Repair-Extra 'TaskCallOut'
    Check (-not $script:Saved.Count -and (Test-Did '^! No README found') -and -not (Test-Did '^file ')) 'without a README a line was removed'
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd; $env:TEMP = $oldTemp }
Complete-Test 'TaskCallOut: task script lines that call a program in ProgramData, Users or Temp are cut and the callee quarantined; README names stay'
