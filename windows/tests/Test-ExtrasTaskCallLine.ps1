# Check of the TaskCallOut fix of CP-Extras.ps1: the line of a job script that calls a script outside the job's folder (also behind
# "if exist ... call ...") is taken out of the job script, found by its text when a lone CR moved the line count, with every other
# byte and line end kept, and reported; the callee is quarantined. A line that calls a script in the job's own folder (alone or with
# another) stays, and a file that cannot be written is reported as not changed.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasTaskCallLine.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldPd = $env:ProgramData; $env:ProgramData = 'C:\ProgramData'
$d = 'C:\ProgramData\ExampleCo'
function Set-Files([hashtable]$Files) {
    $script:Files = $Files; $script:Saved = @{}; $script:Did.Clear(); $script:Tasks = @(
        [pscustomobject]@{ TaskPath = '\'; TaskName = 'Job'; Actions = @([pscustomobject]@{ Execute = 'C:\Scripts\job.cmd'; Arguments = '' }) },
        [pscustomobject]@{ TaskPath = '\ExampleCo\'; TaskName = 'Tidy'; Actions = @([pscustomobject]@{ Execute = 'cmd.exe'; Arguments = "/c $d\tidy.cmd" }) }) }
function Get-ScheduledTask { [CmdletBinding()] param($TaskPath, $TaskName) $script:Tasks }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $script:Files.ContainsKey("$Path$LiteralPath") }
# as Get-Content does: CR LF, LF and a CR alone each end a line
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $t = "$($script:Files["$Path$LiteralPath"])" -replace '(\r\n|\r|\n)$', ''; [regex]::Split($t, '\r\n|\r|\n') }
function Copy-ExtraFile([string]$File) { "copy of $File" }
function Read-ExtraText([string]$Path) { [pscustomobject]@{ Text = $script:Files[$Path]; Encoding = [Text.Encoding]::ASCII } }
function Save-ExtraText([string]$File, [string]$Text, $Encoding) { if ($script:NoWrite) { [IO.File]::WriteAllText([IO.Path]::Combine($Tmp, 'no-such-folder', 'x.cmd'), $Text) }; $script:Saved[$File] = $Text }
function Get-ReadmeText { 'The ExampleApp job runs every night.' }
try {
    $script:NoWrite = $false
    Set-Files @{ 'C:\Scripts\job.cmd' = "@echo off`r`r`nif exist %ProgramData%\Other\y.cmd call %ProgramData%\Other\y.cmd`r`necho ok`r`n"; 'C:\ProgramData\Other\y.cmd' = 'x'
        "$d\tidy.cmd" = "@echo off`ncall %~dp0step2.cmd`nif exist $d\step3.cmd call $d\step3.cmd & call C:\ProgramData\Other\z.cmd`n"; "$d\step2.cmd" = 'x'; "$d\step3.cmd" = 'x'; 'C:\ProgramData\Other\z.cmd' = 'x' }
    $f = @(Find-Extra 'TaskCallOut')
    Check (@($f -match 'step2\.cmd \[a script in the job''s own folder: kept\]$').Count -eq 1 -and @($f -match 'step3\.cmd \[a script in the job''s own folder: kept\]$').Count -eq 1) "own folder not kept: $($f -join ' / ')"
    Repair-Extra 'TaskCallOut'
    Check ($script:Saved['C:\Scripts\job.cmd'] -ceq "@echo off`r`r`necho ok`r`n") "job.cmd: $($script:Saved['C:\Scripts\job.cmd'] -replace "`r", '<CR>' -replace "`n", '<LF>')"
    Check ((Test-Did '^\+ Removed from C:\\Scripts\\job\.cmd: if exist') -and (Test-Did '^file C:\\ProgramData\\Other\\y\.cmd$')) "not reported or callee not quarantined: $($script:Did -join ' / ')"
    Check (-not $script:Saved.ContainsKey("$d\tidy.cmd") -and -not (Test-Did '^(\+|file).*(step2|step3|z\.cmd)') -and (Test-Did '^! Left in place, the line also calls a kept script')) "own folder line touched: $($script:Did -join ' / ')"
    $script:NoWrite = $true
    Set-Files @{ 'C:\Scripts\job.cmd' = "@echo off`r`ncall C:\ProgramData\Other\y.cmd`r`n"; 'C:\ProgramData\Other\y.cmd' = 'x' }
    Repair-Extra 'TaskCallOut'
    Check ((Test-Did '^! C:\\Scripts\\job\.cmd: not changed') -and -not (Test-Did '^\+ Removed from')) "a failed write reported as done: $($script:Did -join ' / ')"
    # the line was changed or taken out since it was found: the line that stands in its place now is never taken out for it
    $script:NoWrite = $false
    Set-Files @{ 'C:\Scripts\job.cmd' = "@echo off`r`ncopy a b`r`necho ok`r`n" }
    $r = Remove-ExtraScriptLines 'C:\Scripts\job.cmd' @(1) @([pscustomobject]@{ Index = 1; Line = 'call C:\ProgramData\Other\y.cmd'; Decoded = $null })
    Check ($r -eq $false -and -not $script:Saved.Count -and (Test-Did '^! C:\\Scripts\\job\.cmd: not changed \(the line is not there any more')) "a line that is gone: $r, saved '$($script:Saved['C:\Scripts\job.cmd'])', $($script:Did -join ' / ')"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" }
finally { $env:ProgramData = $oldPd }
Complete-Test 'TaskCallOut: the calling line goes from the job script with its line ends kept; own-folder scripts stay; a failed write is reported'
