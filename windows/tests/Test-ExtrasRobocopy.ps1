# Check of the Robocopy finding of CP-Extras.ps1: robocopy lines in task scripts, robocopy task actions and .rcj job files are read;
# /MIR (made /E), /PURGE, /MOV and /MOVE are taken out by the fix unless RobocopyKeep keeps them; /COPY without S, /XF and /XD,
# /CREATE, /R:0 and /LOG: (not /LOG+:) are reported and left.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasRobocopy.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$d = 'C:\ExampleCo\Jobs'; $job = 'C:\ProgramData\ExampleCo\nightly.rcj'
function Set-Files {
    $script:Files = @{
        "$d\backup.cmd" = "@echo off`r`nrobocopy C:\ExampleCo\Data \\server1.example\backup /MIR /R:0 /LOG:C:\ExampleCo\log.txt`r`nrobocopy C:\ExampleCo\A C:\ExampleCo\B /E /COPY:DAT /XF *.xlsx`r`n"
        $job = ":: Source Directory :`r`n`t/SD:C:\ExampleCo\Data`r`n:: Copy options :`r`n`t/S`r`n`t/PURGE`r`n`t/CREATE`r`n" }
    $script:Saved = @{}
    $script:Tasks = @(
        [pscustomobject]@{ TaskPath = '\'; TaskName = 'Backup'; Actions = @([pscustomobject]@{ Execute = 'cmd.exe'; Arguments = "/c $d\backup.cmd" }) },
        [pscustomobject]@{ TaskPath = '\ExampleCo\'; TaskName = 'Archive'; Actions = @([pscustomobject]@{ Execute = 'C:\Windows\System32\Robocopy.exe'; Arguments = 'C:\ExampleCo\Old D:\Archive /MOVE /S' }) }) }
function Get-ScheduledTask { [CmdletBinding()] param($TaskPath, $TaskName) if ($TaskName) { $script:Tasks | Where-Object { $_.TaskPath -eq $TaskPath -and $_.TaskName -eq $TaskName } } else { $script:Tasks } }
function Set-ScheduledTask { [CmdletBinding()] param($InputObject) $script:Did.Add("set task $($InputObject.TaskName)") }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) $script:Files.ContainsKey("$Path$LiteralPath") }
function Get-Content { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) "$($script:Files["$Path$LiteralPath"])" -split "`r?`n" }
function Get-ChildItem { [CmdletBinding()] param($LiteralPath, $Filter, [switch]$Recurse, $Depth, [switch]$File, [switch]$Force) if ($LiteralPath -eq 'C:\ProgramData') { [pscustomobject]@{ FullName = $job } } }
function Copy-ExtraFile([string]$File) { "copy of $File" }
function Read-ExtraText([string]$Path) { [pscustomobject]@{ Text = $script:Files[$Path]; Encoding = [Text.Encoding]::ASCII } }
function Save-ExtraText([string]$File, [string]$Text, $Encoding) { $script:Saved[$File] = $Text }
$oldEnv = $env:ProgramData, $env:SystemDrive; $env:ProgramData = 'C:\ProgramData'; $env:SystemDrive = 'C:'
try {
    Set-Files
    $f = @(Find-Extra 'Robocopy'); $all = $f -join ' / '
    foreach ($w in '/MIR deletes', '/R:0', '/LOG: writes', '/COPY:DAT does not copy', '/XF leaves out \*\.xlsx', 'Archive: /MOVE deletes', 'nightly\.rcj: /PURGE deletes', '/CREATE') { Check ($all -match $w) "not reported: $w ($all)" }
    Repair-Extra 'Robocopy'
    $b = $script:Saved["$d\backup.cmd"]
    Check ($b -match '\\\\server1\.example\\backup /E /R:0 /LOG:' -and $b -notmatch '/MIR' -and $b -match '/COPY:DAT /XF \*\.xlsx' -and $b -match "`r`n") "backup.cmd after the fix: $b"
    Check ($script:Tasks[1].Actions[0].Arguments -eq 'C:\ExampleCo\Old D:\Archive /S' -and (Test-Did '^set task Archive$')) "the task action still moves: $($script:Tasks[1].Actions[0].Arguments)"
    $j = $script:Saved[$job]
    Check ($j -and $j -notmatch 'PURGE' -and $j -match "`t/S`r`n`t/CREATE" -and $j -match ':: Copy options') "the job file after the fix: $j"
    Set-Files; $Cfg.RobocopyKeep = @('PURGE'); Repair-Extra 'Robocopy'
    Check (-not $script:Saved.ContainsKey($job)) 'RobocopyKeep: the kept /PURGE was taken out'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" } finally { $env:ProgramData, $env:SystemDrive = $oldEnv }
Complete-Test 'Robocopy: deleting switches taken out of task scripts, task actions and job files; other risky switches reported'
