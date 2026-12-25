# Check of the event log part of Forensics-Report.ps1 with a stand-in Get-WinEvent: the Security log is searched for account events though
# the question does not name it, the ordinary word "system" does not pick a log, several event IDs are read, and long results are counted.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportEvents.ps1   (no admin rights, changes nothing)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
function New-Ev($Log, $Id, $Source, $Message, $Day = 1) { [pscustomobject]@{ Log = $Log; Id = $Id; ProviderName = $Source; Message = $Message; TimeCreated = [datetime]"2026-01-$('{0:00}' -f $Day) 10:00:00" } }
$store = @((New-Ev 'Security' 4720 'Microsoft-Windows-Security-Auditing' 'A user account was created. Name: exampleuser'), (New-Ev 'Security' 4726 'Microsoft-Windows-Security-Auditing' 'A user account was deleted.'),
           (New-Ev 'Application' 77 'BackupTool' 'Copied to the shelf'), (New-Ev 'System' 7045 'Service Control Manager' 'A service was installed.'),
           (New-Ev 'Microsoft-Windows-PowerShell/Operational' 4104 'Microsoft-Windows-PowerShell' 'Creating Scriptblock text')) + @(20..1 | ForEach-Object { New-Ev 'Security' 4625 'Microsoft-Windows-Security-Auditing' "failed sign-in $_" $_ })
function Get-WinEvent {
    [CmdletBinding()] param($FilterHashtable, $MaxEvents)
    $script:asked += @($FilterHashtable.LogName)
    if ($FilterHashtable.LogName -eq 'Setup') { Write-Error 'There is not an event log' -ErrorId NoMatchingLogsFound; return }
    $store | Where-Object { $_.Log -eq $FilterHashtable.LogName -and (-not $FilterHashtable.Id -or $_.Id -in $FilterHashtable.Id) }
}
function Ask($q) { $script:asked = @(); Invoke-Question $q }
$got = Ask 'Event ID 4720 shows that an account was created. What is the account name?'
Assert ($got -match 'EVENT Security .*exampleuser') 'the Security log was not searched' $got
Assert ($got -match 'no matching events in: Application, System') 'the logs without a match are not named' $got
Assert (-not ($got -match 'Setup')) 'a log this computer does not have is reported as empty' $got
$got = Ask 'On this system the event source "BackupTool" writes a message. What does it say?'
Assert ($got -match 'EVENT Application .*Copied to the shelf') 'the word system picked the System log' $got
$got = Ask 'What do the event IDs 4720 and 4726 have in common?'
Assert (@($got -match 'EVENT Security').Count -eq 2) 'two event IDs: not both listed' $got
$got = Ask 'Look at the System event log. Which event 7045 is there?'
Assert ($got -match 'EVENT System') 'the named log was not searched' $got
Assert (($asked -join ',') -eq 'System') 'other logs were searched though the named one had the event' $asked
$got = Ask 'In the Application log, find event ID 7045.'
Assert ($got -match 'EVENT System') 'nothing in the named log: the others were not searched' $got
$null = Ask 'Which event made the owner replace the printer?'
Assert (-not $asked.Count) 'logs are read though the question gives neither an ID nor a source' $asked
function Test-Elevated { $false }
$got = Ask 'What does event ID 1102 mean here?'
Assert ($got -match 'Security log can only be read as administrator') 'an unreadable Security log is reported as empty' $got
$got = Ask 'What does event ID 4104 show?'
Assert ($got -match 'EVENT Microsoft-Windows-PowerShell/Operational') 'the PowerShell operational log was not searched' $got
$got = Ask 'How many 4625 events are there, and when was the first?'
Assert ($got -match '20 matching events in Security') 'the number of events is not given' $got
Assert ($got -match 'failed sign-in 1$') 'the oldest event is not shown' $got
$ids = { param($t) (Get-EventIds $t) -join ',' }
foreach ($c in @('event ID: 4720', '4720'), @('events 4624, 4625, and 4634', '4624,4625,4634'), @('Event IDs 4720/4726', '4720,4726'), @('event code 41', '41'), @('the event was seen', ''), @('ID #1102', '1102')) {
    Assert ((& $ids $c[0]) -eq $c[1]) "event IDs in '$($c[0])'" (& $ids $c[0])
}
$n, $o = Get-EventLogsFor 'the System and Application logs' @()
Assert (($n -join ',') -eq 'Application,System') 'two named logs' $n
'Event questions: Security and operational logs searched, several IDs read, logs without a match and an unreadable Security log named'
