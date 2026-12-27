# Check of Forensics-Report.ps1 on an invented calendar: a question that names a .ics or .vcs file prints every event with its start,
# summary, description and location; folded lines are joined, text escapes undone, a quoted-printable value read, and a description
# that is all hex or base64 is decoded as elsewhere in the report.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportCalendar.ps1   (writes a few files under TEMP, or Public Documents)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
# off Windows the owner and the hidden streams cannot be read: stand-ins
if ($env:OS -ne 'Windows_NT') { function Get-Owner { 'alice' }; function Get-Item { param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, $Stream) if ($Stream) { return }; Microsoft.PowerShell.Management\Get-Item -LiteralPath "$Path$LiteralPath" } }
# not under AppData, where Windows keeps TEMP: the report leaves AppData out of the business files
$base = [IO.Path]::GetTempPath(); if ($base -match '(?i)\\AppData\\') { $base = [Environment]::GetFolderPath('CommonDocuments') }
$root = Join-Path $base "cp-cal-$PID"
function B64($t) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)) }
function Hex($t) { ([Text.Encoding]::ASCII.GetBytes($t) | ForEach-Object { $_.ToString('x2') }) -join '' }
try {
    [void][IO.Directory]::CreateDirectory($root)
    $ics = Join-Path $root 'team.ics'; $vcs = Join-Path $root 'old.vcs'
    $b = B64 'the spare key is under the blue mat'
    [IO.File]::WriteAllText($ics, ("BEGIN:VCALENDAR`r`nVERSION:2.0`r`nPRODID:-//ExampleApp//EN`r`n" +
        "BEGIN:VEVENT`r`nUID:1@server1.example`r`nDTSTART;TZID=Europe/Paris:20260105T090000`r`nSUMMARY:Weekly planning`r`nLOCATION:Room 2\, east wing`r`n" +
        "DESCRIPTION:Bring the agenda\nand the notes for the long meeting that goes on for quite a while so this lin`r`n e is folded`r`nEND:VEVENT`r`n" +
        "BEGIN:VEVENT`r`nDTSTART:20260107T140000Z`r`nSUMMARY:Note from alice`r`nDESCRIPTION:$($b.Substring(0, 20))`r`n $($b.Substring(20))`r`nLOCATION:Lobby`r`nEND:VEVENT`r`n" +
        "BEGIN:VEVENT`r`nDTSTART;VALUE=DATE:20260110`r`nSUMMARY:Reminder`r`nDESCRIPTION:$(Hex 'call the vendor at noon')`r`nEND:VEVENT`r`nEND:VCALENDAR`r`n"))
    [IO.File]::WriteAllText($vcs, "BEGIN:VCALENDAR`r`nVERSION:1.0`r`nBEGIN:VEVENT`r`nDTSTART:20260112T080000`r`nSUMMARY:Old entry`r`nDESCRIPTION;ENCODING=QUOTED-PRINTABLE:first line=0D=0Asecond =`r`npart=21`r`nEND:VEVENT`r`nEND:VCALENDAR`r`n")
    $lines.Clear(); Show-File (Get-Item -LiteralPath $ics)
    Assert ($lines -match '20260105T090000' -and $lines -match 'Weekly planning' -and $lines -match 'Room 2, east wing') 'the first event is not printed with start, summary and location' $lines
    Assert ($lines -match 'goes on for quite a while so this line is folded') 'a folded line is not joined' $lines
    Assert ($lines -match 'Bring the agenda / and the notes') 'an escaped line break in a description is not read' $lines
    Assert ($lines -match '20260107T140000Z' -and $lines -match 'Note from alice' -and $lines -match 'Lobby') 'the second event is not printed' $lines
    Assert ($lines -match "base64 .*-> the spare key is under the blue mat") 'a base64 description is not decoded' $lines
    Assert ($lines -match '20260110' -and $lines -match 'hex .*-> call the vendor at noon') 'a hex description is not decoded' $lines
    $lines.Clear(); Show-File (Get-Item -LiteralPath $vcs)
    Assert ($lines -match '20260112T080000' -and $lines -match 'Old entry' -and $lines -match 'first line / second part!') 'a vCalendar event with a quoted-printable description is not printed' $lines
    'Calendar files: every event with its start, summary, description and location; folded, escaped, hex and base64 text read'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
