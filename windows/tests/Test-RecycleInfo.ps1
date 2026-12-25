# Check of the Recycle Bin reader in Forensics-Report.ps1 and Hunt.ps1: a deleted file is listed with its old path, size, time and account,
# and a question that names it by its old name opens what is left of it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RecycleInfo.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'), [string]$Hunt = (Join-Path (Split-Path $PSScriptRoot) 'Hunt.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-bin-$PID"; $bin = "$root\`$Recycle.Bin\S-1-5-18"; [void][IO.Directory]::CreateDirectory($bin)
$when = [datetime]'2026-01-05 14:30:00'
function New-Record($File, $Path, $Version) {
    $b = [BitConverter]::GetBytes([long]$Version) + [BitConverter]::GetBytes([long]12) + [BitConverter]::GetBytes($when.ToFileTime())
    $p = [Text.Encoding]::Unicode.GetBytes("$Path`0")
    $b += if ($Version -eq 2) { [BitConverter]::GetBytes([int]($Path.Length + 1)) + $p } else { $p + (New-Object byte[] (520 - $p.Length)) }
    [IO.File]::WriteAllBytes("$bin\$File", [byte[]]$b)
}
try {
    New-Record '$IA1B2C3.txt' 'C:\Users\riley\Documents\shelf plan.txt' 2; [IO.File]::WriteAllText("$bin\`$RA1B2C3.txt", 'row 4 shelf 2')
    New-Record '$ID4E5F6.log' 'C:\Work\old.log' 1
    [IO.File]::WriteAllText("$bin\`$IBROKEN.txt", 'x'); [IO.File]::WriteAllText("$bin\`$RZZZZZZ.txt", 'no record')
    $SearchRoots = @($root)
    $system = ([Security.Principal.SecurityIdentifier]'S-1-5-18').Translate([Security.Principal.NTAccount]).Value
    $got = Invoke-Question 'Which user deleted "shelf plan.txt" and when?'
    Assert ($got -match "DELETED C:\\Users\\riley\\Documents\\shelf plan\.txt \(12 bytes\) deleted $([regex]::Escape("$when")) by $([regex]::Escape($system))") 'the deleted file is not shown with its old path, time and account' $got
    Assert ($got -match 'row 4 shelf 2') 'what is left of the deleted file is not opened' $got
    Assert (-not ($got -match 'no file named like')) 'the deleted file is reported as not found' $got
    $got = Invoke-Question 'Who deleted old.log?'
    Assert ($got -match 'DELETED C:\\Work\\old\.log .*\(gone\)') 'an old-style record is not read' $got
    Assert (@(Get-DeletedFiles).Count -eq 2) 'a broken record is listed' (Get-DeletedFiles)
    # Hunt.ps1: its Recycle Bin part, on the same folder.
    $text = [IO.File]::ReadAllText((Resolve-Path $Hunt)); $at = $text.IndexOf('# Same as Read-RecycleInfo'); if ($at -lt 0) { $at = $text.IndexOf("Head 'RECYCLE BIN") }
    $part = $text.Substring($at); $part = $part.Substring(0, $part.IndexOf("Head 'STORE (AppX)")).Replace('C:\$Recycle.Bin', "$root\`$Recycle.Bin")
    function Head { }
    $lines.Clear(); . ([scriptblock]::Create($part))
    Assert ($lines -match 'C:\\Users\\riley\\Documents\\shelf plan\.txt .*deleted .* by .*kept as .*\$RA1B2C3\.txt') 'Hunt: the old path is not shown' $lines
    Assert ($lines.Count -eq 4) 'Hunt: each deleted file once, and what has no readable record by its own name' $lines
    'Recycle Bin: deleted files listed and found by their old path, with time and account'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
