# Check of Get-FilesUnder in Forensics-Report.ps1 and Full-Audit.ps1: files below folders given by wildcard paths are found
# (a plain "Get-ChildItem <wildcard path> -Recurse" finds none). Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-FilesUnder.ps1
param([string]$Dir = (Split-Path $PSScriptRoot))
$root = Join-Path ([IO.Path]::GetTempPath()) "fu-$PID"
$made = @('u1/Profiles/p1/Mail/Local Folders/Sent', 'u2/Profiles/p2/ImapMail/imap.example.com/INBOX',
          'u1/Documents/a/b/note.eml', 'u2/Desktop/x.rdp', 'u2/Desktop/d1/d2/d3/deep.rdp')
try {
    foreach ($f in $made) { $p = Join-Path $root $f; New-Item -ItemType Directory -Force (Split-Path $p) | Out-Null; Set-Content -LiteralPath $p 'x' }
    foreach ($file in 'Forensics-Report.ps1', 'Full-Audit.ps1') {
        $src = Get-Content -LiteralPath (Join-Path $Dir $file) -Raw
        $m = [regex]::Match($src, '(?ms)^function Get-FilesUnder\(.*?^\}\s*$')
        if (-not $m.Success) { throw "Get-FilesUnder not found in $file" }
        . ([scriptblock]::Create($m.Value))
        $mail = @(Get-FilesUnder (Join-Path $root '*/Profiles/*/Mail'), (Join-Path $root '*/Profiles/*/ImapMail') | ForEach-Object Name | Sort-Object)
        if (($mail -join ',') -ne 'INBOX,Sent') { throw "$file mail: got '$($mail -join ',')'" }
        $eml = @(Get-FilesUnder (Join-Path $root '*/Documents'), (Join-Path $root '*/Desktop') -Filter *.eml | ForEach-Object Name)
        if (($eml -join ',') -ne 'note.eml') { throw "$file eml: got '$($eml -join ',')'" }
        $rdp = @(Get-FilesUnder (Join-Path $root '*/Documents'), (Join-Path $root '*/Desktop') -Filter *.rdp -Depth 2 | ForEach-Object Name)
        if (($rdp -join ',') -ne 'x.rdp') { throw "$file rdp with depth 2: got '$($rdp -join ',')'" }
        if (@(Get-FilesUnder (Join-Path $root '*/NoSuchFolder')).Count) { throw "${file}: a missing folder gave files" }
    }
    'Get-FilesUnder: mbox files without extension, nested .eml and .rdp found below wildcard folders; -Depth respected'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
