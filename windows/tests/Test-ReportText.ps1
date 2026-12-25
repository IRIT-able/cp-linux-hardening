# Check of Read-Text in Forensics-Report.ps1: UTF-8 with and without a byte order mark, UTF-16 and ANSI files are read as written, and a
# file name or account in curly quotes is found whatever the question file's encoding.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportText.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-text-$PID"; [void][IO.Directory]::CreateDirectory("$root\d")
$ansi = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage)
$enc = [ordered]@{ 'UTF-8 without a mark' = (New-Object Text.UTF8Encoding $false); 'UTF-8 with a mark' = (New-Object Text.UTF8Encoding $true); 'UTF-16' = [Text.Encoding]::Unicode; 'ANSI' = $ansi }
$word = "Caf$([char]0xE9)-$([char]0x20AC)5"
try {
    [IO.File]::WriteAllText("$root\d\ledger.txt", 'x')
    $SearchRoots = @($root); $users = @('riley')
    $open = [char]0x201C; $close = [char]0x201D
    foreach ($k in $enc.Keys) {
        [IO.File]::WriteAllText("$root\note.txt", "$word`r`nsecond line", $enc[$k])
        $lines.Clear(); Show-File (Get-Item -LiteralPath "$root\note.txt")
        if ($word -eq $enc[$k].GetString($enc[$k].GetBytes($word))) { Assert ($lines -match [regex]::Escape($word)) "$k file garbled" $lines }
        $got = Invoke-Question "What is the owner of the file ${open}ledger.txt${close}?" $enc[$k]
        Assert ($got -match 'FILE .*ledger\.txt') "$k question: file in curly quotes not found" $got
        $got = Invoke-Question "Is the account ${open}riley${close} enabled?" $enc[$k]
        Assert ($got -match 'ACCOUNT riley') "$k question: account in curly quotes not found" $got
        $got = Invoke-Question "Who owns $([char]0x2018)ledger.txt$([char]0x2019)? It is riley$([char]0x2019)s file." $enc[$k]
        Assert ($got -match 'FILE .*ledger\.txt') "$k question: file in single curly quotes not found" $got
    }
    Assert ((ConvertTo-Text ([Text.Encoding]::Unicode.GetBytes('plain words'))) -eq 'plain words') 'UTF-16 without a mark not read'
    [IO.File]::WriteAllText("$root\empty.txt", ''); Assert (@(Read-Lines "$root\empty.txt").Count -eq 0) 'an empty file gave lines'
    Assert (@(Read-Lines "$root\note.txt").Count -eq 2) 'lines not split'
    'Text files: UTF-8 without a mark, UTF-16 and ANSI read as written; names in curly quotes found'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
