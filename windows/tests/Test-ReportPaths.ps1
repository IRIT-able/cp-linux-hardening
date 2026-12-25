# Check of the files and folders a question names in Forensics-Report.ps1: a full path is opened with or without quotes, below C:\Windows
# too, with spaces in it and with more words after it; a folder with a space in its name has its files listed; apostrophes do not hide a name.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportPaths.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-paths-$PID"; [void][IO.Directory]::CreateDirectory("$root\Shared Files\in"); [void][IO.Directory]::CreateDirectory("$root\plain")
try {
    foreach ($f in 'Shared Files\in\price list.txt', 'plain\minutes.txt', "plain\Bob$([char]0x2019)s plan.txt") { [IO.File]::WriteAllText("$root\$f", 'x') }
    $SearchRoots = @($root); $win = $env:windir
    $sha1 = (Get-FileHash -LiteralPath "$win\System32\notepad.exe" -Algorithm SHA1).Hash
    $got = Invoke-Question "What is the SHA1 hash of the file $win\System32\notepad.exe?"
    Assert ($got -match $sha1) 'unquoted path below Windows: no hash' $got
    Assert (-not ($got -match 'no file named like')) 'a file that was opened is also reported as not found' $got
    $got = Invoke-Question "Give the MD5 hash of $win\System32\drivers\etc\hosts, please."
    Assert ($got -match 'FILE .*\\etc\\hosts$') 'path without an extension not opened' $got
    foreach ($t in "`"$root\Shared Files`" holds one file. What is it called?", "What is in $root\Shared Files on this computer?", "In $root\Shared Files (a share), which file is there?") {
        $got = Invoke-Question $t
        Assert ($got -match 'FILE .*\\price list\.txt') "files of a folder with a space not listed: $t" $got
        Assert (@($got -match 'FOLDER').Count -eq 1) "the folder is listed twice: $t" $got
    }
    $got = Invoke-Question "Compare $root\plain\minutes.txt with `"$root\Shared Files\in\price list.txt`" and `"no such.txt`"."
    Assert (@($got -cmatch 'FILE  ').Count -eq 2) 'two full paths on one line: not both opened once' $got
    Assert ($got -match "no file named like 'no such\.txt' found; C:\\Windows was not searched") 'a missing file is not reported with what was searched' $got
    $got = Invoke-Question "Who owns $root\elsewhere\minutes.txt now?"
    Assert ($got -match 'FILE .*plain\\minutes\.txt') 'a path that is gone: the same name elsewhere not shown' $got
    $got = Invoke-Question "Riley's minutes.txt isn't readable. Who owns it?"
    Assert ($got -match 'FILE .*minutes\.txt') 'a name between two apostrophes not found' $got
    $got = Invoke-Question "Who owns 'Bob's plan.txt'?"
    Assert ($got -match 'FILE .*plan\.txt') 'a name with an apostrophe not found' $got
    [IO.File]::WriteAllText("$root\plain\hkphoto.txt", 'x')
    $got = Invoke-Question 'Who owns "hkphoto.txt"?'
    Assert ($got -match 'FILE .*hkphoto\.txt') 'a name that starts with HK is taken for a registry key' $got
    $got = Invoke-Question "Which files match $root\plain\*.txt on this computer?"
    Assert ($got -match 'FOLDER .*plain  ' -and $got -match 'FILE .*minutes\.txt') 'a folder followed by a wildcard is not listed' $got
    Assert ((Get-ExistingPath 'C:\') -eq '') 'a bare drive taken for a path'
    'Question paths: full paths opened with and without quotes, spaces, C:\Windows and folders included'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
