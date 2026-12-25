# Check of Get-AllFiles in Forensics-Report.ps1: a top folder with '&' in its name, names outside the console's code page and hidden
# files are listed under their real names; Windows' folder and the skipped caches are not; a link below a folder is not followed. A folder named "..." or with a space at the end is opened (it once sent the walk round for ever).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportFileIndex.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
. "$PSScriptRoot\lib\ReportParts.ps1" $Report
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-index-$PID"
$curly = "Bob$([char]0x2019)s.txt"; $polish = "$([char]0x142)oad.txt"
try {
    foreach ($f in 'R&D\plan.txt', 'R&D\deep\er\note.txt', "Plain\$curly", "Plain\$polish", 'Plain\hidden.txt', 'Windows\no.txt', 'Users\a\AppData\Local\Packages\p\no.txt', 'top.txt') {
        $p = Join-Path $root $f; [void][IO.Directory]::CreateDirectory((Split-Path $p)); [IO.File]::WriteAllText($p, 'x')
    }
    (Get-Item -LiteralPath "$root\Plain\hidden.txt").Attributes = 'Hidden'
    New-Item -ItemType Junction -Path "$root\Plain\loop" -Value "$root\Plain" | Out-Null
    foreach ($d in '...', 'end ') { [void][IO.Directory]::CreateDirectory("\\?\$root\Plain\$d"); [IO.File]::WriteAllText("\\?\$root\Plain\$d\in.txt", 'x') }
    # in a runspace of its own, so that a walk without end fails the test instead of stopping it
    $ps = [powershell]::Create().AddScript({ param($lib, $rep, $root) . $lib $rep; $SearchRoots = @($root); Get-AllFiles }).AddArgument("$PSScriptRoot\lib\ReportParts.ps1").AddArgument((Resolve-Path $Report).Path).AddArgument($root)
    $run = $ps.BeginInvoke()
    if (-not $run.AsyncWaitHandle.WaitOne(30000)) { $ps.Stop(); Assert $false 'the walk does not end (a folder named "...")' }
    $script:AllFiles = @($ps.EndInvoke($run) | ForEach-Object { "$_" })
    $got = @(Get-AllFiles | ForEach-Object { $_.Substring($root.Length + 1) } | Sort-Object)
    $want = @('R&D\plan.txt', 'R&D\deep\er\note.txt', "Plain\$curly", "Plain\$polish", 'Plain\hidden.txt', 'Plain\...\in.txt', 'Plain\end \in.txt', 'top.txt' | Sort-Object)
    foreach ($w in $want) { Assert ($got -ccontains $w) "file not in the index: $w" $got }
    Assert ($got.Count -eq $want.Count) 'the index has files it should leave out' $got
    foreach ($p in Get-AllFiles) { Assert (Test-Path -LiteralPath $p) "listed under a name that does not exist: $p" }
    'File index: folders with &, names outside the code page and hidden files listed, folders named "..." opened; Windows, caches and links left out'
} finally { if (Test-Path "$root\Plain\loop") { [IO.Directory]::Delete("$root\Plain\loop") }; foreach ($d in '...', 'end ') { [IO.Directory]::Delete("\\?\$root\Plain\$d", $true) }; Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
