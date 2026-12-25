# Check of the drive walk in Hunt.ps1: a folder named "..." or with a space at the end is opened and reported. Windows reads such a name as
# another folder (the one above it), which sent the walk round for ever.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HuntOddFolders.ps1   (writes a few files under TEMP)
param([string]$Hunt = (Join-Path (Split-Path $PSScriptRoot) 'Hunt.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
$text = [IO.File]::ReadAllText((Resolve-Path $Hunt))
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-walk-$PID"
$walk = $text.Substring($text.IndexOf('$all = New-Object')); $walk = $walk.Substring(0, $walk.IndexOf('Head "Scanned')).Replace("Push('C:\')", "Push('$($root.Replace("'", "''"))')")
$odd = [regex]::Match($text, '(?m)^\$dirsOdd \| .*$').Value
$code = 1
try {
    foreach ($d in 'a\...\sub\...', 'a\end ', 'a\plain') { [void][IO.Directory]::CreateDirectory("\\?\$root\$d"); [IO.File]::WriteAllText("\\?\$root\$d\in.txt", 'x') }
    $ps = [powershell]::Create().AddScript("`$skipDir = '^nothing`$'; `$out = @(); function W(`$t) { `$t }`n$walk`n`$all | ForEach-Object { `"`$(`$_.FullName)|`$(`$_.Length)`" }`n$odd")
    $run = $ps.BeginInvoke()
    if (-not $run.AsyncWaitHandle.WaitOne(30000)) { [void]$ps.BeginStop($null, $null); 'FAILED: the walk does not end (a folder named "...")' }
    else {
        $got = @($ps.EndInvoke($run) | ForEach-Object { "$_" })
        $miss = @(foreach ($w in "$root\a\...\sub\...\in.txt|1", "$root\a\end \in.txt|1", "$root\a\plain\in.txt|1") { if ($got -cnotcontains $w) { $w } })
        if ($miss) { "FAILED: not found: $($miss -join ', ') (got: $($got -join ' ; '))" }
        elseif (@($got -match '^  !! folder ').Count -ne 3) { "FAILED: the folder names are not reported (got: $($got -join ' ; '))" }
        else { $code = 0; 'Hunt: folders named "..." or with a space at the end opened and reported' }
    }
} finally { [IO.Directory]::Delete("\\?\$root", $true) }
[Environment]::Exit($code)
