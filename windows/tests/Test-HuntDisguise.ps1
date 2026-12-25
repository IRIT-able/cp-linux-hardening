# Check of the DISGUISED part of Hunt.ps1: a program or archive named .dat, .bin, .tmp or .config is reported outside the folders where
# that is normal, only as possible in AppData, and not in Windows' and programs' own folders; files that are what they say are left out.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-HuntDisguise.ps1   (writes a few files under TEMP)
param([Alias('Report')][string]$Hunt = (Join-Path (Split-Path $PSScriptRoot) 'Hunt.ps1'))
if ($env:OS -ne 'Windows_NT') { 'skipped: needs Windows'; return }
$text = [IO.File]::ReadAllText((Resolve-Path $Hunt))
$part = { param($from, $to) $t = $text.Substring($text.IndexOf($from)); $t.Substring(0, $t.IndexOf($to)) }
$lines = New-Object Collections.Generic.List[string]
function W($t) { $lines.Add("$t") }
function Head { }
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-hunt-$PID"; [void][IO.Directory]::CreateDirectory("$root\AppData")
try {
    . ([scriptblock]::Create((& $part 'function Kind($f)' '$media = ')))
    $mz = [byte[]](0x4D, 0x5A) + (New-Object byte[] 200); $pk = [byte[]](0x50, 0x4B, 3, 4) + (New-Object byte[] 200)
    foreach ($n in 'update.dat', 'cache.bin', 'notes.txt', 'real.exe') { [IO.File]::WriteAllBytes("$root\AppData\$n", $mz) }
    foreach ($n in 'store.dat', 'real.zip', 'book.odp') { [IO.File]::WriteAllBytes("$root\AppData\$n", $pk) }
    $all = @(Get-ChildItem "$root\AppData" -File); $From = Get-Date
    $at = if ($text.Contains('function Test-Disguise')) { 'function Test-Disguise' } else { "Head 'DISGUISED" }
    . ([scriptblock]::Create((& $part $at "Head 'GAMES and TOOLS")))
    foreach ($w in '\?\? .*update\.dat  is really \[exe\]', '\?\? .*cache\.bin  is really \[exe\]', '\?\? .*store\.dat  is really \[zip\]', '!! .*notes\.txt  is really \[exe\]') {
        if (-not ($lines -match $w)) { throw "not reported: $w (got: $($lines -join ' | '))" } }
    if ($lines.Count -ne 4) { throw "ordinary files reported: $($lines -join ' | ')" }
    $mark = { param($path, $k) Test-Disguise ([pscustomobject]@{ FullName = $path; Name = $path.Split('\')[-1] }) $k }
    foreach ($c in @('C:\Users\Public\update.dat', 'exe', '!!'), @('C:\ProgramData\store.dat', 'zip', '!!'), @('C:\ProgramData\Example\a.config', 'exe', '!!'), @('C:\Users\riley\Pictures\a.db', 'png', '!!'),
                    @('C:\Windows\Temp\x.tmp', 'exe', '??'), @('C:\Program Files\Example\core.dat', 'exe', ''), @('C:\Program Files (x86)\Example\res.pak', 'zip', ''),
                    @('C:\Windows\Help\a.bin', 'zip', ''), @('C:\ProgramData\Microsoft\Example\a.dat', 'exe', ''), @('C:\Program Files\Example\a.txt', 'exe', '!!'), @('C:\CyberPatriot\a.dat', 'exe', ''), @('C:\Windows.old\WINDOWS\a.bin', 'exe', ''), @('C:\Users\Public\a.webp', 'png', '')) {
        $got = & $mark $c[0] $c[1]; if ("$got" -ne $c[2]) { throw "$($c[0]) as $($c[1]): want '$($c[2])', got '$got'" }
    }
    'Disguised files: programs and archives named .dat, .bin or .tmp reported outside the folders where that is normal'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
