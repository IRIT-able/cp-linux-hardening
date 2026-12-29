# Check of the Group Policy scripts part of Forensics-Report.ps1 on an invented policy folder: a startup script in scripts.ini
# (UTF-16, as Windows writes it) is printed with its first lines, and so are the scripts it calls (call, powershell -File with
# %~dp0), each marked as started by the script above.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportGpScripts.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-gpscripts-$PID"
try {
    $sc = Join-Path (Join-Path $root 'Machine') 'Scripts'; $st = Join-Path $sc 'Startup'; [void][IO.Directory]::CreateDirectory($st)
    [IO.File]::WriteAllText((Join-Path $sc 'scripts.ini'), "`r`n[Startup]`r`n0CmdLine=first.cmd`r`n0Parameters=/q`r`n", [Text.Encoding]::Unicode)
    [IO.File]::WriteAllText((Join-Path $st 'first.cmd'), "@echo off`r`nrem first-script-line`r`ncall second.cmd`r`npowershell -NoProfile -File %~dp0third.ps1`r`n")
    [IO.File]::WriteAllText((Join-Path $st 'second.cmd'), "echo second-script-line`r`n")
    [IO.File]::WriteAllText((Join-Path $st 'third.ps1'), "Write-Output 'third-script-line'`r`n")
    $lines.Clear(); Show-GpScripts @([pscustomobject]@{ Dir = $sc; Scope = 'local policy Machine' })
    Assert ($lines -match '^  local policy Machine Startup \(scripts\.ini\): first\.cmd /q$') 'the scripts.ini entry is not shown' $lines
    Assert ($lines -match 'first-script-line') 'the first script is not printed' $lines
    foreach ($n in 'second', 'third') {
        Assert ($lines -match "script .*$n\.(cmd|ps1) \(\d+ bytes, started by the script above\)") "the called script $n is not named" $lines
        Assert ($lines -match "$n-script-line") "the called script $n is not printed" $lines }
    $lines.Clear(); Show-GpScripts @([pscustomobject]@{ Dir = (Join-Path $root 'User'); Scope = 'local policy User' })
    Assert ($lines -contains '  (none)') 'no scripts.ini: not said' $lines
    'Group Policy scripts: the entry, its script and the scripts that one calls are printed'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
