# Check of Forensics-Report.ps1 on an invented applicationHost.config: a pool's failure command (orphanActionExe and its
# parameters, autoShutdownExe) is printed with the pool's rapid-fail protection, and the scripts it starts are followed file to
# file (by full path and by a name beside the script) and each one is printed; a script is printed once even when two call it.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ReportIisPool.ps1   (writes a few files under TEMP)
param([string]$Report = (Join-Path (Split-Path $PSScriptRoot) 'Forensics-Report.ps1'))
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'ReportParts.ps1') $Report
# an error that stops the test fails it (the report's SilentlyContinue would otherwise end it without a word)
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$root = Join-Path ([IO.Path]::GetTempPath()) "cp-pool-$PID"; [void][IO.Directory]::CreateDirectory($root)
try {
    $a = Join-Path $root 'first.bat'; $b = Join-Path $root 'second.cmd'; $c = Join-Path $root 'third.ps1'
    [IO.File]::WriteAllText($a, "@echo off`r`nrem the quick brown fox`r`ncall `"$b`"`r`n")
    [IO.File]::WriteAllText($b, "@echo off`r`npowershell -File third.ps1`r`ncall `"$a`"`r`n")
    [IO.File]::WriteAllText($c, "Write-Output 'jumps over the lazy dog'`r`n")
    $exe = Join-Path $root 'cmd.exe'; [IO.File]::WriteAllText($exe, 'x')
    $cfg = Join-Path $root 'applicationHost.config'
    [IO.File]::WriteAllText($cfg, @"
<configuration><system.applicationHost><applicationPools>
  <add name="Pool1"><failure rapidFailProtection="false" orphanWorkerProcess="true" orphanActionExe="$exe" orphanActionParams="/c &quot;$a&quot;" /></add>
  <add name="Pool2"><failure autoShutdownExe="$exe" autoShutdownParams="/c &quot;$c&quot;" /></add>
  <add name="Pool3" />
</applicationPools></system.applicationHost></configuration>
"@)
    Assert ($null -ne ${function:Show-IisPoolCommands}) 'no reader for the pools'' failure commands'
    $lines.Clear(); Show-IisPoolCommands $cfg
    Assert ($lines -match [regex]::Escape("application pool 'Pool1' : orphanAction command: $exe /c `"$a`"   (orphanWorkerProcess 'true', rapidFailProtection 'false')")) 'the failure command is not printed' $lines
    Assert ($lines -match [regex]::Escape("application pool 'Pool2' : autoShutdown command: $exe /c `"$c`"")) 'the shutdown command is not printed' $lines
    Assert ($lines -match [regex]::Escape("script $a (")) 'the first script is not printed' $lines
    Assert ($lines -match [regex]::Escape("script $b (")) 'the script the first one calls is not followed' $lines
    Assert ($lines -match [regex]::Escape("script $c (")) 'a script called by its name beside the caller is not followed' $lines
    Assert ($lines -match 'jumps over the lazy dog') 'the last script of the chain is not printed' $lines
    Assert (@($lines -match [regex]::Escape("script $a (")).Count -eq 1) 'a script that calls back is printed again' $lines
    Assert (-not ($lines -match 'Pool3')) 'a pool without a failure command is named' $lines
    'IIS pool failure commands and the scripts they start, file to file'
} finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
