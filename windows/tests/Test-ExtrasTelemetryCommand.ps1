# Check of the TelemetryCommand finding of CP-Extras.ps1: a TelemetryController entry stays only when its program is a
# Microsoft-signed program directly in System32 (or SysWOW64) and every program or script its command names is one too. A program
# in Windows\Temp, Windows\Tasks or another Windows folder, an unsigned one in System32, one in ProgramData and a script that a
# shell in System32 runs are found, saved and removed; an entry the README names stays with a warning.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasTelemetryCommand.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:SystemRoot, $env:ProgramFiles; $env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
function Export-ExtraRegKey([string]$Key) { $script:Did.Add("export $Key"); $true }
$tc = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController'
try {
    Reset-Test
    foreach ($f in 'C:\Windows\system32\rundll32.exe', 'C:\Windows\system32\CompatTelRunner.exe', 'C:\Windows\System32\cmd.exe', 'C:\Windows\Tasks\ExampleTool.exe') { $script:Trust[$f] = 'Microsoft' }
    foreach ($f in 'C:\Windows\Temp\exampletel.exe', 'C:\ProgramData\ExampleCo\agent.exe', 'C:\Windows\System32\exampleapp.exe', 'C:\Users\Public\up.cmd', 'C:\ProgramData\ExampleCo\ExampleSync.exe') { $script:Trust[$f] = 'Unsigned' }
    Add-Reg "$tc\Appraiser" @{ Command = '%windir%\system32\rundll32.exe appraiser.dll,DoScheduledTelemetryRun' }
    Add-Reg "$tc\Census" @{ Command = '%windir%\system32\CompatTelRunner.exe -m:census.dll -f:CensusRun' }
    # Windows 11 writes only an entry point name for most of its entries
    Add-Reg "$tc\InvAgent" @{ Command = 'RunUpdate' }
    Add-Reg "$tc\AppInv" @{ Command = 'UpdateSoftwareInventoryW invsvc' }
    $f = @(Find-Extra 'TelemetryCommand'); Check (-not $f) "TelemetryCommand finds Windows' own entries: $($f -join ' / ')"
    Add-Reg "$tc\ExampleTemp" @{ Command = 'C:\Windows\Temp\exampletel.exe -q' }
    Add-Reg "$tc\ExampleTasks" @{ Command = '%windir%\Tasks\ExampleTool.exe' }
    Add-Reg "$tc\ExampleData" @{ Command = '"C:\ProgramData\ExampleCo\agent.exe" /run' }
    Add-Reg "$tc\ExampleSys" @{ Command = 'C:\Windows\System32\exampleapp.exe' }
    Add-Reg "$tc\ExampleShell" @{ Command = 'C:\Windows\System32\cmd.exe /c C:\Users\Public\up.cmd' }
    $f = @(Find-Extra 'TelemetryCommand')
    foreach ($n in 'ExampleTemp', 'ExampleTasks', 'ExampleData', 'ExampleSys', 'ExampleShell') { Check (@($f -match "^${n}:").Count -eq 1) "TelemetryCommand: entry $n is not found: $($f -join ' / ')" }
    Check ($f.Count -eq 5) "TelemetryCommand: not five findings: $($f -join ' / ')"
    Repair-Extra 'TelemetryCommand'
    foreach ($n in 'ExampleTemp', 'ExampleTasks', 'ExampleData', 'ExampleSys', 'ExampleShell') { Check ((Test-Did "^export .*\\$n$") -and -not (Test-Reg "$tc\$n")) "TelemetryCommand: entry $n was not saved and removed" }
    Check ((Test-Reg "$tc\Appraiser") -and (Test-Reg "$tc\Census") -and (Test-Reg "$tc\InvAgent") -and (Test-Reg "$tc\AppInv")) 'TelemetryCommand: a Windows entry was removed'
    foreach ($q in 'C:\\Windows\\Temp\\exampletel\.exe', 'C:\\ProgramData\\ExampleCo\\agent\.exe', 'C:\\Windows\\System32\\exampleapp\.exe', 'C:\\Users\\Public\\up\.cmd') { Check (Test-Did "^file $q$") "TelemetryCommand: $q not quarantined" }
    Check (-not (Test-Did '^file C:\\Windows\\(System32\\cmd|Tasks\\ExampleTool)\.exe$')) 'TelemetryCommand: a Microsoft-signed program was quarantined'
    # an entry the README names (the toolkit's Test-ReadmeNamesItem, a stand-in that warns like it) is marked and stays
    function Test-ReadmeNamesItem($What, $Name, $Cmd) { if ("$Name $Cmd" -match 'ExampleSync') { Warn "Kept $What ${Name}: the README names ExampleSync"; $true } else { $false } }
    Add-Reg "$tc\ExampleSync" @{ Command = 'C:\ProgramData\ExampleCo\ExampleSync.exe' }
    $f = @(Find-Extra 'TelemetryCommand'); Check ($f.Count -eq 1 -and $f[0] -match '^ExampleSync:.*\[the README names it: kept\]') "TelemetryCommand: the README's entry is not marked kept: $($f -join ' / ')"
    Repair-Extra 'TelemetryCommand'
    Check ((Test-Reg "$tc\ExampleSync") -and (Test-Did '^! Kept telemetry controller entry ExampleSync') -and -not (Test-Did '^file ')) "TelemetryCommand: the README's entry was removed, or kept without a warning"
    Remove-Item Function:\Test-ReadmeNamesItem
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" } finally { $env:windir, $env:SystemRoot, $env:ProgramFiles = $oldEnv }
Complete-Test 'TelemetryCommand: only Microsoft-signed programs in System32 stay; Temp, Tasks, ProgramData, unsigned and README-named entries handled'
