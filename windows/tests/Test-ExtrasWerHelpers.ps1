# Check of WerHelpers in CP-Extras.ps1: a Windows Error Reporting RuntimeExceptionHelperModules value whose name is a DLL outside
# Windows and Program Files is found and removed (the DLL goes to quarantine); helpers under Windows or Program Files stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasWerHelpers.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:ProgramFiles
$env:windir = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules'
try {
    Check ($Extras.Contains('WerHelpers')) 'WerHelpers is an extra finding'
    Add-Reg $k @{ 'C:\ProgramData\Example\werhelp.dll' = 0; 'C:\Windows\System32\example_wer.dll' = 0; 'C:\Program Files\ExampleCo\wer.dll' = 0 }
    Add-Reg ($k -replace '\\SOFTWARE\\', '\SOFTWARE\WOW6432Node\') @{ 'C:\Users\Public\x.dll' = 0 }
    $script:Trust['C:\ProgramData\Example\werhelp.dll'] = 'Unsigned'
    $f = Find-Extra WerHelpers
    Check ($f.Count -eq 2 -and ($f -match 'werhelp\.dll') -and ($f -match 'Public\\x\.dll')) "found: $($f -join ' / ')"
    Repair-Extra WerHelpers
    $left = @($script:Reg[(ConvertTo-RegName $k)].Keys | Sort-Object) -join ','
    Check ($left -eq 'C:\Program Files\ExampleCo\wer.dll,C:\Windows\System32\example_wer.dll') "left: $left"
    Check (Test-Did '^file C:\\ProgramData\\Example\\werhelp\.dll$') 'the DLL goes to quarantine'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $f = Find-Extra WerHelpers; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
} finally { $env:windir, $env:ProgramFiles = $oldEnv }
Complete-Test 'Error reporting helper modules: a DLL outside Windows and Program Files is found and removed, Windows'' own stay'
