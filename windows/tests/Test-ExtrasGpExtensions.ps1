# Check of the GpExtensions and TelemetryCommand findings of CP-Extras.ps1: a Group Policy client extension whose DllName lies outside
# Windows and Program Files, and a TelemetryController entry whose Command runs something outside Windows, are found; Windows' own
# (System32, a bare DLL name, a Microsoft-signed CompatTelRunner) are not. The fix saves the key first, quarantines the file and removes the key; a key
# that could not be saved stays.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasGpExtensions.ps1   (no admin rights, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:SystemRoot, $env:ProgramFiles; $env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'; $env:ProgramFiles = 'C:\Program Files'
$script:SaveOk = $true
function Export-ExtraRegKey([string]$Key) { $script:Did.Add("export $Key"); $script:SaveOk }
$gp = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions'
$tc = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController'
function Set-Stock {
    Reset-Test
    Add-Reg "$gp\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}" @{ '(default)' = 'Security'; DllName = 'scecli.dll' }
    Add-Reg "$gp\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}" @{ '(default)' = 'Registry'; DllName = '%SystemRoot%\System32\userenv.dll' }
    Add-Reg "$gp\{B087BE9D-ED37-454F-AF9C-04291E351182}" @{ '(default)' = 'Group Policy Registry'; DllName = 'C:\Program Files\ExampleApp\gpext.dll' }
    Add-Reg "$tc\Appraiser" @{ Command = '%windir%\system32\rundll32.exe appraiser.dll,DoScheduledTelemetryRun' }
    Add-Reg "$tc\Census" @{ Command = '%windir%\system32\CompatTelRunner.exe -m:census.dll' }
    foreach ($f in 'C:\Windows\system32\rundll32.exe', 'C:\Windows\system32\CompatTelRunner.exe', 'C:\Windows\System32\cmd.exe') { $script:Trust[$f] = 'Microsoft' }
}
try {
    Set-Stock
    foreach ($n in 'GpExtensions', 'TelemetryCommand') { $f = Find-Extra $n; Check (-not $f) "$n finds nothing on an untouched Windows: $($f -join ' / ')" }
    Add-Reg "$gp\{11111111-2222-3333-4444-555555555555}" @{ '(default)' = 'Example'; DllName = 'C:\ProgramData\ExampleCo\gpx.dll' }
    Add-Reg "$tc\Updater" @{ Command = 'C:\Windows\System32\cmd.exe /c C:\Users\Public\up.cmd' }
    $script:Trust['C:\ProgramData\ExampleCo\gpx.dll'] = 'Unsigned'; $script:Trust['C:\Users\Public\up.cmd'] = 'Unsigned'
    $f = @(Find-Extra 'GpExtensions'); Check ($f.Count -eq 1 -and $f[0] -match 'gpx\.dll') "GpExtensions: the extension outside Windows is not found: $($f -join ' / ')"
    $f = @(Find-Extra 'TelemetryCommand'); Check ($f.Count -eq 1 -and $f[0] -match 'up\.cmd') "TelemetryCommand: the command outside Windows is not found: $($f -join ' / ')"
    $script:SaveOk = $false; Repair-Extra 'GpExtensions'
    Check ((Test-Reg "$gp\{11111111-2222-3333-4444-555555555555}") -and -not (Test-Did '^file ')) 'GpExtensions: removed although the key could not be saved'
    $script:SaveOk = $true; Repair-Extra 'GpExtensions'
    Check ((Test-Did "^export .*11111111") -and (Test-Did '^file C:\\ProgramData\\ExampleCo\\gpx\.dll$') -and -not (Test-Reg "$gp\{11111111-2222-3333-4444-555555555555}")) 'GpExtensions: not saved, quarantined and removed'
    Check ((Test-Reg "$gp\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}") -and (Test-Reg "$gp\{B087BE9D-ED37-454F-AF9C-04291E351182}")) 'GpExtensions: a stock extension was removed'
    Repair-Extra 'TelemetryCommand'
    Check ((Test-Did '^export .*Updater') -and (Test-Did '^file C:\\Users\\Public\\up\.cmd$') -and -not (Test-Reg "$tc\Updater") -and (Test-Reg "$tc\Census")) 'TelemetryCommand: not saved, quarantined and removed, or a stock entry went'
    # an extension or entry the README names (the toolkit's Test-ReadmeNamesItem, a stand-in here) is marked and stays
    function Test-ReadmeNamesItem($What, $Name, $Cmd) { "$Name $Cmd" -match 'ExampleSync' }
    Add-Reg "$gp\{66666666-2222-3333-4444-555555555555}" @{ '(default)' = 'ExampleSync'; DllName = 'C:\ProgramData\ExampleCo\sync.dll' }
    Add-Reg "$tc\ExampleSync" @{ Command = 'C:\ExampleCo\ExampleSync.exe' }
    $f = @(Find-Extra 'GpExtensions'); Check ($f.Count -eq 1 -and $f[0] -match 'sync\.dll.*\[the README names it: kept\]') "GpExtensions: the README's extension is not marked kept: $($f -join ' / ')"
    $f = @(Find-Extra 'TelemetryCommand'); Check ($f.Count -eq 1 -and $f[0] -match '\[the README names it: kept\]') "TelemetryCommand: the README's entry is not marked kept: $($f -join ' / ')"
    Repair-Extra 'GpExtensions'; Repair-Extra 'TelemetryCommand'
    Check ((Test-Reg "$gp\{66666666-2222-3333-4444-555555555555}") -and (Test-Reg "$tc\ExampleSync")) 'an extension or entry the README names was removed'
    Remove-Item Function:\Test-ReadmeNamesItem
} catch { $script:FailedChecks++; Write-Host "FAILED: $_" } finally { $env:windir, $env:SystemRoot, $env:ProgramFiles = $oldEnv }
Complete-Test 'GpExtensions and TelemetryCommand: entries outside Windows are found, saved and removed; Windows'' own stay'
