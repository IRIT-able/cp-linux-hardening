# Check of ChromeSettings in CP-Extras.ps1 with the config's ChromeSupervised: the policies a web filter or a supervised group needs
# (no private window, no guest profile, no DNS over HTTPS, SafeSearch forced) are reported when missing or different and written by
# the fix, a second look finds nothing, and without ChromeSupervised none of them is reported or written.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasChromeSupervised.ps1   (no admin rights; the registry exists only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { Add-Reg $Path @{ $Name = $Value }; $script:Did.Add("reg $Name=$Value ($Type)") }
function Get-Process { }; function Start-Sleep { }
$ch = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
try {
    Reset-Test; Add-Reg $ch @{ IncognitoModeAvailability = 0; ForceGoogleSafeSearch = 1 }
    Check (@(Find-Extra ChromeSettings).Count -eq 0) 'supervised policies reported without ChromeSupervised'
    $Cfg.ChromeSupervised = $true
    $f = @(Find-Extra ChromeSettings)
    Check ($f.Count -eq 3 -and ($f -match 'IncognitoModeAvailability is 0') -and ($f -match 'BrowserGuestModeEnabled is \(not set\)') -and ($f -match 'DnsOverHttpsMode') -and -not ($f -match 'ForceGoogleSafeSearch')) "what is found: $($f -join ' / ')"
    Repair-Extra ChromeSettings
    Check ((Get-Reg $ch IncognitoModeAvailability) -eq 1 -and (Get-Reg $ch BrowserGuestModeEnabled) -eq 0 -and (Get-Reg $ch DnsOverHttpsMode) -eq 'off' -and (Get-Reg $ch ForceGoogleSafeSearch) -eq 1) 'the policies were not written'
    Check (Test-Did '^reg DnsOverHttpsMode=off \(String\)$') 'DnsOverHttpsMode is not written as text'
    Check ((Get-Reg $ch PasswordManagerEnabled) -eq 0) 'the other Chrome policies are no longer written'
    Check (@(Find-Extra ChromeSettings).Count -eq 0) "a second look still finds: $(@(Find-Extra ChromeSettings) -join ' / ')"
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
} finally { $Cfg.ChromeSupervised = $false }
Complete-Test 'Chrome supervised: private windows, guest profile and DNS over HTTPS off, SafeSearch forced when the config asks'
