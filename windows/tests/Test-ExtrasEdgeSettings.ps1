# Check of EdgeSettings in CP-Extras.ps1: Microsoft Edge policy values that weaken Edge (SmartScreen or its unwanted-app check off,
# prompts past SmartScreen allowed while SmartScreen is off, site isolation off, private network requests from public sites,
# clicking past certificate errors, mixed content allowed) are found in the machine policy (64- and 32-bit view) and each loaded
# user's policy, and the fix takes each back to no policy. Values a README may want (a home page, no saved passwords, pop-ups
# blocked) and safe values stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasEdgeSettings.ps1   (no admin rights; the registry exists only in memory)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
function Set-ExtraPolFile($Key, $Name, $Safe) { $script:Did.Add("pol $Name") }
$m = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'; $w = 'HKLM:\SOFTWARE\WOW6432Node\Policies\Microsoft\Edge'; $u = "$Hku\Software\Policies\Microsoft\Edge"
Check ($Extras.Contains('EdgeSettings')) 'EdgeSettings is a finding'
Reset-Test
Add-Reg $m @{ SmartScreenEnabled = 0; PreventSmartScreenPromptOverride = 0; SitePerProcess = 0; HomepageLocation = 'https://intranet.example.com'; PasswordManagerEnabled = 0; DefaultPopupsSetting = 2 }
Add-Reg $w @{ SmartScreenPuaEnabled = 0; InsecurePrivateNetworkRequestsAllowed = 1; TyposquattingCheckerEnabled = 0 }
Add-Reg $u @{ SSLErrorOverrideAllowed = 1; DefaultInsecureContentSetting = 3 }
$f = @(Find-Extra EdgeSettings)
Check ($f.Count -eq 8) "eight found: $($f -join ' / ')"
foreach ($n in 'SmartScreenEnabled', 'PreventSmartScreenPromptOverride', 'SitePerProcess', 'SmartScreenPuaEnabled', 'InsecurePrivateNetworkRequestsAllowed', 'TyposquattingCheckerEnabled', 'SSLErrorOverrideAllowed', 'DefaultInsecureContentSetting') {
    Check (@($f -match "\b$n = ").Count -eq 1) "found: $n" }
Check (-not ($f -match 'Homepage|PasswordManager|DefaultPopups')) "README-type values are not findings: $($f -join ' / ')"
Repair-Extra EdgeSettings
foreach ($x in @(@($m, 'SmartScreenEnabled'), @($m, 'PreventSmartScreenPromptOverride'), @($m, 'SitePerProcess'), @($w, 'SmartScreenPuaEnabled'), @($w, 'InsecurePrivateNetworkRequestsAllowed'), @($w, 'TyposquattingCheckerEnabled'), @($u, 'SSLErrorOverrideAllowed'), @($u, 'DefaultInsecureContentSetting'))) {
    Check ($null -eq (Get-Reg $x[0] $x[1])) "back to no policy: $($x[1])" }
Check ((Get-Reg $m HomepageLocation) -eq 'https://intranet.example.com' -and (Get-Reg $m PasswordManagerEnabled) -eq 0 -and (Get-Reg $m DefaultPopupsSetting) -eq 2) 'home page, password manager and pop-up values stay'
Check (Test-Did '^pol SmartScreenEnabled$') "the local policy file entry goes too: $($script:Did -join ' | ')"
Check (@(Find-Extra EdgeSettings).Count -eq 0) "a second look still finds: $(@(Find-Extra EdgeSettings) -join ' / ')"
# safe or default values are no findings; the prompt override of 0 is none while SmartScreen is on
Reset-Test
Add-Reg $m @{ SmartScreenEnabled = 1; PreventSmartScreenPromptOverride = 0; SmartScreenPuaEnabled = 1; SitePerProcess = 1; InsecurePrivateNetworkRequestsAllowed = 0; TyposquattingCheckerEnabled = 1; SSLErrorOverrideAllowed = 0; DefaultInsecureContentSetting = 2 }
Check (@(Find-Extra EdgeSettings).Count -eq 0) "safe values found: $(@(Find-Extra EdgeSettings) -join ' / ')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Edge policy values that weaken Edge go back to no policy (machine, 32-bit view and each user); README-type values stay'
