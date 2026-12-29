# Check of LsaPackages in CP-Extras.ps1 with the security support providers of SecurityProviders\SecurityProviders (one string,
# names apart by commas): a provider that is not a Microsoft-signed DLL in System32 is found, taken out of the string and its DLL
# quarantined; credssp.dll and a signed Microsoft provider stay, and so do the Lsa package lists.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasSecurityProviders.ps1   (no admin rights; stand-in registry, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
$oldEnv = $env:windir, $env:SystemRoot
$env:windir = 'C:\Windows'; $env:SystemRoot = 'C:\Windows'
function Get-AuthenticodeSignature { [CmdletBinding()] param($LiteralPath)
    if ($script:Trust["$LiteralPath"] -eq 'Microsoft') { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Windows, O=Microsoft Corporation, C=US' } } }
    else { [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } } }
$sp = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders'; $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
try {
    Add-Reg $lsa @{ 'Notification Packages' = [string[]]@('scecli'); 'Security Packages' = [string[]]@('kerberos', 'msv1_0') }
    Add-Reg $sp @{ SecurityProviders = 'credssp.dll, examplessp.dll, msexample.dll, C:\ProgramData\Example\ssp2.dll' }
    $script:Trust['C:\Windows\System32\credssp.dll'] = 'Microsoft'; $script:Trust['C:\Windows\System32\msexample.dll'] = 'Microsoft'
    $script:Trust['C:\Windows\System32\examplessp.dll'] = 'Unsigned'; $script:Trust['C:\ProgramData\Example\ssp2.dll'] = 'Unsigned'
    $f = Find-Extra LsaPackages
    Check ($f.Count -eq 2 -and ($f -match 'examplessp\.dll') -and ($f -match 'ssp2\.dll')) "found: $($f -join ' / ')"
    Repair-Extra LsaPackages
    $v = Get-Reg $sp 'SecurityProviders'
    Check ($v -eq 'credssp.dll, msexample.dll') "SecurityProviders afterwards: $v"
    Check ((Test-Did '^file C:\\Windows\\System32\\examplessp\.dll$') -and (Test-Did '^file C:\\ProgramData\\Example\\ssp2\.dll$')) "the provider DLLs are quarantined: $($script:Did -join ' | ')"
    Check (-not (Test-Did 'credssp|msexample')) 'Windows'' own providers stay where they are'
    Check ((@(Get-Reg $lsa 'Security Packages') -join ',') -eq 'kerberos,msv1_0') 'the Lsa package lists stay'
    Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
    $f = Find-Extra LsaPackages; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
} finally { $env:windir, $env:SystemRoot = $oldEnv }
Complete-Test 'Security providers: one that is not a Microsoft-signed DLL in System32 leaves SecurityProviders and is quarantined, credssp.dll stays'
