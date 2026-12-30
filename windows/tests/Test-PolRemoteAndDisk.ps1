# Check of more Registry.pol security rules (Get-BadPolEntries 'Security', Remove-BadPolEntries): WinRM CredSSP, the old
# compatibility listener, TrustedHosts with '*', a firewall that ignores the computer's own rules, an event log file outside
# Windows' log folder and weak BitLocker values are found; Remove-BadPolEntries takes them out of the file and gives the
# registry the safe value, or removes the value where there is none.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolRemoteAndDisk.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-BadPolEntries', 'Remove-BadPolEntries') { . ([scriptblock]::Create($s.Extent.Text)) } }
function Copy-Item { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$Path, [Parameter(Position = 1)]$Destination, [switch]$Force) }
function Remove-LaunchTarget($c) { }
function Test-KeptCommand { $false }
function Test-ReadmeNamesItem { $false }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
[void][IO.Directory]::CreateDirectory($Tmp); $pol = Join-Path $Tmp 'Registry.pol'
function Set-Pol([byte[][]]$Entries) { $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0); foreach ($e in $Entries) { $b += $e }; [IO.File]::WriteAllBytes($pol, $b) }
function Found([byte[][]]$Entries) { Set-Pol $Entries; (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ' ' }
$Cfg.RemoteDesktop = 'leave'
$ws = 'Software\Policies\Microsoft\Windows\WinRM\Service'; $wc = 'Software\Policies\Microsoft\Windows\WinRM\Client'
$fw = 'Software\Policies\Microsoft\WindowsFirewall\PrivateProfile'; $ev = 'Software\Policies\Microsoft\Windows\EventLog\System'; $fve = 'Software\Policies\Microsoft\FVE'
# found, each with its safe value (or none)
$got = Found @((E $ws 'AllowCredSSP' 1), (E $ws 'HttpCompatibilityListener' 1), (E $wc 'AllowCredSSP' 1))
Check ($got -eq 'AllowCredSSP=0 HttpCompatibilityListener=0 AllowCredSSP=0') "WinRM: $got"
Check (-not (Found @((E $ws 'AllowCredSSP' 0), (E $ws 'HttpCompatibilityListener' 0), (E $ws 'HttpsCompatibilityListener' 1)))) 'WinRM values that are off stay'
$got = Found @((E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' 'srv1.example.test, *'))
Check ($got -eq 'TrustedHosts= TrustedHostsList=') "TrustedHosts with '*': $got"
Check (-not (Found @((E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' '*.example.test')))) 'a narrower trusted host list stays'
Check ((Found @(, (E $fw 'AllowLocalPolicyMerge' 0))) -eq 'AllowLocalPolicyMerge=1') 'firewall without the local rules'
Check (-not (Found @(, (E $fw 'AllowLocalPolicyMerge' 1)))) 'firewall with the local rules stays'
Check ((Found @(, (S $ev 'File' 'C:\Data\Example\sys.evtx'))) -eq 'File=') 'event log file outside the log folder'
Check ((Found @(, (S $ev 'File' '%SystemRoot%\System32\winevt\Logs\..\..\Temp\sys.evtx'))) -eq 'File=') 'event log file that climbs out of the log folder'
Check (-not (Found @(, (S $ev 'File' '%SystemRoot%\System32\winevt\Logs\System.evtx')))) 'event log file in the log folder stays'
$got = Found @((E $fve 'OSAllowSecureBootForIntegrity' 0), (E $fve 'EncryptionMethodWithXtsOs' 3), (E $fve 'MinimumPIN' 4))
Check ($got -eq 'OSAllowSecureBootForIntegrity=1 EncryptionMethodWithXtsOs=6 MinimumPIN=6') "BitLocker: $got"
Check ((Found @(, (E $fve 'EncryptionMethodWithXtsOs' 4))) -eq 'EncryptionMethodWithXtsOs=7') 'BitLocker AES-CBC 256'
Check (-not (Found @((E $fve 'OSAllowSecureBootForIntegrity' 1), (E $fve 'EncryptionMethodWithXtsOs' 7), (E $fve 'MinimumPIN' 8)))) 'safe BitLocker values stay'
# out of the file and the registry
Set-Pol @((E $ws 'AllowCredSSP' 1), (E $ws 'AllowAutoConfig' 1), (E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' '*'), (S $ev 'File' 'C:\Data\Example\sys.evtx'), (E $fve 'MinimumPIN' 4), (E $fw 'AllowLocalPolicyMerge' 0))
Add-Reg "HKLM:\$ws" @{ AllowCredSSP = 1; AllowAutoConfig = 1 }; Add-Reg "HKLM:\$wc" @{ TrustedHosts = 1; TrustedHostsList = '*' }
Add-Reg "HKLM:\$ev" @{ File = 'C:\Data\Example\sys.evtx' }; Add-Reg "HKLM:\$fve" @{ MinimumPIN = 4 }; Add-Reg "HKLM:\$fw" @{ AllowLocalPolicyMerge = 0 }
Check (Remove-BadPolEntries 'Security' $pol) 'the file is changed'
$left = @(Read-PolFile $pol | ForEach-Object { $_.Name }) -join ','
Check ($left -eq 'AllowAutoConfig') "policy file afterwards: $left"
Check ((Get-Reg "HKLM:\$ws" 'AllowCredSSP') -eq 0 -and (Get-Reg "HKLM:\$ws" 'AllowAutoConfig') -eq 1) 'registry: CredSSP off, the rest stays'
Check ($null -eq (Get-Reg "HKLM:\$wc" 'TrustedHosts') -and $null -eq (Get-Reg "HKLM:\$wc" 'TrustedHostsList')) 'registry: trusted hosts gone'
Check ($null -eq (Get-Reg "HKLM:\$ev" 'File')) 'registry: the log file value gone'
Check ((Get-Reg "HKLM:\$fve" 'MinimumPIN') -eq 6 -and (Get-Reg "HKLM:\$fw" 'AllowLocalPolicyMerge') -eq 1) 'registry: PIN length 6, local rules merged'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Registry.pol: WinRM CredSSP, compatibility listener and trusted hosts *, firewall without local rules, event log files elsewhere and weak BitLocker values leave the file and the registry'
