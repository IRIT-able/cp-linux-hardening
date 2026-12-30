# Check of the CredSSP delegation rules of Get-BadPolEntries 'Security' and Remove-BadPolEntries: a server list under
# CredentialsDelegation (AllowDefaultCredentials, AllowFreshCredentials, AllowSavedCredentials and the NTLM-only forms) with an
# entry that ends in /* loses that entry and its switch, in the file and in the registry; a list of explicit hosts stays; with
# config NoCredentialDelegation every list entry and switch goes.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolCredDelegation.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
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
function Found([byte[][]]$Entries) { Set-Pol $Entries; (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$(($_.Key -split '\\')[-1])\$($_.Name)" }) -join ' ' }
$Cfg.RemoteDesktop = 'leave'
$cd = 'Software\Policies\Microsoft\Windows\CredentialsDelegation'
# wildcard entries and their switches are found, an explicit host and its switch stay
$got = Found @((E $cd 'AllowFreshCredentials' 1), (S "$cd\AllowFreshCredentials" '1' 'TERMSRV/*'), (S "$cd\AllowFreshCredentials" '2' 'TERMSRV/srv1.example.com'),
    (E $cd 'AllowSavedCredentialsWhenNTLMOnly' 1), (S "$cd\AllowSavedCredentialsWhenNTLMOnly" '1' '*/*'), (E $cd 'AllowSavedCredentials' 1), (S "$cd\AllowSavedCredentials" '1' 'TERMSRV/srv1.example.com'))
Check ($got -eq 'CredentialsDelegation\AllowFreshCredentials AllowFreshCredentials\1 CredentialsDelegation\AllowSavedCredentialsWhenNTLMOnly AllowSavedCredentialsWhenNTLMOnly\1') "wildcard lists: $got"
$got = Found @((E $cd 'AllowDefaultCredentials' 1), (S "$cd\AllowDefaultCredentials" '1' 'WSMAN/*'))
Check ($got -eq 'CredentialsDelegation\AllowDefaultCredentials AllowDefaultCredentials\1') "default credentials to every machine: $got"
Check (-not (Found @((E $cd 'AllowFreshCredentials' 1), (S "$cd\AllowFreshCredentials" '1' 'TERMSRV/*.example.com')))) 'a list of hosts in one domain stays'
# NoCredentialDelegation: every list entry and switch
$Cfg.NoCredentialDelegation = $true
$got = Found @((E $cd 'AllowSavedCredentials' 1), (S "$cd\AllowSavedCredentials" '1' 'TERMSRV/srv1.example.com'))
Check ($got -eq 'CredentialsDelegation\AllowSavedCredentials AllowSavedCredentials\1') "README: no delegation: $got"
$Cfg.NoCredentialDelegation = $false
# out of the file and the registry
Set-Pol @((E $cd 'AllowFreshCredentials' 1), (S "$cd\AllowFreshCredentials" '1' 'TERMSRV/*'), (S "$cd\AllowFreshCredentials" '2' 'TERMSRV/srv1.example.com'), (E $cd 'AllowSavedCredentials' 1), (S "$cd\AllowSavedCredentials" '1' 'TERMSRV/srv1.example.com'))
Add-Reg "HKLM:\$cd" @{ AllowFreshCredentials = 1; AllowSavedCredentials = 1 }; Add-Reg "HKLM:\$cd\AllowFreshCredentials" @{ '1' = 'TERMSRV/*'; '2' = 'TERMSRV/srv1.example.com' }
Add-Reg "HKLM:\$cd\AllowSavedCredentials" @{ '1' = 'TERMSRV/srv1.example.com' }
Check (Remove-BadPolEntries 'Security' $pol) 'the file is changed'
$left = @(Read-PolFile $pol | ForEach-Object { "$(($_.Key -split '\\')[-1])\$($_.Name)" }) -join ','
Check ($left -eq 'AllowFreshCredentials\2,CredentialsDelegation\AllowSavedCredentials,AllowSavedCredentials\1') "policy file afterwards: $left"
Check ($null -eq (Get-Reg "HKLM:\$cd" 'AllowFreshCredentials') -and $null -eq (Get-Reg "HKLM:\$cd\AllowFreshCredentials" '1')) 'registry: the wildcard entry and its switch are gone'
Check ((Get-Reg "HKLM:\$cd\AllowFreshCredentials" '2') -eq 'TERMSRV/srv1.example.com' -and (Get-Reg "HKLM:\$cd" 'AllowSavedCredentials') -eq 1) 'registry: explicit hosts stay'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Registry.pol: CredSSP delegation lists with a wildcard server lose that entry and their switch; explicit hosts stay unless the README allows no delegation'
