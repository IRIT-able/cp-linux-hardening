# Check of the WinRM rules of Get-BadPolEntries 'Security' and Remove-BadPolEntries: the service's IPv4Filter or IPv6Filter of '*'
# goes (Windows' default is no policy), a TrustedHostsList that holds '*' or '*.*' (split at commas, semicolons or spaces) goes with
# TrustedHosts, and with config NoTrustedHosts any list goes; a narrower list stays without that setting.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolWinRmFilters.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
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
$ws = 'Software\Policies\Microsoft\Windows\WinRM\Service'; $wc = 'Software\Policies\Microsoft\Windows\WinRM\Client'
$got = Found @((S $ws 'IPv4Filter' '*'), (S $ws 'IPv6Filter' '*'), (E $ws 'AllowAutoConfig' 1))
Check ($got -eq 'Service\IPv4Filter Service\IPv6Filter') "listen filters for every address: $got"
Check (-not (Found @((S $ws 'IPv4Filter' '192.0.2.10-192.0.2.20'), (S $ws 'IPv6Filter' '2001:db8::1')))) 'address ranges stay'
$got = Found @((E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' 'srv1.example.com;*.*'))
Check ($got -eq 'Client\TrustedHosts Client\TrustedHostsList') "a list with *.*: $got"
Check (-not (Found @((E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' 'srv1.example.com')))) 'a narrower list stays'
$Cfg.NoTrustedHosts = $true
$got = Found @((E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' 'srv1.example.com'))
Check ($got -eq 'Client\TrustedHosts Client\TrustedHostsList') "README: no trusted host list: $got"
$Cfg.NoTrustedHosts = $false
# out of the file and the registry
Set-Pol @((S $ws 'IPv4Filter' '*'), (E $ws 'AllowAutoConfig' 1), (E $wc 'TrustedHosts' 1), (S $wc 'TrustedHostsList' 'srv1.example.com *'))
Add-Reg "HKLM:\$ws" @{ IPv4Filter = '*'; AllowAutoConfig = 1 }; Add-Reg "HKLM:\$wc" @{ TrustedHosts = 1; TrustedHostsList = 'srv1.example.com *' }
Check (Remove-BadPolEntries 'Security' $pol) 'the file is changed'
$left = @(Read-PolFile $pol | ForEach-Object { $_.Name }) -join ','
Check ($left -eq 'AllowAutoConfig') "policy file afterwards: $left"
Check ($null -eq (Get-Reg "HKLM:\$ws" 'IPv4Filter') -and (Get-Reg "HKLM:\$ws" 'AllowAutoConfig') -eq 1) 'registry: the listen filter gone, the rest stays'
Check ($null -eq (Get-Reg "HKLM:\$wc" 'TrustedHosts') -and $null -eq (Get-Reg "HKLM:\$wc" 'TrustedHostsList')) 'registry: trusted hosts gone'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Registry.pol: WinRM listening on every address and trusted host lists for every host (or any list, when the README says so) leave the file and the registry'
