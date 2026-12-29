# Check of the DNS suffix search list set by Group Policy (Software\Policies\Microsoft\Windows NT\DNSClient SearchList): the toolkit's
# Registry.pol rules find it, Remove-BadPolEntries takes it out of the file and the registry; with suffixes the README names only
# those stay in the registry. AppendToMultiLabelName = 1 is found with safe value 0.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolDnsSearchList.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-BadPolEntries', 'Remove-BadPolEntries') { . ([scriptblock]::Create($s.Extent.Text)) } }
function Copy-Item { [CmdletBinding()] param($LiteralPath, [Parameter(Position = 0)]$Path, [Parameter(Position = 1)]$Destination, [switch]$Force) }
function Remove-LaunchTarget($c) { }
function Test-KeptCommand { $false }
$script:Readme = ''
function Test-ReadmeNamesItem([string]$What, [string[]]$Name, [string]$Cmd) { [bool]($script:Readme -and @($Name | Where-Object { $_ -and $script:Readme -match "(?<![\w.-])$([regex]::Escape($_))(?![\w-])" }).Count) }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$dk = 'Software\Policies\Microsoft\Windows NT\DNSClient'
[void][IO.Directory]::CreateDirectory($Tmp); $pol = Join-Path $Tmp 'Registry.pol'
function Set-Pol([byte[][]]$Entries) { $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0); foreach ($e in $Entries) { $b += $e }; [IO.File]::WriteAllBytes($pol, $b) }
$Cfg.RemoteDesktop = 'leave'
# found, with the safe value
Set-Pol @((S $dk 'SearchList' 'corp.example,attacker.example'), (E $dk 'AppendToMultiLabelName' 1))
$got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ' '
Check ($got -eq 'SearchList= AppendToMultiLabelName=0') "nothing named: $got"
$script:Readme = 'Short names are looked up in corp.example, the ExampleCo domain.'
$got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ' '
Check ($got -eq 'SearchList=corp.example AppendToMultiLabelName=0') "the README names one suffix: $got"
Set-Pol @(, (S $dk 'SearchList' 'corp.example')); $got = @(Get-BadPolEntries 'Security' $pol); Check (-not $got) 'every suffix named: the list stays'
# removed from the file and the registry
$script:Readme = ''
Set-Pol @((S $dk 'SearchList' 'attacker.example'), (E $dk 'EnableMulticast' 0)); Add-Reg "HKLM:\$dk" @{ SearchList = 'attacker.example'; EnableMulticast = 0 }
Check (Remove-BadPolEntries 'Security' $pol) 'the file is changed'
$left = @(Read-PolFile $pol | ForEach-Object { $_.Name }) -join ','
Check ($left -eq 'EnableMulticast') "policy file afterwards: $left"
Check ($null -eq (Get-Reg "HKLM:\$dk" 'SearchList') -and (Get-Reg "HKLM:\$dk" 'EnableMulticast') -eq 0) "registry: the search list goes: $(Get-Reg "HKLM:\$dk" 'SearchList')"
# the README names one of two: only it stays in the registry
$script:Readme = 'Short names are looked up in corp.example, the ExampleCo domain.'
Set-Pol @(, (S $dk 'SearchList' 'corp.example,attacker.example')); Add-Reg "HKLM:\$dk" @{ SearchList = 'corp.example,attacker.example' }
[void](Remove-BadPolEntries 'Security' $pol)
Check ((Get-Reg "HKLM:\$dk" 'SearchList') -eq 'corp.example') "registry with a named suffix: $(Get-Reg "HKLM:\$dk" 'SearchList')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
$script:Readme = ''
Complete-Test 'DNS search list: a policy search list leaves Registry.pol and the registry, only suffixes the README names stay; AppendToMultiLabelName off'
