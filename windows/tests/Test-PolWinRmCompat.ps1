# Check of the WinRM compatibility listener values in Registry.pol (Get-BadPolEntries 'Security', Remove-BadPolEntries):
# EnableCompatibilityHttpListener and EnableCompatibilityHttpsListener switched on are found with no safe value (no policy is
# Windows' default); Remove-BadPolEntries takes them out of the file and out of the live policy key. Switched off they stay.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolWinRmCompat.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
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
[void][IO.Directory]::CreateDirectory($Tmp); $pol = Join-Path $Tmp 'Registry.pol'
function Set-Pol([byte[][]]$Entries) { $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0); foreach ($e in $Entries) { $b += $e }; [IO.File]::WriteAllBytes($pol, $b) }
function Found([byte[][]]$Entries) { Set-Pol $Entries; (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ' ' }
$Cfg.RemoteDesktop = 'leave'
$ws = 'Software\Policies\Microsoft\Windows\WinRM\Service'
$got = Found @((E $ws 'EnableCompatibilityHttpListener' 1), (E $ws 'EnableCompatibilityHttpsListener' 1))
Check ($got -eq 'EnableCompatibilityHttpListener= EnableCompatibilityHttpsListener=') "compatibility listeners on: $got"
Check (-not (Found @((E $ws 'EnableCompatibilityHttpListener' 0), (E $ws 'EnableCompatibilityHttpsListener' 0)))) 'compatibility listeners off stay'
Set-Pol @((E $ws 'EnableCompatibilityHttpListener' 1), (E $ws 'EnableCompatibilityHttpsListener' 1), (E $ws 'AllowAutoConfig' 1))
Add-Reg "HKLM:\$ws" @{ EnableCompatibilityHttpListener = 1; EnableCompatibilityHttpsListener = 1; AllowAutoConfig = 1 }
Check (Remove-BadPolEntries 'Security' $pol) 'the file is changed'
$left = @(Read-PolFile $pol | ForEach-Object { $_.Name }) -join ','
Check ($left -eq 'AllowAutoConfig') "policy file afterwards: $left"
Check ($null -eq (Get-Reg "HKLM:\$ws" 'EnableCompatibilityHttpListener') -and $null -eq (Get-Reg "HKLM:\$ws" 'EnableCompatibilityHttpsListener')) 'registry: both listener values gone'
Check ((Get-Reg "HKLM:\$ws" 'AllowAutoConfig') -eq 1) 'registry: the rest stays'
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Registry.pol: the WinRM compatibility HTTP and HTTPS listeners switched on leave the file and the live policy key'
