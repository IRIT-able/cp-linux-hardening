# Check of the Windows Update restart notice switched off (SetAutoRestartNotificationDisable): the 'Update' Registry.pol rules find
# it, and Clear-UpdateRestartNotice takes it out of the policy key and the MDM policy store (with its provider values) and gives
# RestartNotificationsAllowed2 in Windows Update's own settings 1 again. Values that are already safe stay as they are.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-UpdateRestartNotice.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
$fn = @{}
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-BadPolEntries', 'Clear-UpdateRestartNotice') { . ([scriptblock]::Create($s.Extent.Text)); $fn[$s.Name] = 1 } }
Check $fn['Clear-UpdateRestartNotice'] 'the toolkit has Clear-UpdateRestartNotice'
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
[void][IO.Directory]::CreateDirectory($Tmp); $pol = Join-Path $Tmp 'Registry.pol'
$wu = 'Software\Policies\Microsoft\Windows\WindowsUpdate'
[IO.File]::WriteAllBytes($pol, [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (E $wu 'SetAutoRestartNotificationDisable' 1))
$got = (@(Get-BadPolEntries 'Update' $pol) | ForEach-Object { $_.Name }) -join ' '
Check ($got -eq 'SetAutoRestartNotificationDisable') "policy file: $got"
[IO.File]::WriteAllBytes($pol, [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (E $wu 'SetAutoRestartNotificationDisable' 0))
Check (-not @(Get-BadPolEntries 'Update' $pol).Count) 'policy file: the notice left on stays'
$pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; $mk = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'; $ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$n = 'SetAutoRestartNotificationDisable'
Add-Reg $pk @{ $n = 1; AUOptions = 4 }
Add-Reg $mk @{ $n = 1; "${n}_ProviderSet" = 1; "${n}_WinningProvider" = '{00000000-0000-0000-0000-000000000000}'; ActiveHoursStart = 8 }
Add-Reg $ux @{ RestartNotificationsAllowed2 = 0; IsExpedited = 0 }
if ($fn['Clear-UpdateRestartNotice']) { try { Clear-UpdateRestartNotice } catch { $script:Did.Add("CRASH $($_.Exception.Message)") } }
Check ($null -eq (Get-Reg $pk $n) -and (Get-Reg $pk 'AUOptions') -eq 4) 'policy key: the value goes, the rest stays'
Check ($null -eq (Get-Reg $mk $n) -and $null -eq (Get-Reg $mk "${n}_ProviderSet") -and $null -eq (Get-Reg $mk "${n}_WinningProvider") -and (Get-Reg $mk 'ActiveHoursStart') -eq 8) 'MDM store: the value and its provider values go'
Check ((Get-Reg $ux 'RestartNotificationsAllowed2') -eq 1) 'Windows Update settings: notices allowed'
# a second run changes nothing
$script:Did.Clear(); if ($fn['Clear-UpdateRestartNotice']) { Clear-UpdateRestartNotice }
Check (-not $script:Did.Count) "second run: $($script:Did -join ' | ')"
Check (-not (Test-Did 'CRASH')) "no crash: $($script:Did -join ' | ')"
Complete-Test 'Windows Update: the restart notice switched off is found in Registry.pol and put back in the policy key, the MDM policy store and the update settings'
