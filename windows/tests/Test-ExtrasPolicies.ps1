# Check of the CP-Extras.ps1 findings that a policy sets: each place Windows reads the setting from is checked (machine, user, key or
# text), and the fix also takes it out of the local Registry.pol file, which would bring it back at the next policy refresh.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasPolicies.ps1   (no admin rights; a folder under TEMP)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile
if (-not $onWindows) { return 'skipped: needs Windows paths' }
$oldWin = $env:windir; $env:windir = $Tmp; $gp = "$Tmp\System32\GroupPolicy"; $null = New-Item "$gp\Machine", "$gp\User" -ItemType Directory -Force
$uni = [Text.Encoding]::Unicode; $pol = 'SOFTWARE\Policies'
function Write-Pol($File, $Entries) {
    $m = New-Object IO.MemoryStream; $m.Write([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0), 0, 8)
    foreach ($e in $Entries) { $t, $d = if ($e[2] -is [string]) { 1, $uni.GetBytes("$($e[2])`0") } else { 4, [BitConverter]::GetBytes([int]$e[2]) }
        foreach ($b in $uni.GetBytes("[$($e[0])`0;$($e[1])`0;"), [BitConverter]::GetBytes([int]$t), $uni.GetBytes(';'), [BitConverter]::GetBytes([int]$d.Length), $uni.GetBytes(';'), $d, $uni.GetBytes(']')) { $m.Write($b, 0, $b.Length) } }
    [IO.File]::WriteAllBytes($File, $m.ToArray()) }
function Get-Pol($File) { @(Read-PolFile $File | ForEach-Object { "$($_.Name)=$(if ($_.Type -eq 4) { [BitConverter]::ToInt32($_.Data, 0) } else { $uni.GetString($_.Data).TrimEnd([char]0) })" }) -join ' ' }
try {
    $wu = "$pol\Microsoft\Windows\WindowsUpdate"; $ch = "$pol\Google\Chrome"; $off = "$pol\Microsoft\Office\16.0\Word\Security"; $ps = "$pol\Microsoft\Windows\PowerShell"
    $json = '{"aaaa":{"installation_mode":"force_installed","update_url":"https://198.51.100.7/x"},"*":{"installation_mode":"blocked"}}'
    $entries = @(, @($wu, 'WUServer', 'http://198.51.100.7')) + @(, @($wu, 'WUStatusServer', 'http://198.51.100.7')) + @(, @("$wu\AU", 'UseWUServer', 1)) + @(, @("$wu\AU", 'AUOptions', 4)) +
        @(, @("$ch\ExtensionInstallForcelist", '1', 'bbbb;https://198.51.100.7/y')) + @(, @($ch, 'ExtensionSettings', $json)) + @(, @($off, 'VBAWarnings', 1))
    Write-Pol "$gp\Machine\Registry.pol" $entries; Write-Pol "$gp\User\Registry.pol" @(, @($ps, 'ExecutionPolicy', 'Bypass'))
    foreach ($e in $entries) { Add-Reg "HKLM:\$($e[0])" @{ $e[1] = $e[2] } }
    Add-Reg "$Hku\$ps" @{ ExecutionPolicy = 'Bypass' }; Add-Reg "$Hku\$ch\ExtensionSettings\cccc" @{ installation_mode = 'normal_installed' }; Add-Reg "$Hku\$ch\ExtensionSettings\dddd" @{ installation_mode = 'blocked' }
    Add-Reg "$Hku\Software\Microsoft\Command Processor" @{ AutoRun = 'C:\ProgramData\Example\x.cmd' }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Add-Reg $wl @{ Userinit = 'C:\Windows\system32\userinit.exe,'; Shell = 'explorer.exe' }
    foreach ($h in 'HKLM:', $Hku) { Add-Reg "$h\Software\Microsoft\Windows\CurrentVersion\Policies\System" @{ Shell = 'C:\ProgramData\Example\x.exe' } }

    $f = Find-Extra ForcedExtensions; Check ($f.Count -eq 3 -and $f -match 'aaaa' -and $f -match 'bbbb' -and $f -match 'cccc') "three forced extensions are found: $($f -join ' / ')"
    Check (@(Find-Extra PsPolicy).Count -eq 1) 'a user policy for PowerShell is found'
    Check (@(Find-Extra CmdAutoRun).Count -eq 1) 'a user''s Command Prompt AutoRun is found'
    Check (@(Find-Extra Winlogon).Count -eq 2) 'the policy Shell is found for the machine and for a user'
    $ExtraHere = $Tmp; Set-Content -LiteralPath "$Tmp\tool.ps1" 'x'
    foreach ($n in 'RogueWsus', 'ForcedExtensions', 'OfficeMacros', 'PsPolicy', 'CmdAutoRun', 'Winlogon') { Repair-Extra $n; Check (Test-Did '^\+') "$n reports what it did"
        if ($n -eq 'PsPolicy') { Check ($script:Did.IndexOf('run Unblock-File tool.ps1') -eq 0) 'the scripts lose their download mark before the policy is written' }
        $l = Find-Extra $n; Check (-not $l) "$n finds nothing after the fix: $($l -join ' / ')" }
    $now = Get-Pol "$gp\Machine\Registry.pol"
    Check ($now -eq 'UseWUServer=0 AUOptions=4 ExtensionSettings={"*":{"installation_mode":"blocked"}} VBAWarnings=2') "the policy file afterwards: $now"
    Check ((Get-Pol "$gp\User\Registry.pol") -eq 'ExecutionPolicy=RemoteSigned') 'the user policy file too'
    Check ((Get-Reg "HKLM:\$ch" 'ExtensionSettings') -eq '{"*":{"installation_mode":"blocked"}}' -and (Get-Reg "$Hku\$ch\ExtensionSettings\dddd" 'installation_mode')) 'blocked extensions stay blocked'
    Check ([IO.File]::Exists("$gp\Machine\Registry.pol.cp-backup")) 'the policy file as it was is kept'
    [IO.File]::WriteAllBytes("$gp\Machine\Registry.pol", [byte[]](1, 2, 3)); Add-Reg "HKLM:\$wu" @{ WUServer = 'x' }; Repair-Extra RogueWsus
    Check ((Test-Did '^! Group Policy file') -and (Test-Did '^\+ Windows Update')) 'a damaged policy file is reported and does not stop the fix'
} finally { $env:windir = $oldWin }
Complete-Test 'Policies: every place is checked and the local policy file no longer brings the setting back'
