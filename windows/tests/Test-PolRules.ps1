# Check of the toolkit's Registry.pol security rules (Get-BadPolEntries 'Security'): weakened entries are found with
# their safe value, safe ones are left. Runs off Windows too (writes one file under TEMP).
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolRules.ps1
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Read-PolFile', 'Get-BadPolEntries') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text))
}
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$ts = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-polrules-$PID.pol"
try {
    $cases = @(
        @{ e = (E $ts 'Shadow' 2); want = 'Shadow=1' }, @{ e = (E $ts 'Shadow' 4); want = 'Shadow=3' },
        @{ e = (E $ts 'Shadow' 1); want = '' }, @{ e = (E $ts 'Shadow' 3); want = '' },
        @{ e = (E 'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'HideZoneInfoOnProperties' 1); want = 'HideZoneInfoOnProperties=0' },
        @{ e = (E 'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'HideZoneInfoOnProperties' 0); want = '' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaverIsSecure' 0); want = 'ScreenSaverIsSecure=1' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaverIsSecure' 1); want = '' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'ScreenSaveActive' 0); want = 'ScreenSaveActive=1' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 1); want = 'AllowInsecureGuestAuth=0' },
        @{ e = (E 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 0); want = 'NoDriveTypeAutoRun=255' },
        @{ e = (E 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255); want = '' },
        @{ e = (E 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 181); want = '' },
        @{ e = (E $ts 'DeleteTempDirsOnExit' 0); want = 'DeleteTempDirsOnExit=1' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowSavedCredentialsWhenNTLMOnly' 1); want = 'AllowSavedCredentialsWhenNTLMOnly=0' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowFreshCredentialsWhenNTLMOnly' 1); want = 'AllowFreshCredentialsWhenNTLMOnly=0' }, @{ e = (E $ts 'DeleteTempDirsOnExit' 1); want = '' },
        @{ e = (S 'Software\Policies\Microsoft\Windows\PowerShell' 'ExecutionPolicy' 'Unrestricted'); want = 'ExecutionPolicy=' },
        @{ e = (S 'Software\Policies\Microsoft\Windows\PowerShell' 'ExecutionPolicy' 'RemoteSigned'); want = '' },
        @{ e = (E 'Software\Policies\Microsoft\WindowsFirewall\PublicProfile' 'DefaultInboundAction' 0); want = 'DefaultInboundAction=1' }, @{ e = (E 'Software\Policies\Microsoft\WindowsFirewall\PublicProfile' 'DefaultInboundAction' 1); want = '' },
        @{ e = (E 'Software\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 1); want = 'EnableMulticast=0' }, @{ e = (E 'Software\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 1); want = 'AllowDigest=0' },
        @{ e = (E 'Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 0); want = 'EnableScriptBlockLogging=1' },
        @{ e = (E 'Software\Policies\Microsoft\Windows Defender\Spynet' 'SpynetReporting' 0); want = 'SpynetReporting=2' }, @{ e = (E 'Software\Policies\Microsoft\Windows Defender' 'PUAProtection' 0); want = 'PUAProtection=1' },
        @{ e = (E 'Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection' 'EnableNetworkProtection' 0); want = 'EnableNetworkProtection=1' },
        @{ e = (E $ts 'fDenyTSConnections' 1); want = '' }, @{ e = (E $ts 'fDenyTSConnections' 1); rdp = 'required'; want = 'fDenyTSConnections=0' }, @{ e = (E $ts 'fDenyTSConnections' 0); rdp = 'required'; want = '' })
    foreach ($c in $cases) {
        $Cfg = @{ RemoteDesktop = $(if ($c.rdp) { $c.rdp } else { 'leave' }) }
        [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + $c.e))
        $got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ','
        if ($got -ne $c.want) { throw "policy rules: expected '$($c.want)', got '$got'" }
    }
    'Registry.pol security rules: Shadow without consent, hidden zone information, insecure guest logons, AutoRun on every drive, kept RDP temp folders, NTLM-only credential delegation and a forced Unrestricted execution policy, open inbound firewall, Defender parts off and a blocked required Remote Desktop found; safe values left'
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
