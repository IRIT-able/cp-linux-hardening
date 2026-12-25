# Firewall, Defender and policies: rules of required servers stay, a policy that switches the firewall off is corrected, the
# audit policy is set even when Defender does not answer, and local policy files cannot bring old values back.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitProtection.ps1   (no admin rights; stand-in cmdlets, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Protection: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'; $win0 = $env:windir
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-prot-$PID"; [void][IO.Directory]::CreateDirectory("$TestDrive\System32\GroupPolicy\Machine")
. $P\Common.ps1; $Src = Get-ToolkitSource; . ([scriptblock]::Create($Src)); Initialize-Toolkit; Set-TestRoots $TestDrive
$script:OS = [pscustomobject]@{ ProductType = 1 }; $script:Did = [Collections.Generic.List[string]]::new()
$script:Cfg = @{ ForensicsDone = $true; RequiredApps = @('Xbox Server Kit'); CriticalServices = @(); RemoteDesktop = 'required' }
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("reg $Path\$Name=$Value") }
function sc.exe { $script:Did.Add("sc $args") }; function Start-Service { [CmdletBinding()] param([Parameter(Position = 0)]$n) }
function Set-NetFirewallProfile { [CmdletBinding()] param([switch]$All, $Enabled, $DefaultInboundAction, $DefaultOutboundAction, $NotifyOnListen, $LogBlocked, $LogAllowed, $LogMaxSizeKilobytes) }
function Get-NetFirewallRule { [CmdletBinding()] param($Direction, $Enabled) foreach ($n in $script:Rules) { [pscustomobject]@{ DisplayName = $n; Name = $n } } }
function Disable-NetFirewallRule { [CmdletBinding()] param($Name) $script:Did.Add("rule $Name") }
function Remove-StaleFirewallRules { }; function Remove-DefenderPolicyExclusions { }; function Remove-BadPolEntries { $false }; function Set-DefenderExtras { }
function Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) if ($Path -like '*\WindowsFirewall\StandardProfile') { [pscustomobject]@{ EnableFirewall = 0; DefaultInboundAction = 0 } } elseif ($Path -like '*\WindowsFirewall\PublicProfile') { [pscustomobject]@{ EnableFirewall = 1 } } }
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)]$n) [pscustomobject]@{ Status = 'Stopped'; StartType = 'Disabled' } }
function Set-MpPreference { [CmdletBinding()] param($DisableRealtimeMonitoring, $DisableBehaviorMonitoring, $DisableIOAVProtection, $DisableScriptScanning, $PUAProtection, $MAPSReporting) Write-Error 'The operation failed with the following error: 0x800106ba' }
function Get-MpPreference { [CmdletBinding()] param() Write-Error 'The operation failed with the following error: 0x800106ba' }
function Get-MpComputerStatus { [CmdletBinding()] param() }
$script:PerUser = $true; function auditpol { if ("$args" -eq '/list /user') { 'User Account'; if ($script:PerUser) { 'PC1\eve' } } elseif ("$args" -match '/remove /allusers') { $script:PerUser = $false; $script:Did.Add('auditpol users') } else { $script:Did.Add('auditpol') } }; function Set-ExploitProtection { $script:Did.Add('exploit') }
$script:Slept = 0; function Start-Sleep { [CmdletBinding()] param([Parameter(Position = 0)]$Seconds, $Milliseconds) $script:Slept += $Seconds }
try {
    # rules, policy, Defender's service off
    $keep = 'Elasticsearch (TCP 9200)', 'Research Portal (HTTPS)', 'NewsFlow CMS (TCP-In)', 'OpenSearch Dashboards', 'Money Manager Server', 'Xbox Server Kit'
    $go = 'Microsoft Edge (mDNS-In)', 'Search', 'MSN Weather', 'Microsoft Photos', 'Xbox Game Bar', 'News'
    $script:Rules = $keep + $go
    Set-Protection
    $off = @($Did | Where-Object { $_ -like 'rule *' } | ForEach-Object { $_.Substring(5) }); if (Compare-Object $off $go) { throw "rules switched off: $($off -join ', ')" }
    if ($Did -notcontains 'auditpol' -or $Did -notcontains 'exploit') { throw 'Defender off: audit policy or exploit protection not set' }
    if ($Did.IndexOf('auditpol users') -lt 0 -or $Did.IndexOf('auditpol users') -gt $Did.IndexOf('auditpol') -or -not ($Out -match 'PC1\\eve')) { throw "an account's own audit setting stayed, or is not named" }
    if ($Slept -gt 60) { throw "Defender's service is off, but the run waited $Slept s for it" }
    $k = 'reg HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall'
    if (Compare-Object @($Did | Where-Object { $_ -like "$k*" }) @("$k\StandardProfile\EnableFirewall=1", "$k\StandardProfile\DefaultInboundAction=1")) { throw "firewall policy: $($Did -like "$k*" -join '; ')" }
    if (-not ($Out -match 'WinDefend\) is off and does not start')) { throw 'no word about the Defender service' }

    $Did.Clear(); Set-Protection; if ($Did -contains 'auditpol users') { throw 'audit settings of accounts are removed although there are none' }

    # the local policy file is brought in line with what the run set
    . ([scriptblock]::Create($Src)); $script:Desired = [Collections.Generic.List[object]]::new(); $u = [Text.Encoding]::Unicode
    function E($k, $n, $type, [byte[]]$d) { [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([int]$type) + $u.GetBytes(';') + [BitConverter]::GetBytes([int]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
    $dw = { param($n) [BitConverter]::GetBytes([int]$n) }; $pw = 'Software\Policies\Microsoft\Windows'; $head = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0)
    foreach ($d in @("HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD", 'EnableLLTDIO', '0', 'DWord'), @("HKLM:\SOFTWARE\Policies\Microsoft\Windows\Example", 'Text', 'new', 'String'), @("HKLM:\SOFTWARE\Policies\Microsoft\Windows\Example", 'Gone', '5', 'DWord'), @("HKLM:\SOFTWARE\Policies\Microsoft\Windows\Example", 'Same', '7', 'DWord')) {
        $script:Desired.Add([pscustomobject]@{ Kind = 'reg'; Path = $d[0]; Name = $d[1]; Value = $d[2]; Type = $d[3]; Label = 'x' }) }
    $pol = "$TestDrive\System32\GroupPolicy\Machine\Registry.pol"; $env:windir = $TestDrive; $other = E "$pw\Other" 'NotOurs' 4 (& $dw 1); $same = E "$pw\Example" 'Same' 4 (& $dw 7)
    [IO.File]::WriteAllBytes($pol, [byte[]]($head + $other + (E "$pw\LLTD" 'EnableLLTDIO' 4 (& $dw 1)) + (E "$pw\Example" 'Text' 1 ($u.GetBytes("old`0"))) + (E "$pw\Example" '**del.Gone' 1 ($u.GetBytes(" `0"))) + $same))
    Sync-PolFiles; $env:windir = $win0
    $want = [byte[]]($head + $other + (E "$pw\LLTD" 'EnableLLTDIO' 4 (& $dw 0)) + (E "$pw\Example" 'Text' 1 ($u.GetBytes("new`0"))) + (E "$pw\Example" 'Gone' 4 (& $dw 5)) + $same)
    $got = @(Read-PolFile $pol | ForEach-Object { "$($_.Name)=$([BitConverter]::ToString($_.Data))" }) -join ' '
    $w2 = "$TestDrive\w.pol"; [IO.File]::WriteAllBytes($w2, $want); $exp = @(Read-PolFile $w2 | ForEach-Object { "$($_.Name)=$([BitConverter]::ToString($_.Data))" }) -join ' '
    if ($got -ne $exp -or [IO.File]::ReadAllBytes($pol).Length -ne $want.Length) { throw "policy file: got $got, want $exp" }
    $Out.Clear(); $env:windir = $TestDrive; Sync-PolFiles; if ($Out.Count) { throw "second pass changed the policy file: $Out" }
    [void][IO.Directory]::CreateDirectory("$TestDrive\System32\GroupPolicyUsers\S-1-5-32-545\User"); [IO.File]::Copy($pol, "$TestDrive\System32\GroupPolicyUsers\S-1-5-32-545\User\Registry.pol")
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) }
    if (-not (@((Get-PolFiles).Values) -like '*\GroupPolicyUsers\S-1-5-32-545\User\Registry.pol')) { throw 'policy files for one user or Non-Administrators are not read' }; $env:windir = $win0

    # the stored autologon password: kept until forensics is done, then written to the log before it goes
    $src = (Get-Command Set-SecurityOptions).ScriptBlock.ToString(); $a = $src.IndexOf('    $al = Get-ItemProperty $wl'); $b = $src.IndexOf('    Set-SmbServerConfiguration'); if ($a -lt 0) { throw 'autologon block not found' }
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) [pscustomobject]@{ DefaultUserName = 'ann'; DefaultPassword = 'Sample-1' } }
    function Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) $script:Did.Add("remove $Name") }
    $blk = [scriptblock]::Create($src.Substring($a, $b - $a)); $wl = 'x'
    $Cfg.ForensicsDone = $false; $Did.Clear(); . $blk; if ($Did.Count) { throw 'stored password removed before ForensicsDone' }
    $Cfg.ForensicsDone = $true; . $blk; if ($Did -notcontains 'remove DefaultPassword' -or -not ($Out -match "'ann' with the password 'Sample-1'")) { throw 'stored password: not removed, or not logged' }
    'Protection: only consumer app rules go, policies cannot switch the firewall off or bring old values back, auditing does not depend on Defender'
} finally { $env:windir = $win0; [IO.Directory]::Delete($TestDrive, $true) }
