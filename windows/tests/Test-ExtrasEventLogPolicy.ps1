# Check of the event log and firewall log policies: the toolkit's Registry.pol rules (Get-BadPolEntries 'Security') find a forwarding
# SubscriptionManager to a collector the README does not name, a ChannelAccess that lets Everyone read a log and a firewall LogFileSize
# below 4096 KB (safe value 16384); Windows' own channel access is left. The EventLogs fix of CP-Extras.ps1 removes the policy values
# from the registry and from the local Registry.pol, so a policy refresh does not write them back.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasEventLogPolicy.ps1   (no admin rights; stand-in registry, writes files under TEMP only)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -eq 'Get-BadPolEntries') { . ([scriptblock]::Create($s.Extent.Text)) } }
function Get-WinEvent { [CmdletBinding()] param($ListLog) }
function wevtutil { }
$script:Readme = ''
function Test-ExtraReadmeKeeps([string]$What, [string[]]$Name, [string]$Cmd) { [bool]($script:Readme -and @($Name | Where-Object { $_ -and $script:Readme -match [regex]::Escape($_) }).Count) }
function Test-ReadmeNamesItem([string]$What, [string[]]$Name, [string]$Cmd) { Test-ExtraReadmeKeeps $What $Name $Cmd }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$el = 'Software\Policies\Microsoft\Windows\EventLog'; $fw = 'Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'
$fwd = 'Server=http://198.51.100.9:5985/wsman/SubscriptionManager/WEC,Refresh=60'; $open = 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;WD)'
$stock = 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)'
$oldEnv = $env:windir
$env:windir = Join-Path $Tmp 'win'; $polDir = Join-Path $env:windir 'System32\GroupPolicy\Machine'; [void][IO.Directory]::CreateDirectory($polDir)
$pol = Join-Path $polDir 'Registry.pol'
# the fix names the file with backslashes: off Windows that is another file name, written (and read back) too
$polAs = "$env:windir\System32\GroupPolicy\Machine\Registry.pol"
function Set-Pol([byte[][]]$Entries) { $b = [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0); foreach ($e in $Entries) { $b += $e }; foreach ($f in @($pol, $polAs) | Select-Object -Unique) { [IO.File]::WriteAllBytes($f, $b) } }
try {
    # the policy file rules
    $Cfg.RemoteDesktop = 'leave'
    $cases = @(
        @{ e = (E $fw 'LogFileSize' 1024); want = 'LogFileSize=16384' }, @{ e = (E $fw 'LogFileSize' 4096); want = '' }, @{ e = (E $fw 'LogFileSize' 32767); want = '' },
        @{ e = (S "$el\EventForwarding\SubscriptionManager" '1' $fwd); want = '1=' },
        @{ e = (S "$el\Security" 'ChannelAccess' $open); want = 'ChannelAccess=' }, @{ e = (S "$el\Security" 'ChannelAccess' $stock); want = '' },
        @{ e = (S "$el\Security" 'ChannelAccess' 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x1;;;BU)'); want = 'ChannelAccess=' },
        @{ e = (S "$el\Application" 'ChannelAccess' 'O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x3;;;IU)'); want = '' })
    foreach ($c in $cases) { Set-Pol @(, $c.e); $got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ','; Check ($got -eq $c.want) "policy rules: expected '$($c.want)', got '$got'" }
    $script:Readme = 'Event logs are collected by 198.51.100.9, the ExampleCo log server.'
    Set-Pol @(, (S "$el\EventForwarding\SubscriptionManager" '1' $fwd)); $got = @(Get-BadPolEntries 'Security' $pol); Check (-not $got) 'policy rules: a collector the README names stays'
    $script:Readme = ''

    # the EventLogs fix: registry and policy file
    $k = "HKLM:\$el"
    Add-Reg "$k\Security" @{ ChannelAccess = $open; MaxSize = 196608 }; Add-Reg "$k\Application" @{ ChannelAccess = $stock }
    Add-Reg "$k\EventForwarding\SubscriptionManager" @{ '1' = $fwd }
    Set-Pol @((S "$el\Security" 'ChannelAccess' $open), (E "$el\Security" 'MaxSize' 196608), (S "$el\EventForwarding\SubscriptionManager" '1' $fwd))
    $f = Find-Extra EventLogs
    Check ($f.Count -eq 2 -and ($f -match 'ChannelAccess of the Security log') -and ($f -match '198\.51\.100\.9')) "found: $($f -join ' / ')"
    Repair-Extra EventLogs
    Check ($null -eq (Get-Reg "$k\Security" 'ChannelAccess') -and $null -eq (Get-Reg "$k\EventForwarding\SubscriptionManager" '1') -and (Get-Reg "$k\Application" 'ChannelAccess') -eq $stock) 'registry: the open access and the forwarding go, Windows'' own access stays'
    $left = @(Read-PolFile $polAs | ForEach-Object { "$($_.Key -replace '^.*\\')|$($_.Name)" }) -join ','
    Check ($left -eq 'Security|MaxSize') "policy file afterwards: $left"
    Check (-not (Test-Did 'CRASH|^! ')) "no crash or warning: $($script:Did -join ' | ')"
    $f = Find-Extra EventLogs; Check (-not $f) "a second look finds nothing: $($f -join ' / ')"
} finally { $env:windir = $oldEnv }
Complete-Test 'Event log policies: forwarding to an unnamed collector, Everyone reading a log and a small firewall log are found; the EventLogs fix takes them out of the registry and Registry.pol'
