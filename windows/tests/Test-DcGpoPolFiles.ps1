# Check of Repair-GpoPolFiles in CP-Domain.ps1 with the unsafe-entry rules of CyberPatriot-Toolkit.ps1: every domain policy's
# Registry.pol (found through the policy folders, not the local file) loses CredSSP AllowEncryptionOracle = 2, DisableBkGndGroupPolicy
# = 1, a cipher suite order with NULL suites, Netlogon AutoSiteCoverage = 0 and an event log MaxSize below the baseline; a safe
# entry stays, a value the run set (Strict Replication Consistency) is written into the file, the policy's version goes up, and a
# second pass changes nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-DcGpoPolFiles.ps1   (no admin rights; writes only under TEMP)
$oldTemp = $env:TEMP; $oldUser = $env:USERNAME
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'DcStandIns.ps1')
try {
    . ([scriptblock]::Create((Get-RealCode 'CyberPatriot-Toolkit.ps1' 'Read-PolFile', 'Get-BadPolEntries', 'Remove-BadPolEntries', 'Sync-PolFile')))
    $Desired = New-Object 'Collections.Generic.List[object]'
    $Desired.Add([pscustomobject]@{ Kind = 'reg'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'; Name = 'Strict Replication Consistency'; Value = '1'; Type = 'DWord'; Label = 'x' })
    $Pol = Join-Path $Root 'Policies'; $G3 = '{11111111-2222-3333-4444-555555555555}'
    function Get-GpoFolder($Guid) { $p = Join-Path $Pol $Guid; if (Test-Path -LiteralPath $p) { $p } }
    function Get-GpoGuids { Get-ChildItem -LiteralPath $Pol -Directory | ForEach-Object Name }
    function Remove-LaunchTarget { }; function Import-Module { throw 'no directory here' }
    $u = [Text.Encoding]::Unicode
    function E($k, $n, [int]$v) { [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$v) + $u.GetBytes(']')) }
    function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0"); [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
    function Set-TestPol($Guid, [byte[]]$Body) {
        $d = Join-Path (Join-Path $Pol $Guid) 'Machine'; New-Item -ItemType Directory -Force $d | Out-Null
        Set-Content -LiteralPath (Join-Path (Join-Path $Pol $Guid) 'GPT.INI') "[General]`r`nVersion=5"
        [IO.File]::WriteAllBytes((Join-Path $d 'Registry.pol'), ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + $Body)) }
    function Get-TestEntries($Guid) { @(Read-PolFile (Join-Path (Join-Path (Join-Path $Pol $Guid) 'Machine') 'Registry.pol') | ForEach-Object { $_.Name }) }
    New-TestDirectory; Set-TestConfig
    $sys = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'; $el = 'Software\Policies\Microsoft\Windows\EventLog'
    Set-TestPol $G3 ([byte[]]((E "$sys\CredSSP\Parameters" 'AllowEncryptionOracle' 2) + (E $sys 'DisableBkGndGroupPolicy' 1) +
        (S 'Software\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' 'Functions' 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_NULL_SHA256') +
        (E 'Software\Policies\Microsoft\Netlogon\Parameters' 'AutoSiteCoverage' 0) + (E 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'Strict Replication Consistency' 0) + (E "$el\Security" 'MaxSize' 20480) + (E "$el\Application" 'MaxSize' 65536) + (E "$el\System" 'MaxSize' 1024)))
    Set-TestPol $DomainPolicyGuid ([byte[]](E "$el\Security" 'MaxSize' 196608))
    Assert (Repair-GpoPolFiles) 'nothing was changed'
    $left = Get-TestEntries $G3
    foreach ($n in 'AllowEncryptionOracle', 'DisableBkGndGroupPolicy', 'Functions', 'AutoSiteCoverage') { Assert ($n -notin $left) "$n stayed in the policy file" }
    $strict = @(Read-PolFile (Join-Path (Join-Path (Join-Path $Pol $G3) 'Machine') 'Registry.pol') | Where-Object Name -eq 'Strict Replication Consistency')
    Assert ($strict.Count -eq 1 -and [BitConverter]::ToInt32($strict[0].Data, 0) -eq 1) 'Strict Replication Consistency = 0 stayed in the policy file and would come back'
    Assert (@($left | Where-Object { $_ -eq 'MaxSize' }).Count -eq 1) "only the safe Application MaxSize should stay: $($left -join ', ')"
    Assert ((Get-TestEntries $DomainPolicyGuid) -contains 'MaxSize') 'a safe Security MaxSize was removed'
    $ver = if ((Get-Content -LiteralPath (Join-Path (Join-Path $Pol $G3) 'GPT.INI') -Raw) -match 'Version=(\d+)') { [int]$matches[1] }; Assert ($ver -gt 5) "the changed policy's version did not go up ($ver)"
    $TestOut.Clear(); Assert (-not (Repair-GpoPolFiles)) 'the second pass changed a policy again'
    'Domain policies: unsafe Registry.pol entries of every policy (CredSSP, background refresh, NULL cipher suites, site coverage, small event logs) are removed'
} catch { [Console]::WriteLine("FAILED: $_"); $failed = $true } finally { $env:TEMP = $oldTemp; $env:USERNAME = $oldUser; Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
if ($failed) { exit 1 }
