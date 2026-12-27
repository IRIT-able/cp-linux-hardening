# Check of the Registry.pol security rules (Get-BadPolEntries 'Security' in CyberPatriot-Toolkit.ps1) that every policy file gets,
# domain policies on a domain controller included: a "Run these programs at user logon" list, Netlogon's NT4 encryption, earlier
# versions hidden or not restorable and disk quotas switched off are found; Windows' defaults are left.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolRunAndWeak.ps1   (writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Read-PolFile', 'Get-BadPolEntries') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if (-not $f) { throw "$n not found" }; . ([scriptblock]::Create($f.Extent.Text)) }
foreach ($s in $ast.EndBlock.Statements) {   # what the Run list rule asks: does the config keep the command?
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Test-KeptCommand', 'Get-LaunchPaths', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath', 'Get-ServiceExe') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$LaunchTrusted', '$ScriptExtRx')) { . ([scriptblock]::Create($s.Extent.Text)) } }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$run = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; $pv = 'Software\Policies\Microsoft\PreviousVersions'; $dq = 'Software\Policies\Microsoft\Windows NT\DiskQuota'
$nl = 'System\CurrentControlSet\Services\Netlogon\Parameters'
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-polrun-$PID.pol"
try {
    $cases = @(
        @{ e = (S $run '1' 'C:\ProgramData\Example\start.cmd'); want = '1=' }, @{ e = (S $run '**delvals.' ' '); want = '' },
        @{ e = (E $nl 'AllowNT4Crypto' 1); want = 'AllowNT4Crypto=0' }, @{ e = (E $nl 'AllowNT4Crypto' 0); want = '' },
        @{ e = (E $pv 'DisableRemoteRestore' 1); want = 'DisableRemoteRestore=0' }, @{ e = (E $pv 'DisableRemotePage' 1); want = 'DisableRemotePage=0' }, @{ e = (E $pv 'DisableLocalPage' 0); want = '' },
        @{ e = (E $dq 'Enable' 0); want = 'Enable=' }, @{ e = (E $dq 'LogEventOverLimit' 0); want = 'LogEventOverLimit=' }, @{ e = (E $dq 'Enable' 1); want = '' })
    foreach ($c in $cases) {
        $Cfg = @{ RemoteDesktop = 'leave' }
        [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + $c.e))
        $got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ','
        if ($got -ne $c.want) { throw "policy rules: expected '$($c.want)', got '$got'" }
    }
    'Registry.pol: a policy Run list, NT4 encryption, hidden earlier versions and quotas switched off are found'
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
