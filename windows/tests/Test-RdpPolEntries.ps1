# Check of the Remote Desktop parts of CyberPatriot-Toolkit.ps1: RdpSettings EndAtLimit = $true writes fResetBroken = 1 in the policy
# key (not set without the key); the computer Registry.pol entries fAllowUnlistedRemotePrograms = 1 and the client AuthenticationLevel
# = 0 are found as unsafe with their safe values (0 and 2), so the file is fixed, not only the value.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-RdpPolEntries.ps1   (no admin rights; writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-RdpLimits', 'Get-ReadmeMinutes', 'Read-PolFile', 'Get-BadPolEntries') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true); . ([scriptblock]::Create($f.Extent.Text)) }
trap { [Console]::Out.WriteLine("FAILED: $_"); exit 1 }
$script:Reg = @{}
function Ok($m) { }; function Warn($m) { }
function Set-Reg($Path, $Name, $Value, $Label) { $script:Reg["$Path\$Name"] = $Value }
$tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$env:SystemDrive = 'Z:'
$Cfg = @{ RdpSettings = @{} }; Set-RdpLimits
if ($script:Reg.ContainsKey("$tsp\fResetBroken")) { throw 'fResetBroken set without the README asking' }
$Cfg = @{ RdpSettings = @{ EndAtLimit = $true } }; Set-RdpLimits
if ($script:Reg["$tsp\fResetBroken"] -ne 1) { throw 'EndAtLimit did not write fResetBroken = 1' }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$v) + $u.GetBytes(']')) }
$ts = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-rdppol-$PID.pol"
try {
    foreach ($c in @(@('fAllowUnlistedRemotePrograms', 1, 'fAllowUnlistedRemotePrograms=0'), @('fAllowUnlistedRemotePrograms', 0, ''), @('AuthenticationLevel', 0, 'AuthenticationLevel=2'), @('AuthenticationLevel', 2, ''), @('AuthenticationLevel', 1, ''))) {
        $Cfg = @{ RemoteDesktop = 'leave' }
        [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (E $ts $c[0] $c[1])))
        $got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { "$($_.Name)=$($_.Safe)" }) -join ','
        if ($got -ne $c[2]) { throw "$($c[0]) = $($c[1]): expected '$($c[2])', got '$got'" } }
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
'RDP: EndAtLimit writes fResetBroken; unlisted RemoteApp programs and a client that connects unverified are unsafe policy entries'
