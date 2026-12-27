# Check of the policy Run list rule (Get-BadPolEntries 'Security', Remove-BadPolEntries in CyberPatriot-Toolkit.ps1): an entry
# whose command the config keeps (KeepPaths, RequiredApps) stays and is reported; another entry still goes; an empty file and an
# empty config change nothing.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolRunKept.ps1   (writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($s in $ast.EndBlock.Statements) {
    if (($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Read-PolFile', 'Get-BadPolEntries', 'Remove-BadPolEntries', 'Test-KeptCommand', 'Get-LaunchPaths', 'Test-KeptFile', 'Test-KeptPath', 'Test-RequiredPath', 'Get-ServiceExe') -or
        ($s -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($s.Left)" -in '$LaunchTrusted', '$ScriptExtRx')) { . ([scriptblock]::Create($s.Extent.Text)) } }
$u = [Text.Encoding]::Unicode
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$run = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-polkeep-$PID.pol"
$script:Did = [Collections.Generic.List[string]]::new()
function Warn($m) { $script:Did.Add("warn $m") }; function Ok($m) { $script:Did.Add("ok $m") }
function Copy-Item { }; function gpupdate { }; function Remove-LaunchTarget([Parameter(Mandatory)][string]$CmdLine) { $script:Did.Add("launch $CmdLine") }
function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) if ([string]::IsNullOrEmpty("$Path$LiteralPath")) { throw 'Test-Path: no path' }; "$Path$LiteralPath" -eq $pol }
try {
    $script:Cfg = @{ KeepPaths = @('C:\Tools\'); RequiredApps = @(); Shares = @(); RemoteDesktop = 'leave' }
    [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (S $run 'Helper' 'C:\Tools\helper.exe /quiet') + (S $run 'Other' 'C:\ProgramData\Example\start.cmd')))
    $got = (@(Get-BadPolEntries 'Security' $pol) | ForEach-Object { $_.Name }) -join ','
    if ($got -ne 'Other') { throw "found: '$got' (want only Other)" }
    [void](Remove-BadPolEntries 'Security' $pol)
    $all = $script:Did -join ' | '
    if ($all -notmatch 'warn Kept, check it: Local Group Policy file Run entry Helper = C:\\Tools\\helper\.exe /quiet' -or $all -notmatch 'launch C:\\ProgramData\\Example\\start\.cmd' -or $all -match 'launch C:\\Tools') { throw "run: $all" }
    $left = (@(Read-PolFile $pol) | ForEach-Object { $_.Name }) -join ','; if ($left -ne 'Helper') { throw "left in the file: '$left'" }
    $script:Did.Clear(); [IO.File]::WriteAllBytes($pol, [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0)); $script:Cfg = @{ RemoteDesktop = 'leave' }
    if ((Remove-BadPolEntries 'Security' $pol) -or $script:Did.Count) { throw "an empty file: $($script:Did -join ' | ')" }
    'Registry.pol: a policy Run entry the config keeps stays and is reported'
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
