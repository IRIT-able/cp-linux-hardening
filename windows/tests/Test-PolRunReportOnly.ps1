# Check of the policy Run list rule when only the Registry.pol reader is loaded, as CP-Extras.ps1 loads it for Forensics-Report.ps1
# (Read-PolFile and Get-BadPolEntries from CyberPatriot-Toolkit.ps1, no Test-KeptCommand and no config): a Run entry is found, with no
# error, and the other entry of the file is still read.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-PolRunReportOnly.ps1   (writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($s in $ast.EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Read-PolFile', 'Get-BadPolEntries', 'Get-PolFiles', 'Get-FileTrust') { . ([scriptblock]::Create($s.Extent.Text)) } }
if (Get-Command Test-KeptCommand -ErrorAction SilentlyContinue) { throw 'Test-KeptCommand is loaded: this test needs the reader alone' }
$u = [Text.Encoding]::Unicode
function S($k, $n, [string]$v) { $d = $u.GetBytes("$v`0")
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]1) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]$d.Length) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
function D($k, $n, [uint32]$v) { [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes($v) + $u.GetBytes(']')) }
$run = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-polreport-$PID.pol"
try {
    [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (S $run 'Helper' 'C:\ProgramData\Example\start.cmd') + (D 'Software\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 1)))
    $got = (@(Get-BadPolEntries 'Defender', 'Security' $pol) | ForEach-Object { $_.Name } | Sort-Object) -join ','
    if ($got -ne 'DisableAntiSpyware,Helper') { throw "found: '$got' (want DisableAntiSpyware,Helper)" }
    'Registry.pol: with the reader alone, a policy Run entry is still found'
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
