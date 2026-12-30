# Check of TimeService Serve = $false in CyberPatriot-Toolkit.ps1: Set-TimeService switches the NTP server off and takes the
# "always a time server" and "always a reliable time server" flags (1, 4) out of AnnounceFlags; Get-BadPolEntries 'Security'
# finds a policy that switches the NTP server on. Without Serve nothing about serving changes.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-TimeServiceNoServe.ps1   (no admin rights; writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-TimeService', 'Read-PolFile', 'Get-BadPolEntries') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-time-noserve-$PID.pol"
$script:Did = [Collections.Generic.List[string]]::new(); $script:Flags = 15
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("$(Split-Path $Path -Leaf)\$Name=$Value") }
function Get-ItemProperty { param([Parameter(Position = 0)]$Path, $LiteralPath, $Name) if ("$Path$LiteralPath" -like '*\W32Time\Config' -and $null -ne $script:Flags) { [pscustomobject]@{ AnnounceFlags = $script:Flags } } }
function Get-PolFiles { [ordered]@{ computer = $pol } }
function Test-Path { param([Parameter(Position = 0)]$Path, $LiteralPath) "$Path$LiteralPath" -eq $pol }; function Get-Service { $null }; function Ok($m) { }; function Warn($m) { }
try {
    $script:Cfg = @{ RemoteDesktop = 'leave'; TimeService = @{ Serve = $false } }
    Set-TimeService; $got = $Did -join ' | '
    if ($got -ne 'NtpServer\Enabled=0 | Config\AnnounceFlags=10') { throw "Serve = `$false with AnnounceFlags 15: $got" }
    $Did.Clear(); $script:Flags = 10; Set-TimeService; $got = $Did -join ' | '
    if ($got -ne 'NtpServer\Enabled=0') { throw "Serve = `$false with Windows' own AnnounceFlags 10: $got" }
    $Did.Clear(); $script:Flags = 5; $script:Cfg.TimeService = @{ NtpServers = @('192.0.2.1') }; Set-TimeService
    if (($Did -join ' ') -match 'NtpServer\\Enabled|AnnounceFlags') { throw "without Serve: $($Did -join ' | ')" }
    # a time policy that switches the NTP server on
    [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (E 'Software\Policies\Microsoft\W32Time\TimeProviders\NtpServer' 'Enabled' 1)))
    $script:Cfg.TimeService = @{ Serve = $false }
    $b = @(Get-BadPolEntries 'Security' $pol); if ($b.Count -ne 1 -or $b[0].Safe -ne 0) { throw "policy NTP server on: $($b | ForEach-Object { "$($_.Name)=$($_.Safe)" })" }
    $script:Cfg.TimeService = @{ Serve = $true }; if (@(Get-BadPolEntries 'Security' $pol).Count) { throw 'a policy NTP server was found while the README wants one' }
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
'Windows Time: a machine that serves no time has its NTP server off and does not announce itself as a time server'
