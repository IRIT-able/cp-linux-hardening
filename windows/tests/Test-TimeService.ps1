# Check of Set-TimeService in CyberPatriot-Toolkit.ps1: the config's TimeService values become Windows Time settings, NoPolicy
# takes Windows Time entries out of every policy file (Get-BadPolEntries 'Time') and nothing changes without the setting.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-TimeService.ps1   (no admin rights; writes one file under TEMP)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
foreach ($n in 'Set-TimeService', 'Read-PolFile', 'Get-BadPolEntries') {
    $f = $ast.Find({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true)
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$u = [Text.Encoding]::Unicode
function E($k, $n, [int]$v) { $d = [BitConverter]::GetBytes([uint32]$v)
    [byte[]]($u.GetBytes("[$k`0;$n`0;") + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + [BitConverter]::GetBytes([uint32]4) + $u.GetBytes(';') + $d + $u.GetBytes(']')) }
$pol = Join-Path ([IO.Path]::GetTempPath()) "cp-time-$PID.pol"
$script:Did = [Collections.Generic.List[string]]::new()
function Set-Reg($Path, $Name, $Value, $Label, $Type = 'DWord') { $script:Did.Add("$(Split-Path $Path -Leaf)\$Name=$Value") }
function Get-PolFiles { [ordered]@{ computer = $pol } }
function Remove-BadPolEntries($Area, $Path) { foreach ($e in @(Get-BadPolEntries $Area $Path)) { $script:Did.Add("pol $($e.Name)") } }
function Test-Path { param([Parameter(Position = 0)]$Path, $LiteralPath) "$Path$LiteralPath" -eq $pol }; function Get-Service { $null }; function Ok($m) { }; function Warn($m) { }
try {
    [IO.File]::WriteAllBytes($pol, ([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0) + (E 'Software\Policies\Microsoft\W32Time\Config' 'MaxPosPhaseCorrection' 99999) + (E 'Software\Policies\Microsoft\W32time\TimeProviders\NtpServer' 'Enabled' 0) + (E 'Software\Policies\Microsoft\Windows\System' 'Other' 1)))
    $script:Cfg = @{ RemoteDesktop = 'leave'; TimeService = @{ NtpServers = @('192.0.2.1', '192.0.2.2,0x8'); SpecialPollInterval = 900; OnlyListedSources = $true; Serve = $true; RequireSecure = $true; LogEvents = $true; MaxPhaseCorrection = 3600; NoPolicy = $true } }
    if (Get-Command Set-TimeService -ErrorAction SilentlyContinue) { Set-TimeService }
    $got = $Did -join ' | '
    foreach ($w in 'pol MaxPosPhaseCorrection', 'pol Enabled', 'Parameters\NtpServer=192.0.2.1,0x9 192.0.2.2,0x9', 'Parameters\Type=NTP', 'NtpClient\SpecialPollInterval=900', 'VMICTimeProvider\Enabled=0',
        'NtpClient\CrossSiteSyncFlags=0', 'Config\UtilizeSslTimeData=0', 'NtpServer\Enabled=1', 'Config\AnnounceFlags=5', 'NtpServer\RequireSecureTimeSyncRequests=1', 'Config\EventLogFlags=3',
        'NtpClient\EventLogFlags=1', 'Config\MaxPosPhaseCorrection=3600', 'Config\MaxNegPhaseCorrection=3600') { if (-not $got.Contains($w)) { throw "missing '$w' in: $got" } }
    if ($got -match 'pol Other') { throw "a policy entry that is not Windows Time was taken: $got" }
    $Did.Clear(); $script:Cfg = @{ TimeService = @{} }; Set-TimeService; if ($Did.Count) { throw "without TimeService: $($Did -join ' | ')" }
} finally { Remove-Item -LiteralPath $pol -Force -ErrorAction SilentlyContinue }
'Windows Time: the README''s sources, polling, serving and logging are set, time policies go'
