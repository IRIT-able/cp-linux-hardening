# CP-Run.ps1 -Audit shows what the run would do: it asks the run's own functions about shares, tasks, services, files and
# accounts, and changes nothing. The audit part of the script runs here against a machine that exists only in memory.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-CpRunAudit.ps1   (no admin rights; stand-in cmdlets, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Audit: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'; $me0 = $env:USERNAME
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-audit-$PID"; [void][IO.Directory]::CreateDirectory($TestDrive)
. $P\Common.ps1; . ([scriptblock]::Create((Get-ToolkitSource))); . $P\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive
$tree = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $Toolkit) 'CP-Run.ps1'), [ref]$null, [ref]$null)
$part = $tree.FindAll({ $args[0] -is [System.Management.Automation.Language.IfStatementAst] -and "$($args[0].Clauses[0].Item1)" -eq '$Audit' }, $false) | Sort-Object { $_.Extent.Text.Length } | Select-Object -Last 1
if (-not $part) { throw 'the audit part of CP-Run.ps1 was not found' }
$body = [scriptblock]::Create(($part.Clauses[0].Item2.Extent.Text.Trim().TrimStart('{').TrimEnd('}') -replace '(?m)^\s*exit\s*$', ''))
function Read-Host { }
function Get-SmbShare { [CmdletBinding()] param() [pscustomobject]@{ Name = 'C$'; Path = 'C:\'; Special = $true }; [pscustomobject]@{ Name = 'S$'; Path = 'C:\Odd'; Special = $false }; [pscustomobject]@{ Name = 'Plans'; Path = 'C:\Plans'; Special = $false } }
function New-TestTask($Path, $Name, $Arguments, $User) { [pscustomobject]@{ TaskPath = $Path; TaskName = $Name; Principal = [pscustomobject]@{ LogonType = 'Password'; UserId = $User }; Actions = @([pscustomobject]@{ Execute = 'powershell.exe'; Arguments = $Arguments }) } }
function Get-ScheduledTask { [CmdletBinding()] param() New-TestTask '\' 'nightly' '-File C:\Jobs\n.ps1' 'job'; New-TestTask '\Microsoft\Windows\Example\' 'hidden' '-File C:\ProgramData\x.ps1' ''; New-TestTask '\Microsoft\Windows\Example\' 'stock' '-File %windir%\system32\a.ps1' '' }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName) if ($ClassName -eq 'Win32_Service') { foreach ($s in @('ExampleDb', 'C:\Program Files\Db\db.exe', '.\svc_db', 'Auto'), @('ScreenConnect Client', 'C:\Program Files\SC\sc.exe', 'LocalSystem', 'Auto'), @('PDQ Deploy', 'C:\Program Files\PDQ\p.exe', 'LocalSystem', 'Auto'), @('Zabbix Agent', 'C:\Program Files\Z\z.exe', 'LocalSystem', 'Disabled')) {
    [pscustomobject]@{ Name = $s[0]; DisplayName = $s[0]; PathName = $s[1]; StartName = $s[2]; State = $(if ($s[3] -eq 'Disabled') { 'Stopped' } else { 'Running' }); StartMode = $s[3]; ServiceType = 'Own Process' } } } }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) if ($Path -like '*\Winlogon') { [pscustomobject]@{ AutoAdminLogon = '1'; DefaultUserName = 'ann'; DefaultPassword = 'Sample-1' } } }
function New-TestHit($Why, $Path) { [pscustomobject]@{ Why = $Why; File = [pscustomobject]@{ FullName = $Path; Name = (Split-Path $Path -Leaf); BaseName = 'x' }; Line = 'bob:x' } }
function Get-ScanRoots { }; function Get-BadFileHits { New-TestHit 'media' 'C:\Odd\a.mp3'; New-TestHit 'name' 'C:\Odd\mimikatz.zip'; New-TestHit 'type' 'C:\Odd\setup.exe' }
function Get-IisRoots { }; function Get-SensitiveHits { }; function Get-CredentialDumps { New-TestHit '' 'C:\ProgramData\out.txt'; New-TestHit '' 'C:\Plans\list.txt' }
foreach ($n in 'Get-RunEntries', 'Get-StartupItems', 'Get-WmiPersistence', 'Get-IfeoDebuggers', 'Get-AccessibilityFakes', 'Get-Listeners', 'Show-Listeners', 'Get-ExtraFindings') { Set-Item "function:$n" { } }
function Need($Rx) { if (-not ($Out -match $Rx)) { throw "the audit does not say: $Rx`n$($Out -join "`n")" } }
function NeedNot($Rx) { if ($Out -match $Rx) { throw "the audit says: $($Out -match $Rx -join ' | ')" } }
try {
    New-FakeHost -Current 'alice' -Users 'alice', 'bob', 'svc_db', 'job', 'mal' -Admins 'alice', 'svc_db', 'bob'
    $script:Cfg = @{ Admins = @('alice'); Users = @('bob'); CriticalServices = @('ExampleDb'); RequiredApps = @('PDQ Deploy'); KeepPaths = @('C:\Jobs'); KeepShares = @('Plans'); Shares = @(@{ Name = 'Plans'; Path = 'C:\Plans' }); ForensicsDone = $true; Fix = @(); RemoteDesktop = 'leave' }
    $script:KeepShares = '^([A-Z]\$|ADMIN\$|Plans)$'
    $Config = 'x'; $before = (Get-FakeState) -join "`n"; . $body
    if (((Get-FakeState) -join "`n") -ne $before -or ($W.Calls -match 'Local|net |sc\.exe|Service')) { throw "the audit changed something: $($W.Calls -join '; ')" }
    Need 'Not in the README \(would be removed\): mal'; Need 'would be kept because the required service ExampleDb.*: svc_db'; Need 'would be kept because the required task .*: job'
    Need 'would be demoted\): bob'; NeedNot 'demoted\): svc_db'
    Need 'Would be removed: share S\$'; NeedNot 'share (C\$|Plans)'
    Need 'Would be deleted: task .*hidden'; NeedNot 'deleted: task .*(stock|nightly)'
    Need 'Would be disabled: ScreenConnect Client.*remote management agent'; NeedNot '(PDQ Deploy|Zabbix Agent).*remote management agent'
    Need "automatic logon .*'ann'"; Need "stored for automatic logon \('Sample-1'\)"
    Need 'Would be deleted: \[media\]'; Need 'Would be quarantined: \[name\]'; Need 'Kept, reported: \[type\]'
    Need 'Would be quarantined: account name .*out\.txt'; Need 'Reported only: account name .*list\.txt'
    if (-not $Cfg.ForensicsDone) { throw 'the audit left ForensicsDone switched off' }
    'Audit: shares, tasks, services, files and accounts are judged as the run judges them, and nothing is changed'
} finally { $env:USERNAME = $me0; [IO.Directory]::Delete($TestDrive, $true) }
