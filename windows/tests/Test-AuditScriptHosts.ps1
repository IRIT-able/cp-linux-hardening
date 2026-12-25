# Check of Full-Audit.ps1's listeners and script hosts: a script host that listens is flagged with its command line, every listener
# of a port is listed, and a background PowerShell or wscript that runs a file outside Windows is flagged; the audit itself is not.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditScriptHosts.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$src = Get-Content -LiteralPath $Audit -Raw
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Test-OutsidePath', 'Get-OutsidePaths', 'Get-HostRisk', 'Failed') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$rx = [regex]::Match($src, '(?m)^\$ScriptHostRx = .*$'); if ($rx.Success) { . ([scriptblock]::Create($rx.Value)) }
$net = [regex]::Match($src, '(?ms)^\$procs = @\{\};.*?(?=^Get-NetTCPConnection -State Established)')
$run = [regex]::Match($src, "(?ms)^W '  --- Processes outside C:.*?(?=^# -{20,})")
if (-not $net.Success -or -not $run.Success) { throw 'listener or process block not found in Full-Audit.ps1' }
$env:windir = 'C:\Windows'
function W($t) { $script:out += "$t" }
function F($t) { $script:flags += "$t" }
function Sig { 'Valid|x' }; function SigStatus { 'Valid' }
function Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid' } }
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; $s32 = 'C:\Windows\System32'; $t0 = Get-Date
$list = @(@(10, 0, 'svchost', "$s32\svchost.exe", "$s32\svchost.exe -k RPCSS"), @(11, 10, 'powershell', $ps, "$ps -File C:\ProgramData\x.ps1"), @(12, 10, 'agent', 'C:\ProgramData\agent.exe', 'C:\ProgramData\agent.exe'),
    @(13, 10, 'wscript', "$s32\wscript.exe", """$s32\wscript.exe"" C:\Users\Public\j.vbs"), @(14, 10, 'cmd', "$s32\cmd.exe", "$s32\cmd.exe"), @(15, 10, 'rundll32', "$s32\rundll32.exe", "$s32\rundll32.exe $s32\shell32.dll,Control_RunDLL"),
    @(16, 10, 'CCSClient', 'C:\CyberPatriot\CCSClient.exe', 'C:\CyberPatriot\CCSClient.exe'), @(17, 16, 'cmd', "$s32\cmd.exe", "$s32\cmd.exe /c C:\CyberPatriot\check.bat"), @(20, 10, 'cmd', "$s32\cmd.exe", "$s32\cmd.exe /c C:\Users\ann\Desktop\audit.cmd"), @($PID, 20, 'powershell', $ps, "$ps -File C:\Users\ann\Desktop\Full-Audit.ps1"))
function Get-Process { foreach ($x in $list) { [pscustomobject]@{ Id = $x[0]; ProcessName = $x[2]; Path = $x[3] } } }
function Get-CimInstance { foreach ($x in $list) { [pscustomobject]@{ ProcessId = $x[0]; ParentProcessId = $x[1]; Name = "$($x[2]).exe"; CommandLine = $x[4]; CreationDate = $t0 } } }
function Get-NetTCPConnection { foreach ($x in @(4444, '0.0.0.0', 11), @(135, '0.0.0.0', 10), @(135, '10.0.0.5', 12), @(8080, '0.0.0.0', 16)) { [pscustomobject]@{ LocalPort = $x[0]; LocalAddress = $x[1]; OwningProcess = $x[2] } } }
function Get-NetUDPEndpoint { }
$script:out = @(); $script:flags = @()
. ([scriptblock]::Create($net.Value))
if (@($script:out -match '  LISTEN 135 ').Count -ne 2) { throw "listeners on port 135: $($script:out -join ' | ')" }
$want = 'Listener 135 agent C:\ProgramData\agent.exe', "Listener 4444 powershell (a script host) runs: $ps -File C:\ProgramData\x.ps1"
if (($script:flags -join '|') -ne ($want -join '|')) { throw "listener flags: $($script:flags -join ' | ')" }
$script:out = @(); $script:flags = @()
. ([scriptblock]::Create($run.Value))
$got = @($script:flags -match '^Script host ' -replace ' : .*$')
if (($got -join '|') -ne 'Script host powershell.exe runs C:\ProgramData\x.ps1|Script host wscript.exe runs C:\Users\Public\j.vbs') { throw "script hosts: $($got -join ' | ')" }
if (-not ($script:out -match 'cmd\.exe 14, started by svchost\.exe: ') -or ($script:out -match 'Full-Audit\.ps1|audit\.cmd')) { throw "script host list: $($script:out -join ' | ')" }
if (-not (Get-HostRisk 'powershell.exe -NoP -enc AAAA') -or (Get-HostRisk 'powershell.exe -NoProfile -ExecutionPolicy Bypass')) { throw 'Get-HostRisk: encoded command' }
# a command line of several lines: a folder step ("..") after a line break must not keep the audit busy for ever
$fns = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -in 'Test-OutsidePath', 'Get-OutsidePaths', 'Get-HostRisk' }, $true) | ForEach-Object { $_.Extent.Text }) -join "`n"
$sh = [powershell]::Create(); $null = $sh.AddScript("$fns`nGet-HostRisk `$args[0]").AddArgument("powershell -Command cd C:\work`nrun\sub\..\..\x"); $h = $sh.BeginInvoke()
if (-not $h.AsyncWaitHandle.WaitOne(20000)) { [Console]::Error.WriteLine('Get-HostRisk does not end on a command line with line breaks'); [Environment]::Exit(1) }
if ("$($sh.EndInvoke($h))" -notmatch '^runs C:\\work') { throw 'Get-HostRisk: command line with line breaks' }
'Full-Audit script hosts: listening and background script hosts flagged with their command line, every listener listed'
