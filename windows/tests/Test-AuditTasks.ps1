# Check of Full-Audit.ps1's scheduled tasks under \Microsoft\: one that runs a script, DLL or program from outside Windows is
# flagged however its command is written; the tasks Windows itself has there stay quiet.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditTasks.ps1   (no admin rights, changes nothing)
param([string]$Audit = (Join-Path (Split-Path $PSScriptRoot) 'Full-Audit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Audit, [ref]$null, [ref]$null)
foreach ($n in 'Test-OutsidePath', 'Get-OutsidePaths', 'Failed', 'FR') {
    $f = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
    if ($f) { . ([scriptblock]::Create($f.Extent.Text)) } }
$loop = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.ForEachStatementAst] -and "$($args[0].Condition)" -eq 'Get-ScheduledTask' }, $true) | Select-Object -First 1
if (-not $loop) { throw 'scheduled task loop not found in Full-Audit.ps1' }
foreach ($v in @('windir', 'C:\Windows'), @('SystemRoot', 'C:\Windows'), @('ProgramFiles', 'C:\Program Files'), @('CommonProgramFiles', 'C:\Program Files\Common Files'), @('ProgramData', 'C:\ProgramData'), @('systemdrive', 'C:')) { Set-Item "env:$($v[0])" $v[1] }
function W($t) { }
function F($t) { $script:flags += "$t" }
function Get-ScheduledTask { $script:tasks }
function Run([object[]]$Actions) {
    $i = 0
    $script:tasks = foreach ($a in $Actions) { $i++
        [pscustomobject]@{ TaskPath = '\Microsoft\Windows\Example\'; TaskName = "T$i"; State = 'Ready'; Triggers = @(); Principal = [pscustomobject]@{ UserId = 'SYSTEM'; RunLevel = 'Highest' }
            Actions = @([pscustomobject]@{ Execute = $a[0]; Arguments = $a[1]; WorkingDirectory = $a[2]; ClassId = $null }) } }
    $script:flags = @()
    . ([scriptblock]::Create($loop.Extent.Text))
}
$bad = @(
    @('%windir%\system32\cmd.exe', '/c C:\ProgramData\agent.bat'), @('%windir%\system32\rundll32.exe', 'C:\ProgramData\agent.dll,Start'),
    @('C:\Tools\agent.exe', ''), @('C:\Windows\agent.exe', ''), @('%SystemRoot%\System32\rundll32.exe', 'javascript:example'),
    @('%windir%\system32\cmd.exe', '/q /c start agent'), @('%windir%\system32\sc.exe', 'start x \\192.0.2.7\s\a.exe'),
    @('%windir%\system32\cmd.exe', '/c %windir%\system32\ok.cmd & powershell -File a.ps1'), @('%windir%\system32\conhost.exe', 'run.bat', '%ProgramData%\x'),
    @('powershell.exe', '-File a.ps1 # MpCmdRun'), @('nc.exe', '-h'))
Run $bad
for ($i = 1; $i -le $bad.Count; $i++) { if (-not ($script:flags -match "\\T$i -> ")) { throw "not flagged: $($bad[$i - 1] -join ' ')" } }
Run @(
    @('"%ProgramFiles%\Windows Media Player\wmpnscfg.exe"', ''), @('%systemroot%\system32\cmd.exe', '/d /c %systemroot%\system32\silcollector.cmd publish'), @('%systemroot%\System32\sc.exe', 'start wuauserv'),
    @('%windir%\system32\bcdboot.exe', '%windir% /sysrepair'), @('%windir%\system32\cleanmgr.exe', '/autocleanstoragesense /d %systemdrive%'), @('%windir%\system32\compattelrunner.exe', '-m:appraiser.dll -f:DoScheduledTelemetryRun'),
    @('%windir%\system32\rundll32.exe', '%windir%\system32\AppxDeploymentClient.dll,AppxPreStageCleanupRunTask'), @('%windir%\system32\rundll32.exe', '/d acproxy.dll,PerformAutochkOperations'), @('BthUdTask.exe', '$(Arg0)'),
    @('sc.exe', 'config upnphost start= auto'), @('C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2110.6-0\MpCmdRun.exe', 'Scan -ScheduleJob -ScanTrigger 55'),
    @('%CommonProgramFiles%\Microsoft Shared\ClickToRun\OfficeC2RClient.exe', '/installupdatesdx'), @('%windir%\system32\sync.exe', ''), @('%SystemRoot%\System32\dsregcmd.exe', '/checkrecovery'))
if ($script:flags) { throw "a task of Windows itself flagged: $($script:flags -join ' | ')" }
'Full-Audit tasks: programs, DLLs and scripts outside Windows flagged under \Microsoft\, stock tasks left'
