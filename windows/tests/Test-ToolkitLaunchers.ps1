# Removing a backdoor switches off only what starts that very file, and never what the README keeps: a fake svchost.exe
# must not take the services of the real one with it, and a required service or program that listens is only reported.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitLaunchers.ps1   (no admin rights; stand-in cmdlets, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Launchers and listeners: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-launch-$PID"; [void][IO.Directory]::CreateDirectory($TestDrive)
. $P\Common.ps1; . ([scriptblock]::Create((Get-ToolkitSource))); Initialize-Toolkit; Set-TestRoots $TestDrive
function Expect($What, $Got, $Want) { if ("$Got" -ne "$Want") { throw "${What}: got '$Got', want '$Want'" } }
$script:Did = [Collections.Generic.List[string]]::new()
function Get-Process { [CmdletBinding()] param($Id) @($script:Procs | Where-Object { -not $Id -or $_.Id -eq $Id }) }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName, $Filter)
    if ($ClassName -eq 'Win32_Service') { return @($script:Svcs) }
    if ($ClassName -eq 'Win32_Process') { return @($script:Procs | Where-Object { -not $Filter -or $Filter -eq "ProcessId=$($_.Id)" } | ForEach-Object { [pscustomobject]@{ ProcessId = $_.Id; ParentProcessId = $_.Parent; CommandLine = $_.Cmd; ExecutablePath = $_.Path } }) } }
function Get-ScheduledTask { [CmdletBinding()] param() @($script:Tasks) }
function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name, $LiteralPath) if ($Path -eq 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') { $script:Run } }
function Get-NetTCPConnection { [CmdletBinding()] param($State) @($script:Procs | Where-Object { $_.Port } | ForEach-Object { [pscustomobject]@{ LocalPort = $_.Port; OwningProcess = $_.Id; LocalAddress = '0.0.0.0' } }) }
function Get-AuthenticodeSignature { [CmdletBinding()] param($LiteralPath) [pscustomobject]@{ Status = 'NotSigned' } }
function Stop-Process { [CmdletBinding()] param($Id, [switch]$Force) $script:Did.Add("kill $Id") }
function Stop-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$Force) $script:Did.Add("stop $Name") }
function sc.exe { $script:Did.Add("sc $args"); $global:LASTEXITCODE = 0 }
function Unregister-ScheduledTask { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $Confirm) process { $script:Did.Add("task $($InputObject.TaskName)") } }
function Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) $script:Did.Add("run $Name") }
function Move-ToQuarantine($Path) { $script:Did.Add("quarantine $Path") }
function Start-Sleep { [CmdletBinding()] param($Seconds, $Milliseconds) }
function New-Svc($Name, $Path, $ProcId = 0) { [pscustomobject]@{ Name = $Name; DisplayName = $Name; PathName = $Path; ProcessId = $ProcId; ServiceType = 'Own Process' } }
function New-Task($Name, $Exe, $Arg = '') { [pscustomobject]@{ TaskPath = '\'; TaskName = $Name; Actions = @([pscustomobject]@{ Execute = $Exe; Arguments = $Arg }) } }
function New-Proc($Id, $Path, $Cmd, $Port, $Parent = 0) { [pscustomobject]@{ Id = $Id; ProcessName = [IO.Path]::GetFileNameWithoutExtension($Path); Path = $Path; Cmd = $Cmd; Port = $Port; Parent = $Parent } }
function Reset($c = @{}) { $script:Did.Clear(); $script:Out.Clear(); $script:Procs = @(); $script:Svcs = @(); $script:Tasks = @(); $script:Run = $null
    $script:Cfg = @{ ForensicsDone = $true; CriticalServices = @(); RequiredApps = @(); KeepPaths = @(); Shares = @() }; foreach ($k in $c.Keys) { $script:Cfg[$k] = $c[$k] } }
try {
    $w = $env:windir
    # a fake svchost.exe in C:\Windows: the services of the real one stay
    Reset; $script:Svcs = @('Dnscache', 'EventLog', 'ProfSvc', 'TermService' | ForEach-Object { New-Svc $_ "$w\System32\svchost.exe -k netsvcs -p" })
    $script:Tasks = @(New-Task 'Nightly' 'C:\Program Files\Contoso\update-agent.exe' '/q')
    Remove-Backdoor "$w\svchost.exe"; Expect 'fake svchost.exe' ($Did -join '; ') "quarantine $w\svchost.exe"
    $Did.Clear(); Remove-Backdoor "$w\agent.exe"; Expect 'agent.exe beside update-agent.exe' ($Did -join '; ') "quarantine $w\agent.exe"
    if (-not (Test-StartsFile 'cmd.exe /c "cd C:\Windows && nvhost9.exe -l"' "C:\Windows\nvhost9.exe")) { throw 'a bare name after another command is not seen' }
    # what does start it goes
    Reset; $script:Svcs = @(New-Svc 'HostSvc' "`"$w\nvhost.exe`" -l"); $script:Tasks = @(New-Task 'Up' "$w\nvhost.exe"); $script:Run = [pscustomobject]@{ Nv = "$w\nvhost.exe"; Other = 'C:\x\y.exe' }
    Remove-Backdoor "$w\nvhost.exe"
    Expect 'real launchers' ($Did -join '; ') "stop HostSvc; sc config HostSvc start= disabled; task Up; run Nv; quarantine $w\nvhost.exe"

    # which command lines start a file
    foreach ($c in @(
        @("$w\System32\svchost.exe -k NetworkService", "$w\svchost.exe", $false), @("%SystemRoot%\svchost.exe", "$w\svchost.exe", $true), @("\SystemRoot\svchost.exe", "$w\svchost.exe", $true),
        @('svchost.exe -k x', "$w\svchost.exe", $false), @("`"$w\agent.exe`" /q", "$w\agent.exe", $true), @('C:\Program Files\Contoso\update-agent.exe /q', "$w\agent.exe", $false),
        @('C:\Program Files\Contoso\my agent.exe /q', "$w\agent.exe", $false), @('cmd.exe /c agent.exe', "$w\agent.exe", $true), @("$w\System32\cmd.exe /c $w\agent.exe", "$w\agent.exe", $true),
        @("$w\agent.exe.config", "$w\agent.exe", $false), @('powershell -File C:\ProgramData\a\x.ps1', 'C:\ProgramData\a\x.ps1', $true))) { Expect "starts: $($c[0])" (Test-StartsFile $c[0] $c[1]) $c[2] }

    # listeners: a critical service, a required program and a kept path are reported, a planted script goes
    Reset @{ CriticalServices = @('InventoryWeb'); RequiredApps = @('HFS'); KeepPaths = @('C:\Kept') }
    $script:Svcs = @((New-Svc 'InventoryWeb' '"C:\Program Files\nodejs\node.exe" C:\Apps\Inventory\server.js' 41), (New-Svc 'Wrapped' 'C:\Program Files\nssm\nssm.exe' 50))
    $script:Cfg.CriticalServices += 'Wrapped'
    $script:Procs = @((New-Proc 41 'C:\Program Files\nodejs\node.exe' 'node C:\Apps\Inventory\server.js' 3000), (New-Proc 42 'C:\HFS\hfs.exe' 'C:\HFS\hfs.exe' 8080),
        (New-Proc 43 'C:\Python\python.exe' 'python C:\Kept\job.js' 9000), (New-Proc 44 'C:\Program Files\nodejs\node.exe' 'node C:\Apps\Other\w.js' 9001 50),
        (New-Proc 45 "$w\System32\WindowsPowerShell\v1.0\powershell.exe" 'powershell -File C:\ProgramData\upd\b.ps1' 4444))
    Show-Listeners 1 0
    Expect 'listeners' ($Did -join '; ') 'kill 45; quarantine C:\ProgramData\upd\b.ps1'
    foreach ($n in '3000', '8080', '9000', '9001') { if (-not ($Out -match "Listener to check: \? +$n")) { throw "kept listener $n not reported: $($Out -join ' | ')" } }
    # the same guard when the file is found another way
    $Did.Clear(); Remove-Backdoor 'C:\Apps\Inventory\server.js'; Remove-Backdoor 'C:\HFS\hfs.exe'; Expect 'kept files' ($Did -join '; ') ''
    if (-not ($Out -match 'Kept, check it: C:\\Apps\\Inventory\\server\.js is started by the required service InventoryWeb')) { throw 'no word about the kept file' }
    'Launchers and listeners: only what starts the file is switched off; required services, programs and kept paths are reported'
} finally { [IO.Directory]::Delete($TestDrive, $true) }
