# Autoruns, tasks, services, shares, WMI and the hosts file: what the README keeps stays and is reported, a program behind a
# Windows host (cmd /c x.exe, rundll32 x.dll) or a second task action is found, and the run never ends its own process.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitAutoruns.ps1   (no admin rights; stand-in cmdlets, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Autoruns: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-auto-$PID"; [void][IO.Directory]::CreateDirectory("$TestDrive\q")
. $P\Common.ps1; . ([scriptblock]::Create((Get-ToolkitSource))); Initialize-Toolkit; Set-TestRoots $TestDrive, (Join-Path ([IO.Path]::GetTempPath()) "cp-hive-$PID"); $script:SigCache = @{}
function Expect($What, $Got, $Want) { if ("$Got" -ne "$Want") { throw "${What}: got '$Got', want '$Want'" } }
$script:Did = [Collections.Generic.List[string]]::new()
function Set-Config($c = @{}) { $script:Did.Clear(); $script:Out.Clear(); $script:Cfg = @{ ForensicsDone = $true; CriticalServices = @(); RequiredApps = @(); KeepPaths = @(); Shares = @(); KeepShares = @() }; foreach ($k in $c.Keys) { $script:Cfg[$k] = $c[$k] } }
function New-Task($Path, $Name, $Exe, $Arg = '') { [pscustomobject]@{ TaskPath = $Path; TaskName = $Name; Actions = @([pscustomobject]@{ Execute = $Exe; Arguments = $Arg }) } }
function New-Svc($Name, $Path, $ProcId = 0) { [pscustomobject]@{ Name = $Name; DisplayName = $Name; PathName = $Path; ProcessId = $ProcId; ServiceType = 'Own Process' } }
function Run($Cmd, $Name = 'x') { Test-SuspectRun ([pscustomobject]@{ Name = $Name; Cmd = $Cmd }) }
function Stop-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$Force) $script:Did.Add("stop $Name") }
function sc.exe { $script:Did.Add("sc $($args[0]) $($args[1])"); $global:LASTEXITCODE = 0 }
function Stop-Process { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $Id, [switch]$Force) process { $script:Did.Add("kill $(if ($Id) { $Id } else { $InputObject.Id })") } }
function Move-ToQuarantine($Path) { $script:Did.Add("quarantine $Path") }
function Start-Sleep { [CmdletBinding()] param([Parameter(Position = 0)]$Seconds, $Milliseconds) }
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; $s32 = 'C:\Windows\System32'
try {
    # a service that runs a script through powershell.exe: this very run shares that program and must survive
    Set-Config
    function Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)]$ClassName, $Filter)
        if ($ClassName -eq 'Win32_Service') { return New-Svc 'UpdSvc' "$ps -NoProfile -File C:\ProgramData\upd\beacon.ps1" 700001 }
        [pscustomobject]@{ ProcessId = $PID; ParentProcessId = 700009; ExecutablePath = $ps; CommandLine = "$ps -File CP-Run.ps1" }
        [pscustomobject]@{ ProcessId = 700009; ParentProcessId = 4; ExecutablePath = $ps; CommandLine = 'powershell' }
        [pscustomobject]@{ ProcessId = 700001; ParentProcessId = 4; ExecutablePath = $ps; CommandLine = 'powershell' }
        [pscustomobject]@{ ProcessId = 700002; ParentProcessId = 700001; ExecutablePath = $ps; CommandLine = "$ps -File C:\ProgramData\upd\beacon.ps1" }
        [pscustomobject]@{ ProcessId = 700003; ParentProcessId = 4; ExecutablePath = $ps; CommandLine = 'powershell -File C:\other.ps1' } }
    Remove-SuspectServices
    Expect 'service through powershell.exe' ($Did -join '; ') 'stop UpdSvc; sc config UpdSvc; sc delete UpdSvc; kill 700001; kill 700002; quarantine C:\ProgramData\upd\beacon.ps1'

    # what the README keeps
    Set-Config @{ RequiredApps = @('Slack', 'Zoom', 'Google Chrome', 'Nightly Report'); KeepPaths = @('C:\Scripts'); Shares = @(@{ Name = 'Ops'; Path = 'D:\Ops' }); DisableOneDrive = $false }
    foreach ($c in 'C:\Users\ann\AppData\Local\slack\slack.exe --startup', '"C:\Users\ann\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background', 'C:\Users\ann\AppData\Local\Google\Chrome\Application\chrome.exe', 'C:\Scripts\agent.exe') { Expect "kept autorun $c" (Run $c) $false }
    Expect 'kept autorun by its exact name' (Run 'C:\ProgramData\r.cmd' 'Nightly Report') $false
    Expect 'task with a script under KeepPaths' (Test-SuspectTask (New-Task '\' 'backup' 'powershell.exe' '-File C:\Scripts\nightly-backup.ps1')) $false
    Expect 'task with a script in a README share' (Test-SuspectTask (New-Task '\' 'ops' 'powershell.exe' '-File D:\Ops\ops.ps1')) $false
    Expect 'service under KeepPaths' (Test-SuspectService (New-Svc 'agent' 'C:\Scripts\agent.exe')) $false
    Expect 'kept file beside a planted one' (Run 'cmd /c C:\Scripts\a.cmd & C:\ProgramData\b.exe') $true
    Expect 'a script that borrows a program name' (Run 'powershell -File C:\ProgramData\Google Chrome\update.ps1') $true
    Remove-LaunchTarget 'cmd /c C:\Scripts\a.cmd & C:\ProgramData\b.exe'; Expect 'quarantine beside a kept file' ($Did -join '; ') 'quarantine C:\ProgramData\b.exe'
    $Cfg.DisableOneDrive = $true; Expect 'OneDrive the README does not need' (Run 'C:\Users\ann\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background') $true
    foreach ($c in 'C:\Program Files\FreeFileSync\RealTimeSync.exe', '"C:\Program Files\Sync\sync.exe"', "$s32\SecurityHealthSystray.exe", "$s32\rundll32.exe $s32\x.dll,Start") { Expect "ordinary autorun $c" (Run $c) $false }

    # behind a Windows program, or as the second action
    Set-Config
    foreach ($c in "$s32\cmd.exe /c start /b C:\ProgramData\upd\svc.exe", "$s32\rundll32.exe C:\ProgramData\upd\helper.dll,Start", "$s32\conhost.exe --headless C:\ProgramData\upd\svc.exe", '%SystemRoot%\explorer.exe %ProgramData%\upd\svc.exe', 'C:\Tools\nc.exe -l 4444') {
        Expect "autorun $c" (Run $c) $true; Expect "service $c" (Test-SuspectService (New-Svc 'x' $c)) $true }
    $two = New-Task '\' 't' '%windir%\system32\defrag.exe' '-c'; $two.Actions += [pscustomobject]@{ Execute = 'C:\ProgramData\upd\svc.exe'; Arguments = '' }
    Expect 'second action of a task' (Test-SuspectTask $two) $true
    Expect 'dll behind rundll32' ((Get-LaunchPaths "$s32\rundll32.exe C:\ProgramData\upd\helper.dll,Start") -join ';') 'C:\ProgramData\upd\helper.dll'
    Expect 'extension inside a folder name' ((Get-LaunchPaths 'C:\sites\example.com\app\run.exe -x') -join ';') 'C:\sites\example.com\app\run.exe'

    # tasks under \Microsoft\
    $m = '\Microsoft\Windows\UpdateOrchestrator\'
    foreach ($t in @((New-Task $m 'Refresh' 'powershell.exe' '-w hidden -File C:\ProgramData\x.ps1'), (New-Task $m 'R2' 'C:\ProgramData\upd\svc.exe'), (New-Task $m 'R3' 'powershell.exe' '-enc SQBFAFgA'), (New-Task $m 'R4' "$s32\cmd.exe" '/c C:\Users\Public\a.bat'))) { Expect "Microsoft task $($t.TaskName)" (Test-SuspectTask $t) $true }
    foreach ($t in @((New-Task $m 'W1' '%windir%\system32\rundll32.exe' '%windir%\system32\PcaSvc.dll,PcaPatchSdbTask'), (New-Task $m 'W2' '%systemroot%\system32\cscript.exe' '/B /nologo %systemroot%\system32\calluxxprovider.vbs'), (New-Task $m 'W3' '' ''),
        (New-Task '\Microsoft\Windows\SMB\' 'W4' '%windir%\system32\WindowsPowerShell\v1.0\powershell.exe' '-ExecutionPolicy Unrestricted -NonInteractive -NoProfile -WindowStyle Hidden "& %windir%\system32\WindowsPowerShell\v1.0\Modules\SmbShare\DisableUnusedSmb1.ps1 -Scenario Client"'),
        (New-Task '\Microsoft\Windows\Windows Defender\' 'W5' 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MpCmdRun.exe' 'Scan'), (New-Task '\Microsoft\Office\' 'W6' 'C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeC2RClient.exe' '/update'))) { Expect "Windows' own task $($t.TaskName)" (Test-SuspectTask $t) $false }

    # names that start with PS are values like any other
    $script:Removed = @()
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name, $LiteralPath)
        switch -Wildcard ("$Path$LiteralPath") {
            '*\Exclusions\Extensions' { return [pscustomobject]@{ exe = 0; ps1 = 0; psm1 = 0; PSPath = 'x'; PSParentPath = 'x'; PSChildName = 'x'; PSDrive = 'x'; PSProvider = 'x' } }
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' { return [pscustomobject]@{ PSHelper = 'C:\ProgramData\a.exe'; PSPath = 'x'; PSProvider = 'x' } }
            'HKLM:\list\S-1-5-21-1-2-3-1002' { return [pscustomobject]@{ ProfileImagePath = "$TestDrive\bob" } }
            'HKLM:\list\S-1-5-21-1-2-3-1003' { return [pscustomobject]@{ ProfileImagePath = "$TestDrive\cat" } }
            'Registry::HKEY_USERS\S-1-5-21-1-2-3-1002\Software\Microsoft\Windows\CurrentVersion\Run' { return [pscustomobject]@{ Updater = 'C:\ProgramData\upd\svc.exe'; PSPath = 'x' } }
            'Registry::HKEY_USERS\CP_UserHive\Software\Microsoft\Windows\CurrentVersion\RunOnce' { return [pscustomobject]@{ Once = 'C:\ProgramData\upd\once.exe'; PSPath = 'x' } } } }
    function Remove-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name, $LiteralPath) $script:Removed += "$Path$LiteralPath|$Name" }
    Remove-DefenderPolicyExclusions
    Expect 'policy exclusions' (@($Removed | Where-Object { $_ -like '*\Extensions|*' } | ForEach-Object { ($_ -split '\|')[1] }) -join ',') 'exe,ps1,psm1'
    function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path) if ($Path -like '*ProfileList') { foreach ($n in 1002, 1003) { [pscustomobject]@{ PSChildName = "S-1-5-21-1-2-3-$n"; PSPath = "HKLM:\list\S-1-5-21-1-2-3-$n" } } } }
    function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) if ("$Path" -like 'Registry::*') { return "$Path" -like '*-1002\Software' }; Microsoft.PowerShell.Management\Test-Path -LiteralPath "$Path$LiteralPath" }
    $script:Reg = @(); function reg.exe { $script:Reg += "$args"; $global:LASTEXITCODE = 0 }
    [void][IO.Directory]::CreateDirectory("$TestDrive\cat"); [IO.File]::WriteAllText("$TestDrive\cat\NTUSER.DAT", 'x')
    $runs = @(Get-RunEntries)
    Expect 'autoruns, other users included' (($runs | ForEach-Object { "$($_.User):$($_.Name)" }) -join ',') ':PSHelper,bob:Updater,cat:Once'
    if ($Reg[0] -match '\\cat\\' -or $Reg[-1] -ne 'unload HKU\CP_UserHive') { throw "reading loads a copy of the profile and unloads it: $($Reg -join ' | ')" }
    $script:Removed = @(); $script:Reg = @(); $runs | ForEach-Object { Remove-RunEntry $_ }
    Expect 'autorun removal' ($Removed -join ' ; ') 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|PSHelper ; Registry::HKEY_USERS\S-1-5-21-1-2-3-1002\Software\Microsoft\Windows\CurrentVersion\Run|Updater ; Registry::HKEY_USERS\CP_UserHive\Software\Microsoft\Windows\CurrentVersion\RunOnce|Once'
    if ($Reg[0] -notmatch '\\cat\\NTUSER\.DAT$') { throw 'the removal must load the real profile' }

    # shares and WMI under a borrowed name
    Set-Config @{ KeepShares = @('Dept') }; $script:KeepShares = '^([A-Z]\$|ADMIN\$|IPC\$|print\$|NETLOGON|SYSVOL|Dept)$'
    foreach ($x in @(@('C$', 'C:\', $true, $true), @('E$', 'E:\', $false, $true), @('S$', 'C:\Shares\Private', $false, $false), @('NETLOGON', 'C:\n', $false, $false), @('Dept', 'C:\Dept', $false, $true), @('Data$', 'C:\d', $false, $false), @('ADMIN$', 'C:\Windows', $true, $true))) {
        Expect "share $($x[0]) -> $($x[1])" (Test-KeptShare ([pscustomobject]@{ Name = $x[0]; Path = $x[1]; Special = $x[2] })) $x[3] }
    $script:IsDC = $true; Expect 'NETLOGON on a domain controller' (Test-KeptShare ([pscustomobject]@{ Name = 'NETLOGON'; Path = 'C:\n'; Special = $false })) $true; $script:IsDC = $false
    function Get-CimInstance { [CmdletBinding()] param($Namespace, [Parameter(Position = 0)]$ClassName)
        $c = { param($n) [pscustomobject]@{ CimClassName = $n } }
        switch ($ClassName) {
            '__EventFilter' { [pscustomobject]@{ Name = 'BVTFilter'; Query = 'q' }; [pscustomobject]@{ Name = 'SCM Event Log Filter'; Query = 'q' } }
            '__EventConsumer' { [pscustomobject]@{ Name = 'BVTConsumer'; CommandLineTemplate = 'C:\x.exe'; CimClass = (& $c 'CommandLineEventConsumer') }; [pscustomobject]@{ Name = 'SCM Event Log Consumer'; CimClass = (& $c 'NTEventLogEventConsumer') }
                [pscustomobject]@{ Name = 'SCM Event Log Consumer'; CommandLineTemplate = 'C:\y.exe'; CimClass = (& $c 'CommandLineEventConsumer') } }
            '__FilterToConsumerBinding' { [pscustomobject]@{ Filter = '__EventFilter (Name = "BVTFilter")'; Consumer = 'CommandLineEventConsumer (Name = "BVTConsumer")' }; [pscustomobject]@{ Filter = '__EventFilter (Name = "SCM Event Log Filter")'; Consumer = 'NTEventLogEventConsumer (Name = "SCM Event Log Consumer")' }
                [pscustomobject]@{ Filter = '__EventFilter (Name = "SCM Event Log Filter")'; Consumer = 'CommandLineEventConsumer (Name = "SCM Event Log Consumer")' } } } }
    Expect 'WMI subscriptions' ((Get-WmiPersistence | ForEach-Object { $_.Kind }) -join ',') 'binding,binding,filter,CommandLineEventConsumer,CommandLineEventConsumer'

    # a hidden hosts file is cleaned like any other, with a copy kept; localhost lines stay
    function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) Microsoft.PowerShell.Management\Test-Path -LiteralPath "$Path$LiteralPath" }
    function Join-Path($a, $b) { "$($a -replace '^C:\\cp-quarantine$', "$TestDrive\q")\$b" }
    function New-Item { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $ItemType, [switch]$Force) }
    function ipconfig { }
    foreach ($attr in 'Normal', 'Hidden', 'ReadOnly, Hidden, System') {
        $h = "$TestDrive\hosts"; [IO.File]::WriteAllText($h, "# c`r`n127.0.0.1 localhost`r`n10.9.8.7 update.example.com`r`n"); [IO.File]::SetAttributes($h, $attr)
        Repair-HostsFile $h; $t = [IO.File]::ReadAllText($h)
        if ($t -match 'update\.example' -or $t -notmatch '(?m)^127\.0\.0\.1 localhost') { throw "hosts file ($attr) not cleaned: $t" }
        $Out.Clear(); Repair-HostsFile $h; if ($Out -match '^\[') { throw "hosts file ($attr): a second run is not quiet: $($Out -join ' | ')" }
    }
    $copies = @([IO.Directory]::GetFiles("$TestDrive\q")); if ($copies.Count -ne 3 -or [IO.File]::ReadAllText($copies[0]) -notmatch 'update\.example') { throw "copies of the hosts file: $($copies -join ', ')" }

    # Startup folders: a shortcut to a required program and a file below KeepPaths stay, everything else is still found
    Set-Config @{ RequiredApps = @('Google Chrome', 'LibreOffice'); KeepPaths = @('C:\Users\ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Ops') }
    $sf = 'C:\Users\ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    $links = @{ 'Quick.lnk' = 'C:\Program Files\LibreOffice\program\quickstart.exe'; 'Web.lnk' = 'C:\Program Files\Google\Chrome\Application\chrome.exe --no-startup-window'
        'Google Chrome.lnk' = "$ps -w hidden -File C:\ProgramData\c.ps1"; 'LibreOffice.lnk' = 'C:\Users\Public\x.exe'; 'Broken.lnk' = $null }
    function Get-ShortcutCommand($Path) { $links[(Split-Path $Path -Leaf)] }
    function Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)]$Path, [switch]$Force) foreach ($n in @($links.Keys) + 'Google Chrome.bat', 'desktop.ini', 'Ops\run.cmd') { [pscustomobject]@{ Name = $n; FullName = "$sf\$n" } } }
    Expect 'startup items' ((Get-StartupItems | ForEach-Object { $_.Name } | Sort-Object) -join ',') 'Broken.lnk,Google Chrome.bat,Google Chrome.lnk,LibreOffice.lnk'
    if (@($Out -match '^\[!\] Kept, check it: startup item').Count -ne 3) { throw "kept startup items are not reported: $($Out -join ' | ')" }
    Microsoft.PowerShell.Management\Remove-Item function:Get-ChildItem

    # CP-Run.ps1 -Verify reads only: neither the WMI service nor Defender is touched, a normal run may do both
    function Restart-Service { [CmdletBinding()] param([Parameter(Position = 0)]$Name, [switch]$Force) $script:Did.Add("restart $Name") }; function Test-WmiHealthy { $false }
    foreach ($Verify in $true, $false) {
        $Did.Clear(); [void](Wait-Wmi); Expect "restart of WMI (-Verify: $Verify)" ($Did -join ',') $(if ($Verify) { '' } else { 'restart Winmgmt' })
    }
    foreach ($Verify in $true, $false) {
        Set-Config @{ RemoteDesktop = 'leave' }; $AppCmd = 'x'; $GoodServices = @(); $script:Set = 0
        foreach ($n in 'Wait-Wmi', 'Test-Desired', 'Get-WmiPersistence', 'Get-Service', 'Get-NetFirewallProfile', 'Get-MpComputerStatus', 'Get-MpPreference', 'Get-SmbShare', 'Get-PolFiles', 'Get-ExploitProtectionOff', 'Get-HotFix', 'Get-ItemProperty') { Set-Item "function:$n" { } }
        function Set-MpPreference { $script:Set++ }
        Invoke-FinalCheck; Expect "Defender switched on by the final check (-Verify: $Verify)" $script:Set $(if ($Verify) { 0 } else { 1 })
    }
    $Verify = $false

    # the RDP start program waits until the forensics questions are answered
    Set-Config @{ ForensicsDone = $false }; function Set-Reg($Path, $Name, $Value) { $script:Did.Add("reg $Name") }
    function Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $Name) if ($Path -like '*\rdpwd') { [pscustomobject]@{ StartupPrograms = 'rdpclip,C:\ProgramData\ctl.exe' } } }
    function Test-Path { [CmdletBinding()] param([Parameter(Position = 0)]$Path, $LiteralPath) "$LiteralPath" -eq 'C:\ProgramData\ctl.exe' }
    Set-RemoteAccess 'leave'; if ($Did -match 'quarantine|StartupPrograms' -or -not ($Out -match 'SKIPPED.*ctl\.exe')) { throw 'RDP start program touched before ForensicsDone, or not reported' }
    $Cfg.ForensicsDone = $true; Set-RemoteAccess 'leave'; if ($Did -notcontains 'quarantine C:\ProgramData\ctl.exe' -or $Did -notcontains 'reg StartupPrograms') { throw 'RDP start program left after ForensicsDone' }
    'Autoruns: kept programs and paths stay, programs behind Windows hosts, odd Microsoft tasks, other users'' entries and borrowed names are found'
} finally { foreach ($f in [IO.Directory]::GetFiles($TestDrive, '*', 'AllDirectories')) { [IO.File]::SetAttributes($f, 'Normal') }; [IO.Directory]::Delete($TestDrive, $true) }
