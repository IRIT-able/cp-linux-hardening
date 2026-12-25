# Files and programs: ordinary documents are not taken for hacking tools, what the README requires stays (its driver, its
# version, its agent service), tool files go to quarantine, the whole drive is looked at, an MSI removal that failed is reported.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ToolkitSoftwareFiles.ps1   (no admin rights; stand-in cmdlets, changes nothing)
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
if ($env:OS -ne 'Windows_NT') { 'Software and files: skipped (needs Windows)'; return }
$env:CP_TOOLKIT = $Toolkit; $P = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'tests\pester'; $me0 = $env:USERNAME; $sd0 = $env:SystemDrive
$TestDrive = Join-Path ([IO.Path]::GetTempPath()) "cp-tk-file-$PID"; [void][IO.Directory]::CreateDirectory($TestDrive)
. $P\Common.ps1; $Src = Get-ToolkitSource; . ([scriptblock]::Create($Src)); . $P\FakeHost.ps1; Initialize-Toolkit; Set-TestRoots $TestDrive
function Expect($What, $Got, $Want) { if ("$Got" -ne "$Want") { throw "${What}: got '$Got', want '$Want'" } }
function Set-Config($c = @{}) { $script:Out.Clear(); $script:Cfg = @{ ForensicsDone = $true; CriticalServices = @(); RequiredApps = @(); RemoveSoftware = @(); KeepPaths = @(); Shares = @(); ScanRoots = @() }; foreach ($k in $c.Keys) { $script:Cfg[$k] = $c[$k] } }
function Goes($Path, $Why = 'type') { [bool](Test-AutoDeleteFile ([pscustomobject]@{ Why = $Why; File = [pscustomobject]@{ FullName = $Path; Name = ($Path -split '\\')[-1] } })) }
try {
    # names
    Set-Config
    foreach ($n in 'johnson-lease.zip', 'John Doe credentials form.docx', 'John-2024-taxes.zip', 'hydraulic-manuals.zip', 'payload integration plan.docx', 'concatenate-reports.ps1', 'nutcracker program.zip', 'columnmap.zip', 'burpee-plan.zip', 'Hydraulics.exe', 'mimikatz notes.docx') { Expect "ordinary file $n" (Goes "C:\Users\bob\Documents\$n") $false }
    foreach ($n in 'nmap-7.94-setup.exe', 'mimikatz.zip', 'x.torrent', 'nc64.exe', 'nc.exe', 'thc-hydra.zip', 'HydraGTK.exe', 'john-1.9.0-jumbo-1-win64.zip', 'john.exe', 'JohnTheRipper.zip', 'idm_crack.exe', 'reverse_payload.ps1', 'oclHashcat-2.01.7z', 'Wireshark-4.2.5-x64.exe', 'backdoor.bat', 'webbrowserpassview.zip', 'ncat.exe', 'PasswordCracker.exe', 'cracks.zip', 'exploits.zip', 'payloads.ps1') { Expect "tool $n" (Goes "C:\Users\bob\Downloads\$n") $true }
    Expect 'a sound of Windows' (Goes 'C:\Windows\Media\x.wav' 'media') $false; Expect 'a sound of an installed program' (Goes 'C:\Program Files\App\x.wav' 'media') $false
    Expect 'music in ProgramData' (Goes 'C:\ProgramData\Media\c.mp3' 'media') $true; Expect 'a program sound in ProgramData' (Goes 'C:\ProgramData\Contoso\alert.wav' 'media') $false
    Set-Config @{ RequiredApps = @('Nmap', 'Wireshark', 'OpenRocket') }
    Expect 'required portable nmap' (Goes 'C:\Tools\nmap\nmap.exe') $false; Expect 'required installer' (Goes 'C:\Users\bob\Downloads\Wireshark-4.2.5-x64.exe') $false
    Expect 'sound of a required app' (Goes 'C:\OpenRocket\res\launch.wav' 'media') $false; Expect 'music in a user folder' (Goes 'C:\Users\bob\OpenRocket\a.mp3' 'media') $true

    # a short required name is a word of the path, not two letters somewhere in it
    Set-Config @{ RequiredApps = @('IE', 'Word', 'Git', 'Notepad++', 'Google Chrome', '7-Zip') }
    Expect 'tool in the folder of annie' (Goes 'C:\Users\annie\Downloads\mimikatz.exe') $true
    foreach ($f in 'C:\ProgramData\client.exe', 'C:\ProgramData\password.exe', 'C:\ProgramData\digital\u.exe', 'C:\ProgramData\notepad.exe') { Expect "not a required app: $f" (Test-KeptFile $f) $false }
    foreach ($f in 'C:\Tools\Git\git.exe', 'C:\Users\a\AppData\Local\Google\Chrome\Application\chrome.exe', 'C:\Tools\7zip\7z.exe', 'C:\Tools\Notepad++\notepad++.exe') { Expect "a required app: $f" (Test-KeptFile $f) $true }

    # a tool goes to quarantine, media is deleted
    Set-Config; $script:Q = @(); $script:Del = @()
    function Move-ToQuarantine($Path) { $script:Q += $Path }; function Remove-Item { [CmdletBinding()] param($LiteralPath, [switch]$Force, [switch]$Recurse) $script:Del += $LiteralPath }
    function Get-BadFileHits { foreach ($x in @('type', 'nmap-7.94-setup.exe'), @('media', 'a.mp3'), @('type', 'plan.zip')) { [pscustomobject]@{ Why = $x[0]; File = [pscustomobject]@{ FullName = "Q:\d\$($x[1])"; Name = $x[1]; Length = 1 } } } }
    Find-BadFiles 'Q:\d'; Expect 'quarantined' ($Q -join ',') 'Q:\d\nmap-7.94-setup.exe'; Expect 'deleted' ($Del -join ',') 'Q:\d\a.mp3'

    # the whole drive: files in C:\ itself, ProgramData, PerfLogs
    . ([scriptblock]::Create($Src)); . $P\FakeHost.ps1; . $P\Common.ps1; Set-TestRoots $TestDrive; Initialize-Toolkit; Set-Config
    $all = 'song.mp3', 'mimikatz.zip', 'ProgramData\Media\c.mp3', 'ProgramData\Contoso\setup.exe', 'ProgramData\Microsoft\d.mp3', 'PerfLogs\d.mp3', 'Work\b.mp4', 'Windows\w.mp3', 'Program Files\p.mp3', 'Users\bob\Music\e.opus', 'Users\bob\Music\h.vob'
    foreach ($f in $all) { [void][IO.Directory]::CreateDirectory("$TestDrive\c\$(Split-Path $f)"); [IO.File]::WriteAllText("$TestDrive\c\$f", 'x') }
    $q = [char[]](68..90) | Where-Object { -not [IO.Directory]::Exists("${_}:\") } | Select-Object -Last 1   # a drive letter that stands for the sample folder
    [void](New-PSDrive -Name $q -PSProvider FileSystem -Root "$TestDrive\c"); $env:SystemDrive = "${q}:"
    $found = @(Get-BadFileHits (Get-ScanRoots) $false | ForEach-Object { $_.File.FullName -replace '^.*?\\c\\' -replace '^[A-Z]:\\' } | Sort-Object)
    Expect 'whole drive' ($found -join ' ') ((@('song.mp3', 'mimikatz.zip', 'ProgramData\Media\c.mp3', 'PerfLogs\d.mp3', 'Work\b.mp4', 'Users\bob\Music\e.opus', 'Users\bob\Music\h.vob') | Sort-Object) -join ' ')
    Expect 'one folder only' (@(Get-BadFileHits "${q}:\Work" $false).Count) 1
    $env:SystemDrive = $sd0; Remove-PSDrive $q

    # required agent, driver and version
    . ([scriptblock]::Create($Src)); . $P\FakeHost.ps1; New-FakeHost; Set-Config @{ RequiredApps = @('Zabbix Agent') }
    Add-FakeService 'Zabbix Agent' 'Running' 'Automatic' 'Zabbix Agent' 'C:\Program Files\Zabbix Agent\zabbix_agentd.exe'; Add-FakeService 'AteraAgent' 'Running' 'Automatic'
    Set-Services; Expect 'required agent' "$($W.Services['Zabbix Agent'].Status) $($W.Services['Zabbix Agent'].StartType)" 'Running Automatic'; Expect 'other agent' $W.Services['AteraAgent'].StartType 'Disabled'
    Set-Config @{ RequiredApps = @('Wireshark') }; Expect 'Npcap with Wireshark' (Get-ProgramVerdict 'Npcap') 'KEEP'
    Set-Config @{ RequiredApps = @('7-Zip') }; Expect 'Npcap alone' (Get-ProgramVerdict 'Npcap') 'REMOVE'
    . ([scriptblock]::Create($Src)); Initialize-Toolkit; $script:Gone = @()
    function Get-Installed { foreach ($x in @('MySQL Server 5.7', '5.7.44'), @('MySQL Server 8.0', '8.0.36'), @('7-Zip 24.05 (x64)', '24.05'), @('7-Zip 26.00 (x64)', '26.00'), @('PostgreSQL 14', '14.1'), @('PostgreSQL 16', '16.1')) { [pscustomobject]@{ DisplayName = $x[0]; DisplayVersion = $x[1] } } }
    function Uninstall-App($p) { $script:Gone += $p.DisplayName }
    Set-Config @{ RequiredApps = @('MySQL Server 5.7', '7-Zip') }; Remove-OldVersions; Expect 'old versions' (($Gone | Sort-Object) -join ',') '7-Zip 24.05 (x64),PostgreSQL 14'

    # MSI: a failed removal is reported, a busy installer is tried again
    . ([scriptblock]::Create($Src)); Initialize-Toolkit; Set-Config
    $script:Codes = @(1618, 1618, 0); $script:Runs = 0; $script:There = $true
    function Get-Installed { if ($script:There) { [pscustomobject]@{ DisplayName = 'Tool X' } } }
    function Start-Process { [CmdletBinding()] param($FilePath, $ArgumentList, [switch]$PassThru, [switch]$Wait) $c = $script:Codes[$script:Runs]; $script:Runs++; $script:Line = $ArgumentList; if ($c -eq 0) { $script:There = $false }; [pscustomobject]@{ HasExited = $true; ExitCode = $c; Handle = 1 } }
    $x = [pscustomobject]@{ DisplayName = 'Tool X'; UninstallString = 'MsiExec.exe /I{12345678-90AB-CDEF-1234-567890ABCDEF}'; QuietUninstallString = $null }
    Uninstall-App $x; Expect 'busy installer: attempts' $Runs 3; if (-not ($Out -match '^\[\+\] Uninstalled Tool X') -or $Line -notmatch '/X\{.*/qn') { throw "MSI removal: $Line / $($Out -join ' | ')" }
    $Out.Clear(); $script:Codes = @(1603); $script:Runs = 0; $script:There = $true; Uninstall-App $x
    if (-not ($Out -match '^\[!\] Tool X is still installed.*1603') -or $Out -match '^\[\+\]') { throw "failed MSI removal not reported: $($Out -join ' | ')" }
    'Software and files: documents and required software stay, tools go to quarantine, the whole drive is searched, failed removals are reported'
} finally { $env:SystemDrive = $sd0; $env:USERNAME = $me0; [IO.Directory]::Delete($TestDrive, $true) }
