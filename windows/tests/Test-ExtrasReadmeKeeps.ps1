# Check of the README rule (the toolkit's Test-ReadmeNamesItem, through Test-ExtraReadmeKeeps) in the CP-Extras.ps1 fixes that remove or
# switch off: a service failure command, Command Processor AutoRun, a sign-in hook, the AeDebug debugger, a netsh helper, an LSA package,
# a print monitor, BootExecute / SetupExecute, the Office test DLL, AppCertDlls, VerifierDlls, a SilentProcessExit monitor (and its flag),
# a BITS job, Active Setup, the Remote Desktop service DLL, a shim database, a Store game, a Default profile Run entry, an accessibility
# tool, a network provider, a COM handler task, an inbound port rule, a local Group Policy script, the update server and a proxy server:
# what the README names stays with a warning, what it does not name goes as before. Without README text nothing is kept.
# Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-ExtrasReadmeKeeps.ps1   (no admin rights; stand-in registry, changes nothing)
param([string]$ExtrasFile = (Join-Path (Split-Path $PSScriptRoot) 'CP-Extras.ps1'), [string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
. (Join-Path $PSScriptRoot 'Extras-Harness.ps1') -ExtrasFile $ExtrasFile -Toolkit $Toolkit
foreach ($s in [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null).EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Get-ReadmeText', 'Get-ReadmeItemWord', 'Test-ReadmeNamesItem') { . ([scriptblock]::Create($s.Extent.Text)) } }
$oldEnv = $env:windir, $env:SystemRoot, $env:ProgramFiles
$env:windir = Join-Path $Tmp 'win'; $env:SystemRoot = $env:windir; $env:ProgramFiles = 'C:\Program Files'
$sys = 'HKLM:\SYSTEM\CurrentControlSet'; $nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $sm = "$sys\Control\Session Manager"; $ifeo = "$nt\Image File Execution Options"
$GamePattern = 'examplegame|othergame'
function Get-AppxPackage { [CmdletBinding()] param([switch]$AllUsers) foreach ($n in 'Example.ExampleGame', 'Example.OtherGame') { [pscustomobject]@{ Name = $n; PackageFullName = "${n}_1.0"; IsFramework = $false } } }
function Remove-AppxPackage { [CmdletBinding()] param($Package, [switch]$AllUsers) $script:Did.Add("appx $Package") }
function Get-AppxProvisionedPackage { [CmdletBinding()] param([switch]$Online) }
function bitsadmin.exe { 'GUID: {11111111-1111-1111-1111-111111111111} DISPLAY: ''Nightly copy''', 'OWNER: CORP\alice', 'NOTIFICATION COMMAND LINE: C:\ExampleCo\ExampleSync.cmd',
    'GUID: {22222222-2222-2222-2222-222222222222} DISPLAY: ''Other copy''', 'OWNER: CORP\alice', 'NOTIFICATION COMMAND LINE: C:\ProgramData\b.cmd' }
function netsh { }
function Get-AuthenticodeSignature { [CmdletBinding()] param($LiteralPath) }
$readme = Join-Path $Tmp 'README.html'
function Set-Readme([string]$Text) { [void][IO.Directory]::CreateDirectory($Tmp); [IO.File]::WriteAllText($readme, $Text); $script:ReadmeText = $null; $script:ReadmeKept = $null; $Cfg.ReadmePath = $readme }
function Test-Kept([string]$Rx) { [bool](@($script:Did) -match "^! Kept $Rx") }
$Names = 'The quick brown fox works at ExampleCo. Staff sign in with the ExampleLogon script and the ExampleShell prompt helper. The ExampleDebugger tool and ExampleRecover keep the ExampleSvc service alive. ' +
    'ExampleNetsh, ExamplePwFilter, ExampleMon, ExampleBoot, ExampleAddin, ExampleCert, ExampleVerify, ExampleWatch, ExampleSetup, ExampleRdp, ExampleShim, ExampleTray, ExampleReader, ExampleNP and ExampleStart are part of the business software. ' +
    'Employees may play ExampleGame at lunch. Updates come from server1.example and the web goes through proxy1.example. The ExampleWeb site and the ExampleSync job must stay.'
# $Named: the README names the Example* items, so each fix leaves them; else everything goes
function Test-All([bool]$Named) {
    $k = if ($Named) { 1 } else { 0 }; $all = 2 - $k
    Reset-Test; Add-Reg "$sys\Services\ExampleSvc" @{ FailureCommand = 'C:\ProgramData\ExampleCo\ExampleRecover.cmd' }; Add-Reg "$sys\Services\OtherSvc" @{ FailureCommand = 'C:\ProgramData\x.cmd' }
    Check (@(Find-Extra ServiceFailure).Count -eq $all -and (Test-Kept 'failure command of service ExampleSvc: C:\\ProgramData\\ExampleCo\\ExampleRecover\.cmd: the README names ExampleRecover') -eq $Named) "ServiceFailure ($Named): $(Find-Extra ServiceFailure)"
    Reset-Test; Add-Reg 'HKLM:\SOFTWARE\Microsoft\Command Processor' @{ AutoRun = 'C:\ExampleCo\ExampleShell.cmd' }; Add-Reg 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor' @{ AutoRun = 'C:\ProgramData\a.cmd' }
    Repair-Extra CmdAutoRun; Check (((Get-Reg 'HKLM:\SOFTWARE\Microsoft\Command Processor' AutoRun) -eq 'C:\ExampleCo\ExampleShell.cmd') -eq $Named -and -not (Get-Reg 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor' AutoRun) -and (Test-Kept 'Command Processor AutoRun = C:\\ExampleCo\\ExampleShell\.cmd: the README names ExampleShell') -eq $Named) "CmdAutoRun ($Named)"
    Reset-Test; Add-Reg "$Hku\Environment" @{ UserInitMprLogonScript = 'C:\ExampleCo\ExampleLogon.cmd' }; Add-Reg "$Hku\Software\Microsoft\Windows NT\CurrentVersion\Windows" @{ Load = 'C:\ProgramData\l.exe' }
    Check (@(Find-Extra SignInHooks).Count -eq $all) "SignInHooks ($Named): $(Find-Extra SignInHooks)"
    Reset-Test; Add-Reg "$nt\AeDebug" @{ Debugger = 'C:\ExampleCo\ExampleDebugger.exe -p %ld' }; Add-Reg 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AeDebug' @{ Debugger = 'C:\ProgramData\d.exe -p %ld' }
    Check (@(Find-Extra AeDebug).Count -eq $all) "AeDebug ($Named): $(Find-Extra AeDebug)"
    Reset-Test; Add-Reg 'HKLM:\SOFTWARE\Microsoft\NetSh' @{ ExampleHelper = 'C:\ExampleCo\ExampleNetsh.dll'; OtherHelper = 'C:\ProgramData\n.dll' }
    Check (@(Find-Extra NetshHelpers).Count -eq $all) "NetshHelpers ($Named): $(Find-Extra NetshHelpers)"
    Reset-Test; Add-Reg "$sys\Control\Lsa" @{ 'Notification Packages' = @('scecli', 'C:\ExampleCo\ExamplePwFilter.dll', 'C:\ProgramData\p.dll') }
    Check (@(Find-Extra LsaPackages).Count -eq $all) "LsaPackages ($Named): $(Find-Extra LsaPackages)"
    Reset-Test; Add-Reg "$sys\Control\Print\Monitors\ExampleMon" @{ Driver = 'C:\ExampleCo\ExampleMon.dll' }; Add-Reg "$sys\Control\Print\Monitors\OtherMon" @{ Driver = 'C:\ProgramData\om.dll' }
    Repair-Extra PrintMonitor; Check ((Test-Reg "$sys\Control\Print\Monitors\ExampleMon") -eq $Named -and -not (Test-Reg "$sys\Control\Print\Monitors\OtherMon") -and (Test-Kept 'print monitor ExampleMon: the README names ExampleMon') -eq $Named) "PrintMonitor ($Named)"
    Reset-Test; Add-Reg $sm @{ BootExecute = @('autocheck autochk *', 'C:\ExampleCo\ExampleBoot.exe'); SetupExecute = @('C:\ProgramData\s.exe') }
    Check (@(Find-Extra BootExecute).Count -eq $all) "BootExecute ($Named): $(Find-Extra BootExecute)"
    Reset-Test; Add-Reg 'HKLM:\Software\Microsoft\Office test\Special\Perf' @{ '(default)' = 'C:\ExampleCo\ExampleAddin.dll' }; Add-Reg "$Hku\Software\Microsoft\Office test\Special\Perf" @{ '(default)' = 'C:\ProgramData\o.dll' }
    Check (@(Find-Extra OfficeTest).Count -eq $all) "OfficeTest ($Named): $(Find-Extra OfficeTest)"
    Reset-Test; Add-Reg "$sm\AppCertDlls" @{ ExampleCert = 'C:\ExampleCo\ExampleCert.dll'; OtherCert = 'C:\ProgramData\c.dll' }
    Check (@(Find-Extra AppCertDlls | Where-Object { $_ -match 'kept' }).Count -eq $k) "AppCertDlls detect ($Named): $(Find-Extra AppCertDlls)"
    Repair-Extra AppCertDlls; Check (((Get-Reg "$sm\AppCertDlls" ExampleCert) -ne $null) -eq $Named -and $null -eq (Get-Reg "$sm\AppCertDlls" OtherCert)) "AppCertDlls ($Named)"
    Reset-Test; Add-Reg "$ifeo\ExampleApp.exe" @{ VerifierDlls = 'ExampleVerify.dll' }; Add-Reg "$ifeo\other.exe" @{ VerifierDlls = 'C:\ProgramData\v.dll' }
    Repair-Extra VerifierDlls; Check (((Get-Reg "$ifeo\ExampleApp.exe" VerifierDlls) -ne $null) -eq $Named -and $null -eq (Get-Reg "$ifeo\other.exe" VerifierDlls)) "VerifierDlls ($Named)"
    Reset-Test; Add-Reg "$nt\SilentProcessExit\ExampleApp.exe" @{ MonitorProcess = 'C:\ExampleCo\ExampleWatch.exe' }; Add-Reg "$nt\SilentProcessExit\other.exe" @{ MonitorProcess = 'C:\ProgramData\w.exe' }
    Add-Reg "$ifeo\ExampleApp.exe" @{ GlobalFlag = 512 }; Add-Reg "$ifeo\other.exe" @{ GlobalFlag = 512 }
    Repair-Extra SilentExit; Check ((Test-Reg "$nt\SilentProcessExit\ExampleApp.exe") -eq $Named -and ((Get-Reg "$ifeo\ExampleApp.exe" GlobalFlag) -eq 512) -eq $Named -and -not (Test-Reg "$nt\SilentProcessExit\other.exe") -and $null -eq (Get-Reg "$ifeo\other.exe" GlobalFlag)) "SilentExit ($Named)"
    Reset-Test; Check (@(Get-ExtraBitsJobs).Count -eq $all) "BitsJobs ($Named): $(@(Get-ExtraBitsJobs | ForEach-Object Name) -join ', ')"
    Reset-Test; Add-Reg 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{AAAAAAAA-0000-0000-0000-000000000001}' @{ StubPath = 'C:\ExampleCo\ExampleSetup.exe /user' }
    Add-Reg 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{AAAAAAAA-0000-0000-0000-000000000002}' @{ StubPath = 'C:\ProgramData\as.exe' }
    Check (@(Find-Extra ActiveSetup).Count -eq $all) "ActiveSetup ($Named): $(Find-Extra ActiveSetup)"
    Reset-Test; Add-Reg "$sys\Services\TermService\Parameters" @{ ServiceDll = 'C:\ExampleCo\ExampleRdp.dll' }
    Check (@(Find-Extra TermServiceDll).Count -eq 1 - $k) "TermServiceDll ($Named): $(Find-Extra TermServiceDll)"
    Reset-Test; $af = "$nt\AppCompatFlags"; Add-Reg "$af\Custom\ExampleApp.exe" @{ '{11111111-2222-3333-4444-555555555555}.sdb' = 1 }; Add-Reg "$af\InstalledSDB\{11111111-2222-3333-4444-555555555555}" @{ DatabasePath = 'C:\ExampleCo\ExampleShim.sdb' }
    Add-Reg "$af\Custom\other.exe" @{ '{66666666-2222-3333-4444-555555555555}.sdb' = 1 }; Add-Reg "$af\InstalledSDB\{66666666-2222-3333-4444-555555555555}" @{ DatabasePath = 'C:\ProgramData\s.sdb' }
    Check (@(Find-Extra Shims).Count -eq $all) "Shims ($Named): $(Find-Extra Shims)"
    Reset-Test; Check (@(Get-ExtraStoreGames).Count -eq $all) "StoreGames ($Named): $(@(Get-ExtraStoreGames | ForEach-Object Name) -join ', ')"
    Reset-Test; Add-Reg 'HKLM:\X\Software\Microsoft\Windows\CurrentVersion\Run' @{ ExampleTray = 'C:\ExampleCo\ExampleTray.exe'; Other = 'C:\ProgramData\t.exe' }
    Check (@(Get-ExtraDefaultProfile 'HKLM:\X' | Where-Object Kind -eq 'run').Count -eq $all) "DefaultProfile ($Named): $(@(Get-ExtraDefaultProfile 'HKLM:\X' | ForEach-Object Name) -join ', ')"
    Reset-Test; Add-Reg "$nt\Accessibility\ATs\ExampleReader" @{ StartExe = 'C:\ExampleCo\ExampleReader.exe' }; Add-Reg "$nt\Accessibility\ATs\OtherAT" @{ StartExe = 'C:\ProgramData\at.exe' }
    Check (@(Get-ExtraAccessibilityATs).Count -eq $all) "AccessibilityAT ($Named): $(@(Get-ExtraAccessibilityATs | ForEach-Object Name) -join ', ')"
    Reset-Test; Add-Reg "$sys\Control\NetworkProvider\Order" @{ ProviderOrder = 'LanmanWorkstation,ExampleNP,OtherNP' }
    Add-Reg "$sys\Services\ExampleNP\NetworkProvider" @{ ProviderPath = 'C:\ExampleCo\ExampleNP.dll' }; Add-Reg "$sys\Services\OtherNP\NetworkProvider" @{ ProviderPath = 'C:\ProgramData\np.dll' }
    Check (@(Get-ExtraNetProviders).Count -eq $all) "NetProviders ($Named): $(@(Get-ExtraNetProviders | ForEach-Object Name) -join ', ')"
    Reset-Test; Check ([bool](Test-ExtraComTaskKept ([pscustomobject]@{ Path = '\ExampleSync'; Name = 'ExampleSync'; Dll = 'C:\ProgramData\h.dll'; Why = 'not signed' })) -eq $Named) "ComTasks ($Named)"
    Reset-Test; Add-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules' @{ R1 = 'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8080|Name=ExampleWeb|'; R2 = 'v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=9999|Name=OtherWeb|' }
    Check (@(Get-ExtraPortRules | Where-Object Keep).Count -eq $k -and @(Get-ExtraPortRules).Count -eq 2) "PortRules ($Named): $(@(Get-ExtraPortRules | ForEach-Object { "$($_.Name) $($_.Keep)" }) -join ', ')"
    # local Group Policy scripts: the list with a script the README names stays, the other goes
    Reset-Test; $gp = Join-Path $env:windir 'System32\GroupPolicy'
    foreach ($p in @(@('Machine', '[Startup]', 'C:\ExampleCo\ExampleStart.cmd'), @('User', '[Logon]', 'C:\ProgramData\l.cmd'))) { $d = Join-Path $gp "$($p[0])\Scripts"; [void][IO.Directory]::CreateDirectory($d); [IO.File]::WriteAllText((Join-Path $d 'scripts.ini'), "$($p[1])`r`n0CmdLine=$($p[2])`r`n0Parameters=`r`n") }
    Repair-Extra GpScripts; Check ((Test-Did "^\+ Removed local Group Policy script list .*Machine") -ne $Named -and (Test-Did "^\+ Removed local Group Policy script list .*User") -and (Test-Did '^! Kept the local Startup script C:\\ExampleCo\\ExampleStart\.cmd') -eq $Named) "GpScripts ($Named)"
    # the update server and a proxy server the README names stay; an address it does not name goes
    Reset-Test; $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Add-Reg $wu @{ WUServer = 'http://server1.example:8530'; WUStatusServer = 'http://server1.example:8530' }; Add-Reg "$wu\AU" @{ UseWUServer = 1 }
    Check (@(Find-Extra RogueWsus | Where-Object { $_ -match 'kept' }).Count -eq $k) "RogueWsus detect ($Named): $(Find-Extra RogueWsus)"
    Repair-Extra RogueWsus; Check (((Get-Reg $wu WUServer) -eq 'http://server1.example:8530') -eq $Named -and ((Get-Reg "$wu\AU" UseWUServer) -eq 1) -eq $Named) "RogueWsus ($Named)"
    Reset-Test; $is = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'; Add-Reg $is @{ ProxyEnable = 1; ProxyServer = 'proxy1.example:8080' }; Add-Reg "$Hku\Software\Microsoft\Windows\CurrentVersion\Internet Settings" @{ ProxyEnable = 1; ProxyServer = '192.0.2.9:3128' }
    Repair-Extra Proxy; Check (((Get-Reg $is ProxyServer) -eq 'proxy1.example:8080') -eq $Named -and -not (Get-Reg "$Hku\Software\Microsoft\Windows\CurrentVersion\Internet Settings" ProxyServer)) "Proxy ($Named)"
}
try {
    Set-Readme "<p>$Names</p>"; Test-All $true
    Set-Readme '<p>The quick brown fox jumps over the lazy dog.</p>'; Test-All $false
    $Cfg.ReadmePath = $null; $script:ReadmeText = ''; Test-All $false
} catch { $script:FailedChecks++; Write-Host "FAILED: $_ $($_.ScriptStackTrace)" }
finally { $env:windir, $env:SystemRoot, $env:ProgramFiles = $oldEnv }
Complete-Test 'Extras keep what the README names: failure commands, AutoRun, sign-in hooks, debuggers, DLL entries, BITS, Active Setup, shims, games, Run entries, tools, providers, tasks, port rules, scripts, update and proxy servers'
