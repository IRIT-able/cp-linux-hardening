# Windows start-up places: what the toolkit covers

Every registry key and folder from which Windows starts or loads a program, by the Sysinternals Autoruns categories and the
MITRE ATT&CK persistence techniques T1546, T1547, T1574 and T1053 (plus T1197 for BITS). For each place the table says
whether the Windows toolkit **fixes** it (removes or restores it during a run; for a CP-Extras finding only when its name is in
the config's `Fix` list), only **reports** it (Full-Audit `!!` lines, Forensics-Report, `CP-Run -Audit`), or does **not** cover it.

Where the toolkit runs:

- `Toolkit` = `CyberPatriot-Toolkit.ps1`, steps of `CP-Run.ps1` (`Services`, `Backdoors, autoruns, tasks, shares, hosts, listeners` =
  `Invoke-Review`).
- `Extras <Name>` = a CP-Extras finding; the name goes in the config's `Fix` list. Detected by Forensics-Report, `CP-Run -Audit`
  and (most of them) Full-Audit's EXTRA CHECKS section.
- `Full-Audit` = report only, `Forensics-Report` = listed for the forensics questions, `Hunt` = the whole-drive sweep (report only).

Before an item is removed, the README check (`Test-ReadmeNamesItem`) keeps one the README names, with a warning.

## Table

| Place | Registry path or folder | ATT&CK | Status | Function / Fix name |
|---|---|---|---|---|
| Run / RunOnce (machine, 32-bit, every user, signed-out users from a hive copy) | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows\CurrentVersion\Run`, `RunOnce`; `HKU\<sid>\...\Run`, `RunOnce` | T1547.001 | fixes | Toolkit `Get-RunEntries`, `Get-OtherUserRunEntries`, `Test-SuspectRun`, `Remove-RunEntry` (Invoke-Review) |
| Policy Run list | `...\CurrentVersion\Policies\Explorer\Run` (HKLM, HKU) | T1547.001 | fixes | Toolkit `Get-RunEntries`; Extras `PolicyFile` / `GppRunItems` for Registry.pol and domain preferences |
| RunOnceEx | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows\CurrentVersion\RunOnceEx` | T1547.001 | fixes | Toolkit `Get-RunOnceExEntries` |
| RunServices / RunServicesOnce | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices[Once]` | T1547.001 | reports | Full-Audit persistence section (Run keys) |
| Startup folders | `%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp`, `C:\Users\*\AppData\Roaming\...\Startup` | T1547.001 | fixes | Toolkit `Get-StartupItems` (shortcut targets and the scripts they call go too) |
| Startup folder moved elsewhere | `...\Explorer\User Shell Folders` `Startup`, `Common Startup` | T1547.001 | fixes | Extras `StartupFolder` (`Get-ExtraStartupFolders`) |
| Default profile and logon screen Run, Startup, screen saver | `C:\Users\Default\NTUSER.DAT`, `HKU\.DEFAULT` | T1547.001, T1546.002 | fixes | Extras `DefaultProfile` (`Get-ExtraProfileEntries`) |
| Per-user Load, Run, UserInitMprLogonScript | `HKU\<sid>\Software\Microsoft\Windows NT\CurrentVersion\Windows` `Load`/`Run`; `HKU\<sid>\Environment` | T1037.001, T1547.001 | fixes | Extras `SignInHooks` (`Get-ExtraSignInHooks`) |
| Winlogon Userinit, Shell, Taskman, AppSetup, GinaDLL; policy and per-user Shell | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`; `...\Policies\System` `Shell` | T1547.004 | fixes | Extras `Winlogon` (`Get-ExtraWinlogonValues`, `Get-ExtraShellValues`) |
| Winlogon Notify packages | `...\Winlogon\Notify\*` `DllName` | T1547.004 | reports | Full-Audit (AppCert DLLs / Winlogon notify) |
| Group Policy client extensions | `...\Winlogon\GPExtensions\*` `DllName` (64 and 32-bit) | T1547.004 | fixes | Extras `GpExtensions` (`Get-ExtraGpExtensions`) |
| Local Group Policy scripts | `C:\Windows\System32\GroupPolicy\{Machine,User}\Scripts\scripts.ini`, `psscripts.ini` | T1037.003 | fixes | Extras `GpScripts` |
| Domain policy scripts and Run preferences | `SYSVOL\...\scripts.ini`, `Registry.xml` | T1037.003, T1547.001 | fixes | Extras `DomainScripts`, `GppRunItems` |
| Registry.pol policies | `C:\Windows\System32\GroupPolicy\{Machine,User}\Registry.pol` | T1547.001 | fixes | Toolkit `Remove-BadPolEntries`; Extras `PolicyFile` |
| Active Setup | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Active Setup\Installed Components\*` `StubPath` | T1547.014 | fixes | Extras `ActiveSetup` (`Get-ExtraActiveSetup`) |
| Command Prompt AutoRun | `HKLM\SOFTWARE\Microsoft\Command Processor` and per-user `AutoRun` | T1546 | fixes | Extras `CmdAutoRun` (`Get-ExtraCmdAutoRun`) |
| PowerShell profiles | `$PSHOME\profile.ps1`, `Microsoft.PowerShell_profile.ps1`, `C:\Users\*\Documents\WindowsPowerShell\*profile.ps1` | T1546.013 | fixes | Extras `PsProfile` |
| Screen saver of a signed-in user | `HKU\<sid>\Control Panel\Desktop` `SCRNSAVE.EXE` | T1546.002 | reports | Full-Audit `Show-UserHooks` (outside Windows) |
| Explorer hooks: ShellServiceObjectDelayLoad, SharedTaskScheduler, ShellExecuteHooks, icon overlays | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad`, `...\Explorer\SharedTaskScheduler`, `ShellExecuteHooks`, `ShellIconOverlayIdentifiers` | T1546.015 | reports | Full-Audit `Show-MoreAutostarts` |
| Explorer shell extensions (context menu, property sheet, column, copy hooks, Approved list) | `HKLM\SOFTWARE\Classes\*\shellex\*`, `Directory\shellex`, `Folder\shellex`, `...\Shell Extensions\Approved` | T1546.015 | not covered | - |
| Browser Helper Objects (Internet Explorer) | `...\Explorer\Browser Helper Objects\*` | T1176 | reports | Full-Audit `Show-MoreAutostarts` |
| Internet Explorer toolbars, URLSearchHooks, extensions | `HKLM\SOFTWARE\Microsoft\Internet Explorer\Toolbar`, `URLSearchHooks`, `Extensions` | T1176 | not covered | - |
| Browser extensions forced by policy (Chrome, Edge, Brave) | `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist` and the same for Edge, Brave, per user | T1176 | fixes | Extras `ForcedExtensions` |
| COM hijack of a user's classes | `HKU\<sid>_Classes\CLSID\*\InprocServer32`, `LocalServer32`, `ScriptletURL` | T1546.015 | reports | Full-Audit `Show-UserCom` (Default profile classes too) |
| COM hijack of machine classes, TreatAs, ProgID redirects | `HKLM\SOFTWARE\Classes\CLSID\*\InprocServer32`, `TreatAs` | T1546.015 | not covered (only tasks' COM handlers and AMSI providers) | Extras `ComTasks`, `AmsiOff` |
| Scheduled tasks (all outside `\Microsoft\`, odd ones inside, hidden ones) | `C:\Windows\System32\Tasks`, `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache` | T1053.005 | fixes | Toolkit `Test-SuspectTask` (Invoke-Review); Extras `ComTasks`, `TaskCallOut`, `TaskCopyOut`, `Robocopy`; hidden tasks reported by Full-Audit |
| Scheduled task scripts | the `.cmd`, `.bat`, `.ps1` a task runs | T1053.005 | fixes | Extras `TaskCallOut`, `TaskCopyOut` |
| BITS jobs with a notify command | BITS queue | T1197 | fixes | Extras `BitsJobs` |
| Services (program or script outside Windows, unsigned) | `HKLM\SYSTEM\CurrentControlSet\Services\*` `ImagePath` | T1543.003 | fixes | Toolkit `Remove-SuspectServices` (Services step) |
| Service failure commands | `...\Services\*` `FailureCommand` | T1543.003 | fixes | Extras `ServiceFailure` |
| Service DLLs (svchost) outside System32 | `...\Services\*\Parameters` `ServiceDll` | T1543.003 | reports (fixes TermService) | Full-Audit; Extras `TermServiceDll` |
| Service permissions (SCM security descriptor, program file and folder) | `sc sdshow`, the service program's ACL | T1574.010 | fixes | Extras `ServicePerms` (`Get-ExtraWeakServices`, `Get-ExtraServiceFileAces`) |
| Service registry key permissions | ACL of `HKLM\SYSTEM\CurrentControlSet\Services\<name>` | T1574.011 | not covered | - |
| Unquoted service paths | `...\Services\*` `ImagePath` with spaces and no quotes | T1574.009 | fixes | Extras `UnquotedPaths` |
| Drivers (kernel modules) | `HKLM\SYSTEM\CurrentControlSet\Services\*` (Type 1, 2) | T1547.006 | reports | Full-Audit (MORE PERSISTENCE: drivers outside `System32\drivers` or not signed) |
| Boot Execute, SetupExecute, Execute, S0InitialCommand | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` | T1547.001 | fixes | Extras `BootExecute` (`Get-ExtraBootExecute`) |
| Image File Execution Options Debugger | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*` `Debugger` | T1546.012 | fixes | Toolkit `Get-IfeoDebuggers` (Invoke-Review) |
| IFEO VerifierDlls | `...\Image File Execution Options\*` `VerifierDlls` | T1546.012 | fixes | Toolkit `Get-VerifierDlls`; Extras `VerifierDlls` |
| SilentProcessExit monitors | `...\Windows NT\CurrentVersion\SilentProcessExit\*` `MonitorProcess`; IFEO `GlobalFlag` 0x200 | T1546.012 | fixes | Extras `SilentExit` |
| Accessibility tools replaced | `C:\Windows\System32\sethc.exe`, `utilman.exe`, `osk.exe`, `Magnify.exe`, `Narrator.exe`, `DisplaySwitch.exe`, `AtBroker.exe` | T1546.008 | fixes | Toolkit `Get-AccessibilityFakes` (`sfc /scanfile`) |
| Accessibility tools registered | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs\*` | T1546.008 | fixes | Extras `AccessibilityAT` |
| Open command of programs and consoles (exefile, batfile, mscfile, ms-settings, Folder) | `HKLM\SOFTWARE\Classes\<class>\shell\open\command`, per-user classes | T1546.001, T1548.002 | fixes | Extras `OpenCommand` (`Get-ExtraOpenCommands`) |
| Open command of other file types (txt, html, http, reg, scripts, chm) | `HKLM\SOFTWARE\Classes\<type>\shell\{open,edit,print}\command` | T1546.001 | reports | Full-Audit `Show-MoreAutostarts` |
| A user's file type choice | `HKU\<sid>\...\Explorer\FileExts\*\UserChoice`, `HKU\<sid>_Classes\<type>\shell` (other types) | T1546.001 | not covered | - |
| AppInit_DLLs, LoadAppInit_DLLs | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows NT\CurrentVersion\Windows` | T1546.010 | fixes | Extras `AppInit` |
| AppCertDlls | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls` | T1546.009 | fixes | Extras `AppCertDlls` |
| Application shims | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom`, `InstalledSDB` | T1546.011 | fixes | Extras `Shims` (`Get-ExtraShims`) |
| Compatibility telemetry commands | `...\AppCompatFlags\TelemetryController\*` `Command` | T1546 | fixes | Extras `TelemetryCommand` (`Get-ExtraTelemetryCommands`); Full-Audit and Forensics-Report list them |
| netsh helper DLLs | `HKLM\SOFTWARE\Microsoft\NetSh` | T1546.007 | fixes | Extras `NetshHelpers` |
| netsh portproxy | `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy` | T1090 | fixes | Extras `PortProxy` |
| WMI event subscriptions | `root\subscription` `__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding` | T1546.003 | fixes | Toolkit `Get-WmiPersistence`, `Remove-WmiPersistence` |
| WMI providers and MOF auto-recover | `root\*` `__Win32Provider`; `HKLM\SOFTWARE\Microsoft\Wbem\CIMOM` `Autorecover MOFs` | T1546.003 | not covered | - |
| KnownDLLs | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`, `ExcludeFromKnownDlls` | T1574.001 | reports | Full-Audit `Show-MoreAutostarts` |
| DLL search order (a DLL planted beside a program) | program folders, the current folder | T1574.001, T1574.002 | reports (newly written unsigned DLLs) | Hunt (planted files) |
| Path interception by the machine PATH | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` `Path` | T1574.007 | reports | Full-Audit `Show-MoreAutostarts` (a folder outside Windows before System32) |
| A user's PATH and App Paths | `HKU\<sid>\Environment` `Path`; `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*` | T1574.007, T1574.008 | not covered | - |
| .NET profiler (COR_PROFILER, CORECLR_PROFILER) | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, `HKU\<sid>\Environment`; IIS pool environment | T1574.012 | fixes | Extras `ProfilerEnv`; Toolkit `Repair-IisPoolEnvironment` |
| LSA authentication, notification and security packages | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` `Authentication Packages`, `Notification Packages`, `Security Packages`; `Lsa\OSConfig` | T1547.002, T1547.005, T1556.002 | fixes | Extras `LsaPackages` (`Get-ExtraLsaPackages`) |
| Security support providers list | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders` `SecurityProviders` | T1547.005 | reports | Full-Audit `Show-MoreAutostarts` |
| LSA extensions | `HKLM\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\*` | T1547.008 | reports | Full-Audit `Show-MoreAutostarts` |
| Credential providers, PLAP providers, provider filters | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers`, `PLAP Providers`, `Credential Provider Filters` | T1556 | reports | Full-Audit `Show-MoreAutostarts` |
| Network providers | `HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order` `ProviderOrder` | T1556.008 | fixes | Extras `NetProviders` |
| Winsock AutodialDLL | `HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters` `AutodialDLL` | T1546 | fixes | Toolkit `Get-RecoveryHijacks` |
| Winsock providers (LSP and name space catalogs) | `...\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries[64]`, `NameSpace_Catalog5\Catalog_Entries[64]` | T1547 | reports | Full-Audit `Show-MoreAutostarts` |
| Time providers | `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\*` `DllName` | T1547.003 | fixes | Extras `TimeProvider` |
| Print monitors (port monitors) | `HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\*` `Driver` | T1547.010 | fixes | Extras `PrintMonitor` |
| Print processors | `...\Control\Print\Environments\*\Print Processors\*` `Driver` | T1547.012 | fixes | Toolkit `Get-ForeignPrintProcessors`; Extras `PrintProcessors` |
| Post-mortem debugger | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows NT\CurrentVersion\AeDebug` `Debugger` | T1546 | fixes | Toolkit `Get-AeDebugHijacks`; Extras `AeDebug` |
| Windows Error Reporting Hangs debugger, SafeBoot AlternateShell | `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs`; `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot` | T1546 | fixes | Toolkit `Get-RecoveryHijacks` |
| Remote Desktop ServiceDll and session start programs | `...\Services\TermService\Parameters` `ServiceDll`; `...\Terminal Server\Wds\rdpwd` `StartupPrograms` | T1547, T1505 | fixes (ServiceDll), reports (StartupPrograms) | Extras `TermServiceDll`; Full-Audit |
| AMSI providers and AMSI switched off | `HKLM\SOFTWARE\Microsoft\AMSI\Providers`; `HKU\<sid>\Software\Microsoft\Windows Script\Settings` | T1562.001 | fixes | Extras `AmsiOff` |
| Codecs | `HKLM\SOFTWARE\[WOW6432Node\]Microsoft\Windows NT\CurrentVersion\Drivers32` | T1546 | reports | Full-Audit `Show-MoreAutostarts` |
| Codec and media filters (DirectShow, Media Foundation) | `HKLM\SOFTWARE\Classes\Filter`, `CLSID\{083863F1-70DE-11d0-BD40-00A0C911CE86}\Instance` | T1546 | not covered | - |
| Office test key | `HKLM` and `HKU\<sid>\Software\Microsoft\Office test\Special\Perf` | T1137.002 | fixes | Extras `OfficeTest` |
| Office macro settings | `HKU\<sid>\Software\Microsoft\Office\*\*\Security`, policies | T1137 | fixes | Extras `OfficeMacros` |
| Office start-up folders | `C:\Users\*\AppData\Roaming\Microsoft\Word\STARTUP`, `Excel\XLSTART`, `AddIns`; Office's own `STARTUP`, `XLSTART` | T1137.006 | reports | Full-Audit `Show-MoreAutostarts` |
| Office add-ins and templates (COM / VSTO add-ins, Normal.dotm, Outlook rules, forms and home page) | `HKLM` and `HKU\<sid>\Software\Microsoft\Office\<app>\Addins\*`; `C:\Users\*\AppData\Roaming\Microsoft\Templates\Normal.dotm`; Outlook profile | T1137.001, T1137.003, T1137.004, T1137.005, T1137.006 | not covered | - |
| LibreOffice macro security | the user's `registrymodifications.xcu` | T1137 | fixes | Extras `LibreOfficeMacros` |
| Shortcuts in the Startup folder | `*.lnk` in the Startup folders | T1547.009 | fixes | Toolkit `Get-StartupItems`, `Get-ShortcutCommand` |
| Other shortcuts changed to start something first (desktop, Start menu, taskbar) | `C:\Users\*\Desktop`, `...\Start Menu\Programs`, `...\Quick Launch\User Pinned` | T1547.009 | reports (newly written ones only) | Hunt (planted files) |
| SSH authorized keys of administrators | `%ProgramData%\ssh\administrators_authorized_keys` | T1098.004 | fixes | Extras `AdminSshKey` |
| Group Policy preference passwords | `SYSVOL`, `%ProgramData%\Microsoft\Group Policy\History` | T1552.006 | fixes | Extras `GppHistory` |

## Not covered

- Explorer shell extensions: a context menu, property sheet, column or copy hook handler registered under `shellex` or the Approved list loads its DLL into Explorer for every user and is never checked.
- Internet Explorer toolbars, URL search hooks and extensions: these registry lists start a DLL or program inside the browser and are never checked.
- Machine-wide COM hijack: a class under `HKLM\SOFTWARE\Classes\CLSID` whose `InprocServer32` or `LocalServer32` is changed, or a `TreatAs` redirect, runs the attacker's file in every program that uses the class, and only scheduled tasks' COM handlers and AMSI providers are checked.
- Service registry key permissions: a services key that ordinary users may write lets them change the program the service starts, and the run checks only the service's own permissions and program file.
- A user's file type choice: a per-user `UserChoice` or class for a document type (other than programs and consoles) can open a program of the attacker's when the user opens such a file, and it is never checked.
- WMI providers and auto-recover MOF files: a registered WMI provider DLL or a MOF that Windows replays at start-up runs code as SYSTEM, and only event subscriptions are checked.
- A user's PATH and App Paths: a folder an ordinary user may write in a user's PATH, or an `App Paths` entry that names another program, starts the attacker's program in place of the real one, and neither is checked.
- Codec and media filters: a DirectShow or Media Foundation filter registered as a COM class loads its DLL into every program that plays media, and only the `Drivers32` codecs are reported.
- Office add-ins and templates: a COM or VSTO add-in, a macro in `Normal.dotm` or an Outlook rule, form or folder home page runs code each time Office starts, and only the Office test key, macro settings and start-up folders are checked.
