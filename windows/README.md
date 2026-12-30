# CyberPatriot Windows scripts

For Windows 10/11 and Windows Server 2016+ (tested on Windows 11 and Server 2022 images; the scripts do not check the version). Native PowerShell 5.1, nothing to install.

These are a teammate's scripts (`CyberPatriot-Toolkit.ps1` and two per-round scripts), reworked so they are driven by a README config the same way the Linux scripts are, with fixes for everything the Round 2 Windows 11 and Server 2022 runs missed.

**Test status:** blind end-to-end rounds on Bluefire practice images, 2026-12-08: Windows 11 Pro `windows11-tax-hard` 209/209 Windows Server 2022 `winserver2022-files-hard` 218/218 and `winserver2022-web-hard` 212/212 (the IIS/FTP fixes from that round are in), no penalties caused by the run, all forensics questions answered (the decode and hash questions worked out by the run itself). The main run takes about 4 minutes; every step and section over a few seconds logs its time as a `[t]` line in the run log. `tests\Test-AuditPreview.ps1` checks the audit preview, the extras, the forensics answer writer and the domain controller helpers without admin rights. Run it with Windows PowerShell 5.1 (`powershell.exe -NoProfile -File windows\tests\Test-AuditPreview.ps1`): PowerShell 7 has no RIPEMD-160 in `Get-FileHash`, so its RIPEMD-160 check fails there.

## Files

| File | Purpose |
|---|---|
| `CP-Run.ps1` | Automatic run driven by the config. Replaces the per-round scripts. |
| `CyberPatriot-Toolkit.ps1` | All the functions, plus an interactive menu when run on its own. |
| `CP-Extras.ps1` | The opt-in extra findings (see below). Loaded by `CP-Run.ps1` and `Forensics-Report.ps1`. |
| `CP-Domain.ps1` | Domain controller versions of the user, policy and rights steps. Loaded by `CP-Run.ps1`. |
| `Forensics-Report.ps1` | Read-only evidence report for the Forensics Questions. |
| `Full-Audit.ps1` | Read-only full audit with prioritized flags. Keep `Hunt.ps1` and `CP-Extras.ps1` beside it: without them those sections are reported as skipped. |
| `Hunt.ps1` | Read-only whole-drive sweep for planted files. |
| `cp-config.example.psd1` | Template. Copy to `cp-config.psd1` and fill in from the README. |
| `CONFIG-FROM-README.md` | How to turn a README and the forensics report into a config (for a person or an AI agent). |
| `configs/` | Three filled-in examples: the two CP19 Round 2 images and one Windows Server 2022 practice server (`server.psd1`). |
| `tests/Test-AuditPreview.ps1` | Checks of the audit preview, extras, forensics answers and domain controller helpers. Changes the machine: a test VM only. |
| `tests/Test-*.ps1` (the others) | One subject each, with stand-ins; they change nothing. `tests/lib/` holds helpers. |

## Command line

All scripts are for Windows PowerShell 5.1 (`powershell -ExecutionPolicy Bypass -File ...`). `CP-Run.ps1` and `CyberPatriot-Toolkit.ps1` relaunch themselves elevated (UAC prompt) when started without admin rights; the read-only scripts below do not, so start them from an admin PowerShell.

| Script | Switches | Output |
|---|---|---|
| `CP-Run.ps1` | `-Config <file>` (default `cp-config.psd1` beside the script), `-Audit` (read-only preview), `-ForensicsDone` (same as `ForensicsDone = $true` in the config), `-Verify` (read-only re-check of what the last run set). With no switch at all it shows a menu: pick the config, then audit, forensics report, answers only, everything, or everything without removals. | Run log `cp-log-<date>-<time>-<pid>.txt` beside the scripts, `CP-Errors-<HHmmss>.txt` on the Desktop, `cp-desired.json` beside the scripts (read by `-Verify`), `C:\cp-quarantine` (administrators only) for removed files, deleted tasks as XML, the old folder permissions (`permissions-*.txt`) and, on a domain controller, `removed-domain-users.txt`. A bad config, or `Admins` that leaves you out, stops the run with exit code 1 before anything changes. |
| `Forensics-Report.ps1` | `-QuestionDir` (default: the Desktop, where the `Forensics Question*.txt` files are), `-SearchRoots` (default: every fixed drive) | `Forensics-Report-<HHmmss>.txt` on the Desktop, opened in Notepad |
| `Full-Audit.ps1` | none | `Full-Audit-<HHmmss>.txt` on the Desktop, opened in Notepad; `!!` lines are findings, repeated as prioritized FLAGS at the end |
| `Hunt.ps1` | `-From`, `-To` (default: two hours after Windows was installed until a minute before this boot) | `Hunt-<HHmmss>.txt` on the Desktop, opened in Notepad |

The run never removes the scoring engine: Defender exclusions, files, services, tasks and processes whose name or path contains `CyberPatriot` (such as the `C:\CyberPatriot` exclusion), `CCSClient` or `Bluefire` are kept.

Besides the system summary (users, groups, shares, tasks, autoruns, WMI, IFEO, LSA packages, Defender exclusions, extra findings, installed programs, services, listeners, recent files), Forensics-Report opens the evidence each question points at: hashes and decodes, folders and shares a question names (every file inside, `.gz`/`.zip` contents with the public IP addresses in them, certificate subjects, calendar events of a .ics or .vcs file), a task that starts at boot or a listening script with the script it runs and the listener (port, command line) beside it, every account's PowerShell history with the hosts its URLs name, Application and System events a question names by ID or source, registry keys a question names, and, on a domain controller, the domain users, privileged groups, policy templates and DNS zones. It also shows deleted files with their old path and account, browser downloads and history, hosts file entries, account SIDs and every listener with its command line; event questions search the Security and operational logs too. A credential scan answers "which account did the spray guess".

## Fast round (two pastes)

1. On the image, in an admin PowerShell: download this branch as a zip, expand it on the Desktop, and run `Forensics-Report.ps1` from the `windows` folder.
2. Build `cp-config.psd1` from the README and the report (follow `CONFIG-FROM-README.md`), with the forensics answers in `ForensicsAnswers` and `ForensicsDone = $true`.
3. One paste writes the config and runs everything:
   ```powershell
   [IO.File]::WriteAllBytes("$PWD\cp-config.psd1",[Convert]::FromBase64String('<base64 of the config>')); powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone
   ```
4. Read `CP-Errors-<time>.txt`; points missing: `.\CP-Run.ps1 -Verify`.

About 11 minutes from README to full score on the practice images. `-Audit` (below) is the slower, safer path when the config is uncertain.

## Extra findings (opt-in fixes)

`CP-Extras.ps1` checks 62 more things a CyberPatriot image can plant. Forensics-Report's system summary and `-Audit` always show what it finds; the run fixes one only when its name is in the config's `Fix` list (see `cp-config.example.psd1`). Anything found but not in `Fix` is listed in the error report. An unknown name in `Fix` is warned about. A fix that removes or switches off a program, DLL, script, task, rule, login or server the README names leaves it, with a "Kept ...: the README names ..." warning (the same rule as the run's start-up items).

| Name | What it finds (and what the fix does) |
|---|---|
| `PrivGroups` | Members of Backup Operators, Power Users, Remote Management Users and similar (fix keeps only what the config's `Groups` lists) |
| `PasswordRequired` | Enabled accounts flagged "password not required" |
| `Winlogon` | Userinit / Shell hijack |
| `AppInit` | AppInit_DLLs, or AppInit loading switched on (DLLs quarantined, signed DLLs required) |
| `SilentExit` | SilentProcessExit monitors and the IFEO GlobalFlag 0x200 flag |
| `PortProxy` | netsh portproxy forwards |
| `PsProfile` | PowerShell profile scripts (quarantined) |
| `PortRules` | Inbound allow rules that open a port, a range or every port for no program, Group Policy rules included (the port of a critical service, a required program or a README share stays open) |
| `RootCerts` | Root certificates from no known public CA (removes only thumbprints in `RemoveRootCerts`) |
| `Proxy` | System, per-user and WinHTTP proxy settings |
| `Firefox` | Unsafe settings in Firefox profiles (safe browsing, pop-ups, add-on installs, updates, HTTPS-only) |
| `EventLogs` | Event logs smaller than 32 MB (Application/System) or 192 MB (Security); a policy ChannelAccess that lets Everyone, anonymous or guests (Security: any user) read a log, and event forwarding to a collector the README does not name (policy value and its Registry.pol entry removed) |
| `LegalNotice` | No logon legal notice (text from `LegalNoticeText`) |
| `StoreGames` | Store (AppX) games for any user (never `RequiredApps`) |
| `DcAdmins`, `DcUsers` | Domain controller: Domain/Enterprise/Schema Admins not in the README's Admins or Groups; enabled domain users not in the README (disabled, never deleted; accounts of required services stay) |
| `DnsZones` | DNS zone transfers allowed, or AD zones taking non-secure updates |
| `ExploitProtection` | DEP / ASLR / Control Flow Guard switched off system-wide, or boot DEP not on for all programs |
| `PolicyFile` | Group Policy `Registry.pol` files (local computer and user; on a domain controller every domain policy) that turn Defender or Windows Update off, add Defender exclusions, or weaken a setting (AlwaysInstallElevated, WinRM Basic/unencrypted, NLA, UAC, token filter, attachment zone info, SmartScreen, firewall, Netlogon NT4 encryption, earlier versions hidden or not restorable, disk quotas off), or start programs at logon (a policy Run list: the program it starts is removed too). Entries are removed and the setting gets its safe value; a cleaned domain policy gets its version raised |
| `LsaPackages` | LSA Notification / Security / Authentication packages, and security support providers in SecurityProviders that are not Microsoft-signed DLLs in System32 (credssp.dll stays), that are not Microsoft files (password filters; DLL quarantined) |
| `NetshHelpers` | netsh helper DLLs that are not signed Microsoft files in System32 (DLL quarantined) |
| `AppCertDlls` | AppCertDlls entries (DLLs quarantined) |
| `UnquotedPaths` | Service program paths with spaces and no quotes (fix quotes them) |
| `ServicePerms` | Services that Everyone, Authenticated Users or Users may reconfigure, re-own or change the permissions of (fix takes only those rights away and logs the old permissions), and write rights of those groups set on the program file of a non-Windows service or its folders (they keep read and run) |
| `ForcedExtensions` | Chrome / Edge / Brave policies that force-install extensions |
| `OfficeMacros` | Office macros enabled without a prompt, or allowed in internet files (policy and per-user) |
| `BitsJobs` | BITS jobs of any user that run a command when they finish or fail (cancelled, as SYSTEM when needed, and checked to be gone; the script is quarantined) |
| `ChromeSettings` | Chrome profiles with ad topics, ad measurement or unsafe privacy settings (written to each profile and as policy) |
| `EdgeSettings` | Edge policies (machine, 32-bit view and each loaded user) that turn SmartScreen, the mistyped-address warning or site isolation off or allow certificate errors, mixed content or private network requests: back to no policy |
| `PowerSettings` | No password on wake, Automatic Maintenance disabled |
| `DcDirectory` | Domain controller: anyone may join computers, anonymous LDAP, Everyone in Pre-Windows 2000 access, delegation, accounts without Kerberos pre-authentication, users with service principal names (Kerberoasting; what a required service runs as keeps its names and delegation and is reported), user entries on AdminSDHolder, users with directory-replication rights (DCSync) |
| `DefaultProfile` | The Default user profile (`C:\Users\Default\NTUSER.DAT`, copied into every new account) and the logon screen's profile (`HKEY_USERS\.DEFAULT`): Run entries, screen savers outside Windows, weakened settings, Command Processor AutoRun; files in the Default profile's Excel XLSTART and Word STARTUP folders are quarantined unless KeepPaths or the README keeps them |
| `ComTasks` | Scheduled tasks (hidden ones too) whose COM handler DLL is outside Windows and Program Files, missing, or unsigned, System32 included (task, class and DLL removed) |
| `NetProviders` | Network providers that are not Windows' own in NetworkProvider\Order (they get every sign-in password): an unsigned one is removed from the order, a swapped Windows entry gets its own DLL back, a vendor's signed one is reported |
| `GpScripts` | Local Group Policy startup, shutdown, logon and logoff scripts, per-user ones included (the lists and the scripts they name are quarantined; on a domain controller a domain policy's computer start-up or shutdown list goes too when the config keeps none of its scripts, with the policy's version raised; domain user logon scripts are only reported) |
| `AccessibilityAT` | Accessibility tools under Accessibility\ATs that are not Windows' own or run a program outside the Windows folder (registration and Configuration entry removed) |
| `MozillaPrefs` | Firefox / Thunderbird pref files (`mozilla.cfg`, `defaults\pref`, Thunderbird profiles) that weaken TLS, OCSP, certificate pinning, HSTS preload, safe browsing, add-on signatures, the add-on blocklist and scopes, the content sandbox, data: URLs, breach alerts, DNS prefetch, remote content, scam detection or external GnuPG; lines of an AutoConfig file (`mozilla.cfg`) that start a program are deleted (a copy of the file is kept) |
| `LibreOfficeMacros` | LibreOffice macro security Low or Medium for a user (set to Very high) |
| `AdDescription` | A domain account description that contains a password (the description is cleared) |
| `AdProfilePath` | A domain account whose roaming profile or home folder is a share on another computer (an IP address, or a server outside the domain): the path is cleared and the old value logged |
| `TimeProvider` | A Windows Time provider DLL that is not the Windows time DLL (a swapped Windows entry gets its own DLL back, any other unsigned one is removed, a signed one is reported) |
| `DsrmLogon` | The Directory Services Restore Mode administrator can sign in over the network (turned off) |
| `DnsBlockList` | The DNS global query block list is off (turned on) |
| `ServiceFailure` | A service runs a command when it fails (the failure command is removed) |
| `PrintMonitor` | A print monitor whose driver is not a Windows print monitor (the same: put back, removed, or reported when a printer maker signed it) |
| `SignInHooks` | A user's logon script, `Load` or `Run` value in the registry, outside the usual Run lists (value removed, file quarantined) |
| `ProfilerEnv` | A .NET profiler set through environment variables: its DLL is loaded into every .NET program (variables removed) |
| `CmdAutoRun` | Command Prompt runs a script before every command (AutoRun is removed) |
| `ActiveSetup` | Active Setup runs a program from outside Windows for every user who signs in (the component is removed) |
| `RogueWsus` | Windows Update is pointed at a configured update server (the server is cleared) |
| `GppHistory` | A Group Policy preference still holds an encrypted password (the password is taken out of the policy file, a cached copy is quarantined) |
| `AdminSshKey` | An SSH key in the administrators authorized-keys file names somebody without an account here (removed, a copy of the file is kept); keys that name nobody are reported |
| `PsPolicy` | Group Policy sets the PowerShell execution policy to Bypass or Unrestricted (set to RemoteSigned) |
| `AeDebug` | AeDebug Debugger is not vsjitdebugger, drwtsn32 or WerFault (the value is removed). The main review removes it too |
| `WerHelpers` | A Windows Error Reporting RuntimeExceptionHelperModules value (its name is a DLL) outside Windows and Program Files (the value is removed, the DLL quarantined) |
| `PrintProcessors` | A print processor whose driver is not winprint.dll (Windows' own entry is put back, a signed one is reported, any other is removed). The main review does this too |
| `VerifierDlls` | An Image File Execution Options VerifierDlls value (removed). The main review removes it too |
| `DomainScripts` | Domain controller: a script in a domain policy's scripts.ini or psscripts.ini that the README (or KeepLogonScripts) does not name: entry removed, script quarantined, the policy's version raised |
| `GppRunItems` | Domain controller: a Group Policy preference item (Registry.xml) that adds a Run / RunOnce value for a program outside Windows and Program Files: item removed, program quarantined |
| `TaskCopyOut` | A line in a scheduled task's script (.cmd, .bat, .ps1) or decoded -EncodedCommand that copies or uploads files to a share or web address the README does not name (line removed, script copied to the quarantine folder first) |
| `FtpUsers` | FileZilla Server (1.x users.xml, 0.9 FileZilla Server.xml): logins not in Users, Admins or FtpUsers and the anonymous login removed (with FtpUsers empty and no login in Users or Admins, or a login the README names, the logins stay with a warning), mount points to folders FtpFolders does not give the login removed (a whole drive or system folder is reported); file copied first, service restarted, old file back if it does not run; 1.x: FtpReadOnly, FtpNetworks, FtpMaxSessions and FtpDisabled applied, a mount on a parent of the README's folder narrowed to it, a README login without a password given a random one (filezilla-server-crypt.exe; missing: red warning) |
| `IisAnonymous` | web.config rules that let everyone in (`<allow users="?"/>`, `"*"`, URL authorization Allow): reported; in a folder IisStaffOnly names or the README says only staff may open, replaced by a rule that keeps anonymous visitors out (copy first) |
| `TaskCallOut` | A line in a scheduled task's script (.cmd, .bat, .ps1) that calls a script or program in ProgramData, a user's folder or a Temp folder the README does not name (line removed after a copy of the script, the callee quarantined; without a README only reported) |
| `Robocopy` | A backup job (robocopy in a task's script or action, or an .rcj job file) that deletes files with /MIR, /PURGE, /MOV or /MOVE: the switch is taken out (/MIR becomes /E) unless RobocopyKeep keeps it; /COPY without S, /XF, /XD, /CREATE, /R:0 and /LOG: are reported |
| `GpExtensions` | A Group Policy client extension whose DLL lies outside Windows and Program Files (key saved to the quarantine folder, DLL quarantined, key removed) |
| `TelemetryCommand` | A compatibility telemetry controller entry whose Command is not a Microsoft-signed program in System32 or SysWOW64, or names another program or script (Windows\Temp, Windows\Tasks, ProgramData ...); key saved, file quarantined, key removed; one the README names stays with a warning |
| `SnmpSettings` | SNMP: communities, permitted managers and trap destinations neither SnmpKeep nor a README sentence about SNMP names (removed; where nothing present is named only reported, so the last community stays), a community that may write (READ ONLY unless SnmpKeep.Write or the README asks for write), EnableAuthenticationTraps off (set to 1); a running SNMP service is restarted |
| `TermServiceDll` | The Remote Desktop service loads another DLL than termsrv.dll, as RDP Wrapper does (set back) |
| `BootExecute` | A program started before Windows loads: BootExecute, SetupExecute, Execute, S0InitialCommand (set back) |
| `Shims` | Application compatibility databases installed by hand (removed, .sdb file quarantined) |
| `OpenCommand` | A replaced open command for programs, scripts or consoles, for the machine or one user (set back or removed); a common file type (.txt, .ps1, .vbs, .js, .reg, .lnk, .html, .htm, .exe, .bat, .cmd) whose class is not Windows' own and runs a program outside Windows and Program Files (Windows' class back, the planted class removed after a copy, its program quarantined; a class the README names stays) |
| `StartupFolder` | A Startup folder that points somewhere else (set back) |
| `OfficeTest` | The "Office test" key with a DLL for every Office program (removed) |
| `AmsiOff` | AmsiEnable = 0 for a user (removed); a foreign AMSI provider is only shown |

## Run order

1. Take a VM snapshot (practice). Read the README and every Forensics Question.
2. Copy `cp-config.example.psd1` to `cp-config.psd1` and fill it in (table below).
3. Check, changing nothing (optional once you trust the config: `Forensics-Report.ps1` already lists the users, shares, tasks, autoruns, WMI subscriptions, services, listeners and recent files the run acts on). Besides accounts, services and shares, the audit lists every installed program with a verdict (KEEP = the README requires it, REMOVE = would be uninstalled, UNKNOWN = decide by hand) and every autorun, scheduled task, backdoor service, IFEO debugger, replaced accessibility tool (sethc, utilman, ...), script-running listener, WMI subscription and file the run would remove (whole-drive scan, a few minutes): check those against the forensics questions first. Autoruns, tasks and services that run a script file (.cmd .bat .ps1 .vbs .js .wsf) from outside Windows and Program Files count as backdoors even though cmd.exe or powershell.exe themselves are fine; the run deletes them, quarantines the script, and restores a replaced sethc/utilman with `sfc /scanfile` (only once ForensicsDone is set).
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Audit
   ```
4. Answer the forensics questions (or put them in `ForensicsAnswers`; questions that only need a file hash or a decode are worked out by the run). Only blank or `<Type Answer Here>` ANSWER lines are written: an example answer in the file is left alone and never solved instead of the real question. Several ANSWER lines take an array: `3 = @('flint', 'mallory')`. Set `ForensicsDone = $true` in the config.
5. Run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1
   ```
6. Read `CP-Errors-<time>.txt` on the Desktop. Every `[!]` line is something a person has to decide. The "removed / quarantined this run" list under it shows what was already dealt with: a file warned about above may be in it (and in `C:\cp-quarantine`).
   Points missing, or the score dropped? `powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Verify` (read-only) re-checks every registry value and service the run set, plus WMI subscriptions, firewall, Defender and the README accounts (on a domain controller also the privileged groups and the domain password policy; user rights and the audit policy are not re-checked), and prints the command that fixes each one that is not in place.
7. Click through any uninstaller windows, reboot, wait two minutes, read the scoring report.
8. Use `CyberPatriot-Toolkit.ps1` (menu) for anything left. Menu option `C` loads the same config.

Getting the files onto the VM: open PowerShell in the VM and paste this. It downloads the `windows` branch to the Desktop and opens the folder (while the scripts live on the `windows` branch; change `windows` to `main` in both places once they are merged):

```powershell
cd $HOME\Desktop; [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; iwr https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads/windows.zip -OutFile cp.zip -UseBasicParsing; Expand-Archive cp.zip . -Force; cd cp-linux-hardening-windows\windows
```

## Filling in the config from a README

| README text | Config setting |
|---|---|
| Authorized Administrators | `Admins = @('name', 'name')` - names only |
| Authorized Users | `Users = @(...)` |
| Critical Services | `CriticalServices = @('RDP')` - keywords `RDP`, `IIS`, `SMB`, `FTP`, `DNS`, `SSH`, `Print`, `WinRM`, `SNMP`, `Telnet`, `SMTP`, `NFS`, `LPD`, `TFTP`, `BranchCache`, or an exact service name or display name (`'Print Spooler'`) |
| Software that must stay ("authorized", "required", "employees use") | `RequiredApps = @('Google Chrome', 'Wireshark')` - part of the name shown in Settings > Apps |
| Software to keep up to date | `UpdateApps = @('Google.Chrome', ...)` - winget ids |
| Default browser | `DefaultBrowser = 'Chrome'` (or `'Firefox'`, `'Edge'`) |
| "Create a group X and add a, b" | `Groups = @{ 'X' = @('a', 'b') }` |
| A folder that must stay shared | `Shares = @( @{ Name = 'Handbook'; Path = 'C:\Shares\Handbook' } )` |
| Any other share that must stay (its path is not in the README) | `KeepShares = @('Scans$')` - if its share permissions let Everyone, Anonymous or Guests change it, it stays but they go; the README's accounts for it (read-only: Read; none named: Admins and Users) get Change |
| Business files that must not be removed | `KeepPaths = @('D:\Projects')` |
| Hosts file entries the README keeps, and every host or device it names | `KeepHosts = @('server1.example')` |
| The README as a file when the desktop has no readable copy (for the hosts check, and the start-up items, shares, processes, debuggers, script files, program folders and firewall rules the README names, which stay) | `ReadmePath = 'C:\Users\Public\README.html'` |
| Chrome may not get round a web filter, or a supervised group uses it | `ChromeSupervised = $true` with `Fix = @('ChromeSettings')` |
| Remote Desktop idle and disconnected limits, clipboard and drive redirection, Restricted Admin, the client's server check, session takeover only with consent | `RdpSettings = @{ IdleMinutes = 15; NoClipboard = $true }` |
| A required program's own settings, line by line | `AppSettings = @('ExampleApp \| C:\ProgramData\ExampleApp\app.ini \| [server]max_clients \| <=40')`; VALUE `<delete>` takes a key out |
| Only administrators may change a program | `AdminOnlyFolders = @('C:\Program Files\ExampleApp')` |
| Only administrators may change the business's own scripts (in a KeepPaths folder) | `AdminOnlyScripts = $true` |
| SMB server idle disconnect, encryption, refusing unencrypted clients, SMB1 access auditing | `SmbServer = @{ AutoDisconnect = 60; EncryptData = $true }` |
| Domain controller values the run sets on every DC (LDAP bind logging, Kerberos certificate mapping and PAC signature, Schannel mapping, Netlogon seal, strict replication, DNS server settings): one the README keeps as it is | `DcSettings = @('-DnsSec')` |
| Windows Time sources, polling, serving, logging, no time policy | `TimeService = @{ NtpServers = @('192.0.2.1'); Serve = $true }` |
| Web folders open to everyone (anonymous access, CORS `*`) | `KeepWebOpen = @('Site/files')` |
| Web folders only staff may open (`IisAnonymous` fix) | `IisStaffOnly = @('Intranet/hr')` |
| The largest upload the README allows (bytes; else IIS's 30000000) | `IisMaxContentLength = 104857600` |
| Longer HTTP.sys request headers the README needs (else at most 16384 bytes) | `HttpSysLimits = @{ MaxRequestBytes = 65534 }` |
| FTP-only logins and each login's folders (FileZilla Server, `FtpUsers` fix) | `FtpUsers = @('scanner')`, `FtpFolders = @{ scanner = @('/incoming') }` |
| FTP logins that may only read, their networks, a session limit, logins that are off (FileZilla Server 1.x, `FtpUsers` fix) | `FtpReadOnly = @('alice')`, `FtpNetworks = @{ alice = '192.0.2.0/24' }`, `FtpMaxSessions = 2`, `FtpDisabled = @('alice')` |
| SNMP communities, managers and trap destinations the README names (`SnmpSettings` fix) | `SnmpKeep = @{ Communities = @('monitor'); Managers = @('localhost', '192.0.2.5') }` |
| Robocopy switches the README keeps in a backup job | `RobocopyKeep = @('/MIR')` |
| Scheduled tasks the README keeps (the COM handler task repair leaves them) | `KeepTasks = @('\Example\Nightly sync')` |
| Old protocols or ciphers the README keeps (they win over the baseline; the run prints `Kept TLS 1.1 (config)`) | `KeepProtocols = @('TLS 1.1')` |
| IIS basic-authentication logon method a README names for a site or folder | `IisLogonMethod = @{ 'Site1/upload' = 'Network' }` |
| Nothing is shared from this machine | `FileSharing = 'off'` (stops the Server service; `'leave'` otherwise) |
| Remote Desktop required / not needed | `RemoteDesktop = 'required'` / `'off'` (`'leave'` when the README is silent) |
| A README account's password is given ("maren - password: ...") | `KeepPasswords = @('maren')` - names only; everyone else gets a new password |
| "Must choose a new password at next logon" | `ChangeAtLogon = @('name')` |
| A service or task logs on with an account whose password the README calls weak or known | `RotateServicePasswords = @('name')` - the account gets the new password, and so does every service and password-logon task on this machine that runs as it (a running service is started again); without it the password is left alone, because they would stop working |
| Guest account must stay enabled | `KeepGuest = $true` |
| The README asks for a specific password length, age or lockout | `PasswordPolicy = @{ MinimumPasswordLength = 10 }` (keys are listed in the example config) |
| Software the README does not allow, or a program the run cannot judge | `RemoveSoftware = @('part of name')`, `RemoveFiles = @('C:\full\path')` |
| Forensics answers worked out from the report | `ForensicsAnswers = @{ 1 = '...'; 3 = @('a', 'b') }` |
| Findings from the report's "Extra findings" lines | `Fix = @('Winlogon', ...)` (names are in the table above), `RemoveRootCerts`, `LegalNoticeText` |
| A step the README forbids | `SkipSteps = @('Network adapters')` (wildcards on the step names the run prints) |
| A CIS baseline value the README does not want | `BaselineSkip = @('registry name')`, all of them `Baseline = $false`; Defender's attack surface rules `DefenderExtras = $false` |
| A domain account's own logon script the README authorizes | `KeepLogonScripts = @('name.bat')` |
| Accounts have logon scripts the README mentions without naming them (else a README that names none clears every account's script path) | `KeepLogonScriptPaths = $true` |
| "Do not install feature updates" | leave `InstallWindowsUpdates = $false`, or `$true` for security updates only |

More of the mapping, and what to leave out of `ForensicsAnswers`, is in `CONFIG-FROM-README.md`.

The run refuses to start if `Admins` is empty, if your own account is not in `Admins`, or if the config would remove half or more of the accounts on the machine.

## What changed from the original scripts

| Problem on the Round 2 images | Fix |
|---|---|
| README data was typed into a script per image | One `CP-Run.ps1`; the README goes in `cp-config.psd1` |
| Nothing stopped a run before forensics were answered | `ForensicsDone` gate: no users, files, programs or backdoors are removed until it is `$true` |
| Minesweeper in `C:\Program Files\Minesweeper` and HFS in `C:\HFS` were missed (not "installed") | Every folder in both Program Files folders and the root of `C:` is compared with the installed-programs list and the README; games and tools are quarantined, the rest reported |
| Defender `.exe` exclusion survived (set by policy) | Policy exclusions under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions` are removed too |
| `SharpHound.zip` was listed but not removed | Tool names extended (SharpHound, BloodHound, Rubeus, LaZagne, PsExec, HFS and more); the file scan now covers the whole drive, not three folders |
| `staff.csv` with passwords in the share | New content scan of text files; matches inside README shares are quarantined, the rest reported |
| Backdoor (netcat renamed `nvhostsvc.exe` in System32) was not listening when checked | Every `.exe` in Windows, System32 and SysWOW64 is checked for original file name and signature; unsigned files that a service, task or Run key starts are removed with their launcher. Ports are sampled three times and mapped to program, file and signature |
| AnyDesk's port 7070 was mistaken for the backdoor | Known remote-tool ports are labelled (7070 AnyDesk, 5938 TeamViewer, 5900 VNC) |
| AnyDesk / TeamViewer firewall rules left after uninstall | Inbound allow rules for prohibited tools, or whose program no longer exists, are removed |
| A start-up script was removed, the second script it called stayed | What the script of a removed Run entry, task, service, start-up item or logon script calls (call, start, cmd /c, powershell -File, Start-Process; two levels) is quarantined when it is unsigned and not kept by the config, otherwise reported with its path; what a kept script calls is reported |
| App updates needed winget, which was not on the image | Direct downloads for LibreOffice (with mirror fallback), Thunderbird, Firefox and OpenRocket, added to Chrome, Notepad++ and 7-Zip |
| "Update by hand" warning for an already-current Thunderbird | Installed version is compared with the latest before warning |
| Old 7-Zip left beside the new one | Older duplicate versions are uninstalled |
| Windows Update ended at "notify", and gpupdate undid registry edits | Policy set to option 4; if Local Group Policy's `Registry.pol` holds the value, it is changed there too, then verified |
| Feature updates must not be installed | Optional step installs security and quality updates only |
| ASP.NET `customErrors mode="Off"` | Set to `RemoteOnly` at server level and in every site `web.config` |
| IIS settings of one pool, site or folder in `applicationHost.config` | A pool's failure programs (orphan, shutdown) and .NET profiler variables go; every site logs with client address and user name; a folder weaker than its site (anonymous, no SSL, another logon method) gets the site's setting; handlers outside the Windows folder are reported; a handler that runs audio, video, pictures, documents or archives through a script engine goes (here and in every web.config) |
| `web.config` opened what IIS hides | A CORS `*` header, `<remove segment="App_Data"/>` and MIME types for backup or source files are removed |
| Copy and paste into the VM did not work | The VMware Tools user agent is started if it is missing |
| A check dropped during an install and came back | A final check re-reads firewall, Defender, required services, update policy, shares and accounts |
| Required software could be removed (Wireshark on an image that authorizes it) | Anything matching `RequiredApps` is never uninstalled, quarantined or firewalled off |
| Files deleted permanently | Programs, startup items, web shells and sensitive files go to `C:\cp-quarantine`; tool files too, and tasks as XML; only media is deleted |

Kept as they were: password policy, lockout, audit policy, UAC, SMB1 and signing, RDP NLA, Remote Assistance, Ctrl+Alt+Del, AutoPlay, Defender, SmartScreen and the security options. All of those scored cleanly.

## Least certain parts

Check these first on a practice image:

- **Syntax of the whole file**, as said above.
- **`Registry.pol` edit** (`Set-PolDword`): changes a 4-byte number in place and keeps `Registry.pol.cp-backup`. Only runs when the file already contains that Windows Update value.
- **Unsigned-file removal in System32**: the rule is "not Microsoft, not signed, and started by a service, task or Run key, or listening". A legitimate unsigned third-party helper would match. Files are quarantined and services disabled, not deleted.
- **OpenRocket silent install** (`-q`) and the **LibreOffice mirror URLs and file name pattern**: written from memory.
- **Whole-drive file scan**: slower than the old three-folder scan.
- **Stale firewall rule removal**: removes any inbound allow rule whose program path no longer exists outside `C:\Windows`.

## Always by hand

Forensics questions; reading the error report; anything the README asks that the config cannot express; your own account's "password never expires" flag (reported, never changed); Store apps; browser settings; Windows feature updates (never install them).

## Domain controllers

On a domain controller (`CP-Domain.ps1`, loaded by `CP-Run.ps1`) the same config drives the domain instead of the local machine:

- **Users and groups**: unauthorized domain users are removed (none when half or more of them would go; accounts that required services, kept tasks or IIS pools run as stay and are reported), the privileged groups (Domain / Enterprise / Schema Admins, the Operators groups, DnsAdmins and so on) keep only README administrators, account flags are fixed (password required and expiring, Kerberos pre-authentication on, no reversible encryption, no delegation) and README accounts get the new password. Built-in Administrator, Guest and krbtgt are found by SID.
- **Password, lockout and Kerberos policy** are set on the domain, with the config's `PasswordPolicy`; weaker values in any other domain policy are corrected.
- **User rights and the audit policy** are written to the Default Domain Controllers Policy and applied. That policy re-applies its own values at every refresh, so a local change does not last. The original template is kept in `C:\cp-quarantine` as `GPO-…-GptTmpl.inf.before-cp`: it shows what was planted.
- **Network components are left alone.** File and Printer Sharing, Client for Microsoft Networks, IPv6, DNS registration and NetBIOS stay as they are (SYSVOL and NETLOGON need them), and bindings an earlier run removed are put back. The final check confirms port 445, SYSVOL and Active Directory answer.

- **Group Policy files and directory settings** (opt-in extras `PolicyFile` and `DcDirectory`): the `Registry.pol` of every domain policy in SYSVOL is checked and cleaned like the local ones, and users with directory-replication rights (DCSync), service principal names (Kerberoasting) or entries on AdminSDHolder are reported and fixed.

Directory writes that need Domain or Enterprise Admins (a GPO's version number, `dsHeuristics`) run as SYSTEM through a one-off scheduled task, so the run works from an account that is only in the built-in Administrators group.

## Real CyberPatriot forensics files

A real question file starts with an instructions block that shows an example question with its own `ANSWER:` lines (one of them blank), then a line of `=====`, then the scored question. Only the part below that line is read, filled in or counted as unanswered.
