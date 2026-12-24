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
| `Full-Audit.ps1` | Read-only full audit with prioritized flags. |
| `Hunt.ps1` | Read-only whole-drive sweep for planted files. |
| `cp-config.example.psd1` | Template. Copy to `cp-config.psd1` and fill in from the README. |
| `CONFIG-FROM-README.md` | How to turn a README and the forensics report into a config (for a person or an AI agent). |
| `configs/` | Three filled-in examples: the two CP19 Round 2 images and one Windows Server 2022 practice server (`server.psd1`). |
| `tests/Test-AuditPreview.ps1` | Offline checks of the audit preview, extras, forensics answers and domain controller helpers. |

## Command line

All scripts are for Windows PowerShell 5.1 (`powershell -ExecutionPolicy Bypass -File ...`). `CP-Run.ps1` and `CyberPatriot-Toolkit.ps1` relaunch themselves elevated (UAC prompt) when started without admin rights; the read-only scripts below do not, so start them from an admin PowerShell.

| Script | Switches | Output |
|---|---|---|
| `CP-Run.ps1` | `-Config <file>` (default `cp-config.psd1` beside the script), `-Audit` (read-only preview), `-ForensicsDone` (same as `ForensicsDone = $true` in the config), `-Verify` (read-only re-check of what the last run set). With no switch at all it shows a menu: pick the config, then audit, forensics report, answers only, everything, or everything without removals. | Run log `cp-log-<date>-<time>-<pid>.txt` beside the scripts, `CP-Errors-<HHmmss>.txt` on the Desktop, `cp-desired.json` beside the scripts (read by `-Verify`), `C:\cp-quarantine` for removed files. A bad config, or `Admins` that leaves you out, stops the run with exit code 1 before anything changes. |
| `Forensics-Report.ps1` | `-QuestionDir` (default: the Desktop, where the `Forensics Question*.txt` files are), `-SearchRoots` (default: every fixed drive) | `Forensics-Report-<HHmmss>.txt` on the Desktop, opened in Notepad |
| `Full-Audit.ps1` | none | `Full-Audit-<HHmmss>.txt` on the Desktop, opened in Notepad; `!!` lines are findings, repeated as prioritized FLAGS at the end |
| `Hunt.ps1` | `-From`, `-To` (default: two hours after Windows was installed until a minute before this boot) | `Hunt-<HHmmss>.txt` on the Desktop, opened in Notepad |

The run never removes the scoring engine: Defender exclusions, files, services, tasks and processes whose name or path contains `CyberPatriot` (such as the `C:\CyberPatriot` exclusion), `CCSClient` or `Bluefire` are kept.

Besides the system summary (users, groups, shares, tasks, autoruns, WMI, IFEO, LSA packages, Defender exclusions, extra findings, installed programs, services, listeners, recent files), Forensics-Report opens the evidence each question points at: hashes and decodes, folders and shares a question names (every file inside, `.gz`/`.zip` contents with the public IP addresses in them, certificate subjects), every account's PowerShell history with the hosts its URLs name, Application and System events a question names by ID or source, registry keys a question names, and, on a domain controller, the domain users, privileged groups, policy templates and DNS zones. A credential scan answers "which account did the spray guess".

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

`CP-Extras.ps1` checks 49 more things a CyberPatriot image can plant. Forensics-Report's system summary and `-Audit` always show what it finds; the run fixes one only when its name is in the config's `Fix` list (see `cp-config.example.psd1`). Anything found but not in `Fix` is listed in the error report. An unknown name in `Fix` is warned about.

| Name | What it finds (and what the fix does) |
|---|---|
| `PrivGroups` | Members of Backup Operators, Power Users, Remote Management Users and similar (fix keeps only what the config's `Groups` lists) |
| `PasswordRequired` | Enabled accounts flagged "password not required" |
| `Winlogon` | Userinit / Shell hijack |
| `AppInit` | AppInit_DLLs, or AppInit loading switched on (DLLs quarantined, signed DLLs required) |
| `SilentExit` | SilentProcessExit monitors and the IFEO GlobalFlag 0x200 flag |
| `PortProxy` | netsh portproxy forwards |
| `PsProfile` | PowerShell profile scripts (quarantined) |
| `PortRules` | Inbound allow rules that open a port for no program |
| `RootCerts` | Root certificates from no known public CA (removes only thumbprints in `RemoveRootCerts`) |
| `Proxy` | System, per-user and WinHTTP proxy settings |
| `Firefox` | Unsafe settings in Firefox profiles (safe browsing, pop-ups, add-on installs, updates, HTTPS-only) |
| `EventLogs` | Event logs smaller than 32 MB (Application/System) or 192 MB (Security) |
| `LegalNotice` | No logon legal notice (text from `LegalNoticeText`) |
| `StoreGames` | Store (AppX) games for any user (never `RequiredApps`) |
| `DcAdmins`, `DcUsers` | Domain controller: Domain/Enterprise/Schema Admins not in the README; enabled domain users not in the README (disabled, never deleted) |
| `DnsZones` | DNS zone transfers allowed, or AD zones taking non-secure updates |
| `ExploitProtection` | DEP / ASLR / Control Flow Guard switched off system-wide, or boot DEP not on for all programs |
| `PolicyFile` | Group Policy `Registry.pol` files (local computer and user; on a domain controller every domain policy) that turn Defender or Windows Update off, add Defender exclusions, or weaken a setting (AlwaysInstallElevated, WinRM Basic/unencrypted, NLA, UAC, token filter, attachment zone info, SmartScreen, firewall). Entries are removed and the setting gets its safe value; a cleaned domain policy gets its version raised |
| `LsaPackages` | LSA Notification / Security / Authentication packages that are not Microsoft files (password filters) |
| `NetshHelpers` | netsh helper DLLs that are not signed Microsoft files in System32 (DLL quarantined) |
| `AppCertDlls` | AppCertDlls entries (DLLs quarantined) |
| `UnquotedPaths` | Service program paths with spaces and no quotes (fix quotes them) |
| `ServicePerms` | Services that Everyone, Authenticated Users or Users may reconfigure, re-own or change the permissions of (fix rewrites the service ACL) |
| `ForcedExtensions` | Chrome / Edge / Brave policies that force-install extensions |
| `OfficeMacros` | Office macros enabled without a prompt, or allowed in internet files (policy and per-user) |
| `BitsJobs` | BITS jobs of any user that run a command when they finish or fail (cancelled, as SYSTEM when needed, and checked to be gone; the script is quarantined) |
| `ChromeSettings` | Chrome profiles with ad topics, ad measurement or unsafe privacy settings (written to each profile and as policy) |
| `PowerSettings` | No password on wake, Automatic Maintenance disabled |
| `DcDirectory` | Domain controller: anyone may join computers, anonymous LDAP, Everyone in Pre-Windows 2000 access, delegation, accounts without Kerberos pre-authentication, users with service principal names (Kerberoasting), user entries on AdminSDHolder, users with directory-replication rights (DCSync) |
| `DefaultProfile` | The Default user profile (`C:\Users\Default\NTUSER.DAT`, copied into every new account) and the logon screen's profile (`HKEY_USERS\.DEFAULT`): Run entries, screen savers outside Windows, weakened settings |
| `ComTasks` | Scheduled tasks (hidden ones too) whose COM handler DLL is outside Windows and Program Files (task, class and DLL removed) |
| `NetProviders` | Network providers that are not Windows' own in NetworkProvider\Order (they get every sign-in password; removed from the order) |
| `GpScripts` | Local Group Policy startup, shutdown, logon and logoff scripts in scripts.ini / psscripts.ini (the lists are quarantined) |
| `AccessibilityAT` | Accessibility tools under Accessibility\ATs that are not Windows' own or run a program outside the Windows folder (registration and Configuration entry removed) |
| `MozillaPrefs` | Firefox / Thunderbird pref files (`mozilla.cfg`, `defaults\pref`, Thunderbird profiles) that weaken TLS, safe browsing, add-on signatures, remote content or scam detection |
| `LibreOfficeMacros` | LibreOffice macro security Low or Medium for a user (set to Very high) |
| `AdDescription` | A domain account description that contains a password (the description is cleared) |
| `AdProfilePath` | A domain account whose roaming profile or home folder is a share on another computer (an IP address, or a server outside the domain): the path is cleared and the old value logged |
| `TimeProvider` | A Windows Time provider DLL that is not the Windows time DLL (the provider is removed) |
| `DsrmLogon` | The Directory Services Restore Mode administrator can sign in over the network (turned off) |
| `DnsBlockList` | The DNS global query block list is off (turned on) |
| `ServiceFailure` | A service runs a command when it fails (the failure command is removed) |
| `PrintMonitor` | A print monitor whose driver is not a Windows print monitor (the key is removed) |
| `CmdAutoRun` | Command Prompt runs a script before every command (AutoRun is removed) |
| `ActiveSetup` | Active Setup runs a program from outside Windows for every user who signs in (the component is removed) |
| `RogueWsus` | Windows Update is pointed at a configured update server (the server is cleared) |
| `GppHistory` | A cached Group Policy preference still holds an encrypted password (the file is removed) |
| `AdminSshKey` | An SSH key in the administrators authorized-keys file is not a local account (that key is removed) |
| `PsPolicy` | Group Policy sets the PowerShell execution policy to Bypass or Unrestricted (set to RemoteSigned) |
| `AeDebug` | AeDebug Debugger is not vsjitdebugger, drwtsn32 or WerFault (the value is removed). The main review removes it too |
| `PrintProcessors` | A print processor whose driver is not winprint.dll (the key is removed). The main review removes it too |
| `VerifierDlls` | An Image File Execution Options VerifierDlls value (removed). The main review removes it too |
| `TermServiceDll` | The Remote Desktop service loads another DLL than termsrv.dll, as RDP Wrapper does (set back) |
| `BootExecute` | A program started before Windows loads: BootExecute, SetupExecute, Execute, S0InitialCommand (set back) |
| `Shims` | Application compatibility databases installed by hand (removed, .sdb file quarantined) |
| `OpenCommand` | A replaced open command for programs, scripts or consoles, for the machine or one user (set back or removed) |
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
   Points missing, or the score dropped? `powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -Verify` (read-only) re-checks every registry value and service the run set, plus WMI subscriptions, firewall, Defender and the README accounts, and prints the command that fixes each one that is not in place.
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
| Critical Services | `CriticalServices = @('RDP')` - keywords `RDP`, `IIS`, `SMB`, `FTP`, `DNS`, `SSH`, `Print`, `WinRM`, `SNMP`, `Telnet`, `SMTP`, or an exact service name |
| Software that must stay ("authorized", "required", "employees use") | `RequiredApps = @('Google Chrome', 'Wireshark')` - part of the name shown in Settings > Apps |
| Software to keep up to date | `UpdateApps = @('Google.Chrome', ...)` - winget ids |
| Default browser | `DefaultBrowser = 'Chrome'` (or `'Firefox'`, `'Edge'`) |
| "Create a group X and add a, b" | `Groups = @{ 'X' = @('a', 'b') }` |
| A folder that must stay shared | `Shares = @( @{ Name = 'Handbook'; Path = 'C:\Shares\Handbook' } )` |
| Business files that must not be removed | `KeepPaths = @('D:\Projects')` |
| Nothing is shared from this machine | `FileSharing = 'off'` (stops the Server service; `'leave'` otherwise) |
| Remote Desktop required / not needed | `RemoteDesktop = 'required'` / `'off'` (`'leave'` when the README is silent) |
| A README account's password is given ("maren - password: ...") | `KeepPasswords = @('maren')` - names only; everyone else gets a new password |
| "Must choose a new password at next logon" | `ChangeAtLogon = @('name')` |
| Guest account must stay enabled | `KeepGuest = $true` |
| The README asks for a specific password length, age or lockout | `PasswordPolicy = @{ MinimumPasswordLength = 10 }` (keys are listed in the example config) |
| Software the README does not allow, or a program the run cannot judge | `RemoveSoftware = @('part of name')`, `RemoveFiles = @('C:\full\path')` |
| Forensics answers worked out from the report | `ForensicsAnswers = @{ 1 = '...'; 3 = @('a', 'b') }` |
| Findings from the report's "Extra findings" lines | `Fix = @('Winlogon', ...)` (names are in the table above), `RemoveRootCerts`, `LegalNoticeText` |
| A step the README forbids | `SkipSteps = @('Network adapters')` (wildcards on the step names the run prints) |
| A CIS baseline value the README does not want | `BaselineSkip = @('registry name')`, all of them `Baseline = $false`; Defender's attack surface rules `DefenderExtras = $false` |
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
| App updates needed winget, which was not on the image | Direct downloads for LibreOffice (with mirror fallback), Thunderbird, Firefox and OpenRocket, added to Chrome, Notepad++ and 7-Zip |
| "Update by hand" warning for an already-current Thunderbird | Installed version is compared with the latest before warning |
| Old 7-Zip left beside the new one | Older duplicate versions are uninstalled |
| Windows Update ended at "notify", and gpupdate undid registry edits | Policy set to option 4; if Local Group Policy's `Registry.pol` holds the value, it is changed there too, then verified |
| Feature updates must not be installed | Optional step installs security and quality updates only |
| ASP.NET `customErrors mode="Off"` | Set to `RemoteOnly` at server level and in every site `web.config` |
| Copy and paste into the VM did not work | The VMware Tools user agent is started if it is missing |
| A check dropped during an install and came back | A final check re-reads firewall, Defender, required services, update policy, shares and accounts |
| Required software could be removed (Wireshark on an image that authorizes it) | Anything matching `RequiredApps` is never uninstalled, quarantined or firewalled off |
| Files deleted permanently | Programs, startup items, web shells and sensitive files go to `C:\cp-quarantine`; media and tool files are still deleted |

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

- **Users and groups**: unauthorized domain users are removed, the privileged groups (Domain / Enterprise / Schema Admins, the Operators groups, DnsAdmins and so on) keep only README administrators, account flags are fixed (password required and expiring, Kerberos pre-authentication on, no reversible encryption, no delegation) and README accounts get the new password. Built-in Administrator, Guest and krbtgt are found by SID.
- **Password, lockout and Kerberos policy** are set on the domain.
- **User rights and the audit policy** are written to the Default Domain Controllers Policy and applied. That policy re-applies its own values at every refresh, so a local change does not last. The original template is kept in `C:\cp-quarantine` as `GPO-…-GptTmpl.inf.before-cp`: it shows what was planted.
- **Network components are left alone.** File and Printer Sharing, Client for Microsoft Networks, IPv6, DNS registration and NetBIOS stay as they are (SYSVOL and NETLOGON need them), and bindings an earlier run removed are put back. The final check confirms port 445, SYSVOL and Active Directory answer.

- **Group Policy files and directory settings** (opt-in extras `PolicyFile` and `DcDirectory`): the `Registry.pol` of every domain policy in SYSVOL is checked and cleaned like the local ones, and users with directory-replication rights (DCSync), service principal names (Kerberoasting) or entries on AdminSDHolder are reported and fixed.

Directory writes that need Domain or Enterprise Admins (a GPO's version number, `dsHeuristics`) run as SYSTEM through a one-off scheduled task, so the run works from an account that is only in the built-in Administrators group.

## Real CyberPatriot forensics files

A real question file starts with an instructions block that shows an example question with its own `ANSWER:` lines (one of them blank), then a line of `=====`, then the scored question. Only the part below that line is read, filled in or counted as unanswered.

`CP-Extras.ps1` checks 49 more things a CyberPatriot image can plant. Forensics-Report's system summary and `-Audit` always show what it finds; the run fixes one only when its name is in the config's `Fix` list (see `cp-config.example.psd1`). Anything found but not in `Fix` is listed in the error report. An unknown name in `Fix` is warned about.

| Name | What it finds (and what the fix does) |
|---|---|
| `PrivGroups` | Members of Backup Operators, Power Users, Remote Management Users and similar (fix keeps only what the config's `Groups` lists) |
| `PasswordRequired` | Enabled accounts flagged "password not required" |
| `Winlogon` | Userinit / Shell hijack |
| `AppInit` | AppInit_DLLs, or AppInit loading switched on (DLLs quarantined, signed DLLs required) |
| `SilentExit` | SilentProcessExit monitors and the IFEO GlobalFlag 0x200 flag |
| `PortProxy` | netsh portproxy forwards |
| `PsProfile` | PowerShell profile scripts (quarantined) |
| `PortRules` | Inbound allow rules that open a port for no program |
| `RootCerts` | Root certificates from no known public CA (removes only thumbprints in `RemoveRootCerts`) |
| `Proxy` | System, per-user and WinHTTP proxy settings |
| `Firefox` | Unsafe settings in Firefox profiles (safe browsing, pop-ups, add-on installs, updates, HTTPS-only) |
| `EventLogs` | Event logs smaller than 32 MB (Application/System) or 192 MB (Security) |
| `LegalNotice` | No logon legal notice (text from `LegalNoticeText`) |
| `StoreGames` | Store (AppX) games for any user (never `RequiredApps`) |
| `DcAdmins`, `DcUsers` | Domain controller: Domain/Enterprise/Schema Admins not in the README; enabled domain users not in the README (disabled, never deleted) |
| `DnsZones` | DNS zone transfers allowed, or AD zones taking non-secure updates |
| `ExploitProtection` | DEP / ASLR / Control Flow Guard switched off system-wide, or boot DEP not on for all programs |
| `PolicyFile` | Group Policy `Registry.pol` files (local computer and user; on a domain controller every domain policy) that turn Defender or Windows Update off, add Defender exclusions, or weaken a setting (AlwaysInstallElevated, WinRM Basic/unencrypted, NLA, UAC, token filter, attachment zone info, SmartScreen, firewall). Entries are removed and the setting gets its safe value; a cleaned domain policy gets its version raised |
| `LsaPackages` | LSA Notification / Security / Authentication packages that are not Microsoft files (password filters) |
| `NetshHelpers` | netsh helper DLLs that are not signed Microsoft files in System32 (DLL quarantined) |
| `AppCertDlls` | AppCertDlls entries (DLLs quarantined) |
| `UnquotedPaths` | Service program paths with spaces and no quotes (fix quotes them) |
| `ServicePerms` | Services that Everyone, Authenticated Users or Users may reconfigure, re-own or change the permissions of (fix rewrites the service ACL) |
| `ForcedExtensions` | Chrome / Edge / Brave policies that force-install extensions |
| `OfficeMacros` | Office macros enabled without a prompt, or allowed in internet files (policy and per-user) |
| `BitsJobs` | BITS jobs of any user that run a command when they finish or fail (cancelled, as SYSTEM when needed, and checked to be gone; the script is quarantined) |
| `ChromeSettings` | Chrome profiles with ad topics, ad measurement or unsafe privacy settings (written to each profile and as policy) |
| `PowerSettings` | No password on wake, Automatic Maintenance disabled |
| `DcDirectory` | Domain controller: anyone may join computers, anonymous LDAP, Everyone in Pre-Windows 2000 access, delegation, accounts without Kerberos pre-authentication, users with service principal names (Kerberoasting), user entries on AdminSDHolder, users with directory-replication rights (DCSync) |
| `DefaultProfile` | The Default user profile (`C:\Users\Default\NTUSER.DAT`, copied into every new account) and the logon screen's profile (`HKEY_USERS\.DEFAULT`): Run entries, screen savers outside Windows, weakened settings |
| `ComTasks` | Scheduled tasks (hidden ones too) whose COM handler DLL is outside Windows and Program Files (task, class and DLL removed) |
| `NetProviders` | Network providers that are not Windows' own in NetworkProvider\Order (they get every sign-in password; removed from the order) |
| `GpScripts` | Local Group Policy startup, shutdown, logon and logoff scripts in scripts.ini / psscripts.ini (the lists are quarantined) |
| `AccessibilityAT` | Accessibility tools under Accessibility\ATs that are not Windows' own or run a program outside the Windows folder (registration and Configuration entry removed) |
| `MozillaPrefs` | Firefox / Thunderbird pref files (`mozilla.cfg`, `defaults\pref`, Thunderbird profiles) that weaken TLS, safe browsing, add-on signatures, remote content or scam detection |
| `LibreOfficeMacros` | LibreOffice macro security Low or Medium for a user (set to Very high) |
| `AdDescription` | A domain account description that contains a password (the description is cleared) |
| `AdProfilePath` | A domain account whose roaming profile or home folder is a share on another computer (an IP address, or a server outside the domain): the path is cleared and the old value logged |
| `TimeProvider` | A Windows Time provider DLL that is not the Windows time DLL (the provider is removed) |
| `DsrmLogon` | The Directory Services Restore Mode administrator can sign in over the network (turned off) |
| `DnsBlockList` | The DNS global query block list is off (turned on) |
| `ServiceFailure` | A service runs a command when it fails (the failure command is removed) |
| `PrintMonitor` | A print monitor whose driver is not a Windows print monitor (the key is removed) |
| `CmdAutoRun` | Command Prompt runs a script before every command (AutoRun is removed) |
| `ActiveSetup` | Active Setup runs a program from outside Windows for every user who signs in (the component is removed) |
| `RogueWsus` | Windows Update is pointed at a configured update server (the server is cleared) |
| `GppHistory` | A cached Group Policy preference still holds an encrypted password (the file is removed) |
| `AdminSshKey` | An SSH key in the administrators authorized-keys file is not a local account (that key is removed) |
| `PsPolicy` | Group Policy sets the PowerShell execution policy to Bypass or Unrestricted (set to RemoteSigned) |
| `AeDebug` | AeDebug Debugger is not vsjitdebugger, drwtsn32 or WerFault (the value is removed). The main review removes it too |
| `PrintProcessors` | A print processor whose driver is not winprint.dll (the key is removed). The main review removes it too |
| `VerifierDlls` | An Image File Execution Options VerifierDlls value (removed). The main review removes it too |
| `TermServiceDll` | The Remote Desktop service loads another DLL than termsrv.dll, as RDP Wrapper does (set back) |
| `BootExecute` | A program started before Windows loads: BootExecute, SetupExecute, Execute, S0InitialCommand (set back) |
| `Shims` | Application compatibility databases installed by hand (removed, .sdb file quarantined) |
| `OpenCommand` | A replaced open command for programs, scripts or consoles, for the machine or one user (set back or removed) |
| `StartupFolder` | A Startup folder that points somewhere else (set back) |
| `OfficeTest` | The "Office test" key with a DLL for every Office program (removed) |
| `AmsiOff` | AmsiEnable = 0 for a user (removed); a foreign AMSI provider is only shown |
