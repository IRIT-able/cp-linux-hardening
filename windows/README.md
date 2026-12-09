# CyberPatriot Windows scripts

For Windows 10/11 and Windows Server 2016+. Native PowerShell 5.1, nothing to install.

These are a teammate's scripts (`CyberPatriot-Toolkit.ps1` and two per-round scripts), reworked so they are driven by a README config the same way the Linux scripts are, with fixes for everything the Round 2 Windows 11 and Server 2022 runs missed.

**Test status:** blind end-to-end rounds on Bluefire practice images, 2026-12-08: Windows 11 Pro `windows11-tax-hard` 209/209 Windows Server 2022 `winserver2022-files-hard` 218/218 and `winserver2022-web-hard` 212/212 (the IIS/FTP fixes from that round are in), no penalties caused by the run, all forensics questions answered (the decode and hash questions worked out by the run itself). The main run takes about 4 minutes; every step and section over a few seconds logs its time as a `[t]` line in the run log. `tests\Test-AuditPreview.ps1` checks the audit preview and the forensics answer writer without admin rights.

## Files

| File | Purpose |
|---|---|
| `CP-Run.ps1` | Automatic run driven by the config. Replaces the per-round scripts. |
| `CyberPatriot-Toolkit.ps1` | All the functions, plus an interactive menu when run on its own. |
| `cp-config.example.psd1` | Template. Copy to `cp-config.psd1` and fill in from the README. |
| `configs/` | Filled-in examples for the two CP19 Round 2 images. |

## Fast round (two pastes)

1. On the image, in an admin PowerShell: download this branch as a zip, expand it on the Desktop, and run `Forensics-Report.ps1` from the `windows` folder.
2. Build `cp-config.psd1` from the README and the report (the `cp-config-windows` Claude skill does this), with the forensics answers in `ForensicsAnswers` and `ForensicsDone = $true`.
3. One paste writes the config and runs everything:
   ```powershell
   [IO.File]::WriteAllBytes("$PWD\cp-config.psd1",[Convert]::FromBase64String('<base64 of the config>')); powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone
   ```
4. Read `CP-Errors-<time>.txt`; points missing: `.\CP-Run.ps1 -Verify`.

About 11 minutes from README to full score on the practice images. `-Audit` (below) is the slower, safer path when the config is uncertain.

## Extra findings (opt-in fixes)

`CP-Extras.ps1` checks 16 more things a CyberPatriot image can plant: privileged groups, Winlogon/AppInit/SilentProcessExit hijacks, netsh portproxy, PowerShell profiles, port-only firewall rules, rogue root certificates, proxy settings, Firefox prefs, event log sizes, legal notice, Store games, domain controller admins/users and DNS zone transfers. Forensics-Report's system summary and `-Audit` always show what it finds; the run fixes one only when its name is in the config's `Fix` list (see `cp-config.example.psd1`). Anything found but not in `Fix` is listed in the error report.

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
| "Do not install feature updates" | leave `InstallWindowsUpdates = $false`, or `$true` for security updates only |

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
