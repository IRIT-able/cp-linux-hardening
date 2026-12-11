---
name: cp-config-windows
description: Turn a CyberPatriot Windows image README (Windows 10/11 or Windows Server) plus the Forensics-Report output into a cp-config.psd1 for the Windows scripts in windows/, and hand back one paste-ready command that writes it and runs the hardening. Use when the user pastes a Windows README and/or a Forensics-Report and asks for the config, or is running a practice or competition round.
---

# CyberPatriot Windows README → cp-config.psd1 → one paste

Produce `windows/cp-config.psd1` from the README and the Forensics-Report output. Start from `windows/cp-config.example.psd1`: keep every setting name and the order.

The file is PowerShell data, read with `Import-PowerShellDataFile`. Only literals are allowed: `@('a', 'b')` lists, `@{ }` tables, `'single-quoted text'`, numbers, `$true`, `$false`. No variables, no commands, no double-quoted strings with `$` in them. A literal `$` inside single quotes is fine (`'Payroll$'`).

## The one rule that matters

Every value comes from the README text or the Forensics-Report evidence. Never add an account, service or program because it is usually there, and never copy from another image's config. If neither says, leave the list empty and tell the user.

## Round workflow (speed matters)

1. The user runs, in an admin PowerShell on the image:
   ```powershell
   cd $HOME\Desktop; [Net.ServicePointManager]::SecurityProtocol='Tls12'; iwr https://github.com/8866CJ/cp-linux-hardening/archive/refs/heads/improve/audit-and-reports.zip -OutFile cp.zip -UseBasicParsing; Expand-Archive cp.zip . -Force; cd cp-linux-hardening-improve-audit-and-reports\windows; powershell -ExecutionPolicy Bypass -File .\Forensics-Report.ps1
   ```
   and pastes the README and the report. Never copy files into the image yourself.
2. You write the config (in `windows/configs/<image>.psd1`, which is git-excluded: it holds forensics answers and the repo is public) and reply with ONE command, run in that same `windows` folder:
   ```powershell
   [IO.File]::WriteAllBytes("$PWD\cp-config.psd1",[Convert]::FromBase64String('<base64 of the file>')); powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone
   ```
   Base64 of the exact file bytes (`base64 -w0 file`). No separate `-Audit` round trip: the report's SYSTEM SUMMARY already lists what the run acts on. Use `-Audit` only when something is unclear.
3. With `ForensicsAnswers` filled in, set `ForensicsDone = $true`: the run writes the answers before it fixes anything.
4. Afterwards the user sends the score and `CP-Errors-*.txt`. Missing points: `.\CP-Run.ps1 -Verify` (read-only) re-checks everything the run set and prints the fix command for anything reverted.

## Mapping

| README / report | Setting | Notes |
|---|---|---|
| Authorized Administrators | `Admins` | Names only. Drop "(you)" and all `password:` lines. |
| Authorized Users | `Users` | All of them, plus any new account the README asks you to create. A name must not be in both lists. Anyone on the machine but in neither list is deleted. |
| A service the README says must stay available ("must remain operational", "staff connect with Remote Desktop", "file and printer sharing must keep working", "spooler must keep running") | `CriticalServices` | Keywords: `RDP`, `IIS`, `SMB`, `FTP`, `DNS`, `SSH`, `Print`, `WinRM`, `SNMP`, `Telnet`, `SMTP`; otherwise the exact service name. Leave out what the README does not need: an unneeded Print Spooler or Remote Registry is a scored removal. `FTP` also turns anonymous FTP logon off (named accounts only). |
| Remote Desktop must work / must be disabled | `RemoteDesktop = 'required'` / `'off'` | `'leave'` when the README is silent. |
| The README says nothing is shared from this machine ("does not use file sharing", "nobody should be able to browse its folders from another PC") | `FileSharing = 'off'` | Stops and disables the Server service. `'leave'` when the README is silent or anything must stay shared. |
| Software employees need / that must stay installed | `RequiredApps` | Part of the display name: `'VLC'`, `'Firefox'`, `'7-Zip'`, `'Notepad++'`. Include authorized tools that look like hacking tools, so they are kept. |
| Software to be kept up to date | `UpdateApps` | winget ids: `Mozilla.Firefox`, `7zip.7zip`, `Google.Chrome`, `Mozilla.Thunderbird`, `TheDocumentFoundation.LibreOffice`, `Notepad++.Notepad++`, `OpenRocket.OpenRocket`, `WinSCP.WinSCP`, `PuTTY.PuTTY`. Also put the app in `RequiredApps` (uninstalling it never scores). |
| "The guest account must be enabled" | `KeepGuest = $true` | Rare. Otherwise Guest is always disabled. |
| "Internet Explorer must be available / installed" | `RequiredApps` += `'Internet Explorer'` | Keeps (and turns on) the IE feature, which is otherwise removed. |
| Default browser | `DefaultBrowser` | `'Chrome'`, `'Firefox'` or `'Edge'`. |
| "Create group X and add a, b" | `Groups = @{ 'X' = @('a', 'b') }` | |
| A folder the README says must stay shared | `Shares = @( @{ Name = 'ShareName'; Path = 'C:\Path' } )` | Also add `'SMB'`. A share with Everyone: Full Control that the README does not name stays OUT of `Shares`: removing it is the scored fix. |
| Business files that must not be removed ("everything under C:\X is business data, including audio and video") | `KeepPaths` | Full folder paths. Media under them is kept. |
| An admin or user listed with "password: ..." | `KeepPasswords` | Names only, never the password. Everyone else gets a new strong password. |
| "Make sure X has to choose a new password next time they log in" | `ChangeAtLogon = @('X')` | |
| Forensics answers worked out from the report | `ForensicsAnswers = @{ 1 = '...'; 2 = '...' }` | Number = the number in the file name. Several `ANSWER:` lines: `3 = @('a', 'b')`. Leave out questions the run solves itself (see below). |
| "Extra findings" lines in the report summary (`[Winlogon] ...`) | `Fix = @('Winlogon', ...)` | See "Extra findings". |
| "Do not install feature updates" | `InstallWindowsUpdates = $false` | `$true` installs security updates only. |
| README needs OneDrive | `DisableOneDrive = $false` | |

Read the report's "Installed programs" section (SYSTEM SUMMARY) for that list: a program there that the README does not name, such as an archiver beside the README's own (WinRAR when the README names 7-Zip), goes in `RemoveSoftware` under the rule below.
Installed programs the README does not authorize but the run cannot judge (a second browser such as LibreWolf, WinRAR, a media app): put part of the display name in `RemoveSoftware` only when the README says they are not allowed or lists the only allowed software. Portable programs are not in that list: when the README forbids games or self-installed software, a program the report shows in a user's folder (an `.exe` under `Downloads` or `Desktop`, often in its own subfolder, in "Files changed in the last 14 days") goes in `RemoveFiles` by full path; the run only flags these ("Left in place, check it"). Leave alone: `RemoveSoftware = @()` otherwise, `RemoveFiles = @()` otherwise, `ResetPasswords = $true`, `NewPassword = ''`, `WindowsUpdateMode = 4`, `ScanRoots = @()`, `QuarantineSensitiveInShares = $true`.

Never put README passwords in the file.

## Forensics answers from the report

- Read the EVIDENCE under each question and the SYSTEM SUMMARY. Typical answers: the account not in the README (intruder), the share with `Everyone=Full`, a non-Windows task that runs a script as SYSTEM, the WMI filter name.
- Read triggers exactly: "at every logon" means the task with trigger `Logon`, not the one with `Boot`.
- The run solves these on its own, so leave them out of `ForensicsAnswers`: MD5/SHA-1/SHA-256/SHA-384/SHA-512/RIPEMD-160 of a file (full path, ~user path, or just a file name when only one file has it); "the share name" / "the absolute path of the directory being shared" when exactly one non-default share exists; base64, hex or binary in a named file; rot13 only when the question says rot13 (a Caesar shift is answered by hand); URL-encoded text only when the question says URL-encoded/decoded; "who owns file X". If the report already shows the decoded text, you may still put it in.
- Real CyberPatriot files show an example answer (`EXAMPLE: ...`) above the blank `ANSWER:` line. Never answer with the example; the run only fills blank / `<Type Answer Here>` lines and ignores example text.

## Extra findings (`Fix`)

The report's SYSTEM SUMMARY and `-Audit` list extra findings by name: `PrivGroups`, `PasswordRequired`, `Winlogon`, `AppInit`, `SilentExit`, `PortProxy`, `PsProfile`, `PortRules`, `RootCerts`, `Proxy`, `Firefox`, `EventLogs`, `LegalNotice`, `StoreGames`, `DcAdmins`, `DcUsers`, `DnsZones`.

- Add a name to `Fix` only when the summary shows that finding and the README does not need it. No finding, no name.
- `PrivGroups` keeps anyone the README's `Groups` lists in that group.
- `RootCerts` removes only thumbprints you list in `RemoveRootCerts`; list one only when it is clearly not a public CA (self-made names, the attacker's name, recent and unexplained).
- `PortRules`: do not add when the open port belongs to a README critical service.
- `DcUsers` disables, never deletes. Use `DcAdmins`/`DcUsers` only on a domain controller.
- Findings not in `Fix` still appear in `CP-Errors` for a person to decide.

## What the run already handles (no config needed)

Unauthorized users and admins, weak/blank passwords, Guest and built-in Administrator, password/lockout/audit policy, security options, user rights, firewall, Defender (exclusions, policy blocks), SMBv1/signing, RDP NLA, services, prohibited programs, games (installed, in program folders, loose `.exe`), media outside `KeepPaths`, password files (by name or "do not share" content), backdoor tasks/Run keys/Startup files/services/WMI subscriptions/IFEO debuggers/replaced accessibility tools/renamed tools in System32/script listeners, IIS directory browsing and hardening, Windows Update policy.

## Output

1. Write the file with a one-line comment above each block quoting the README sentence or report line it came from.
2. Count the names in `Admins` and `Users` against the README. A dropped or misspelled name gets that account deleted.
3. Check syntax: balanced `@( )` and `@{ }`, single quotes only, backslashes in paths not doubled. `Import-PowerShellDataFile` must load it.
4. Reply with the one-paste command, then a short list: forensics answers and why, accounts to be removed/demoted, backdoors the run should catch, `Fix` names added and why, and anything the README asks that the config cannot express (to be done by hand).
