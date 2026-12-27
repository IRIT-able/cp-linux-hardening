# Turning a README into a Windows config

Any person or AI agent can follow this. Inputs: the image README text, the report from `Forensics-Report.ps1`, the toolkit's read-only audit output (`CP-Run.ps1 -Audit`, optional) and `windows/cp-config.example.psd1`. Output: one `.psd1` file that `CP-Run.ps1` reads.

Produce `windows/cp-config.psd1` from the README and the Forensics-Report output. Start from `windows/cp-config.example.psd1`: keep every setting name and the order.

The file is PowerShell data, read with `Import-PowerShellDataFile`. Only literals are allowed: `@('a', 'b')` lists, `@{ }` tables, `'single-quoted text'`, numbers, `$true`, `$false`. No variables, no commands, no double-quoted strings with `$` in them. A literal `$` inside single quotes is fine (`'Payroll$'`).

## The one rule that matters

Every value comes from the README text or the Forensics-Report evidence. Never add an account, service or program because it is usually there, and never copy from another image's config. If neither says, leave the list empty and say so.

## Round workflow (speed matters)

1. The person at the image runs, in an admin PowerShell:
   ```powershell
   cd $HOME\Desktop; [Net.ServicePointManager]::SecurityProtocol='Tls12'; iwr https://github.com/8866CJ/cp-linux-hardening/archive/refs/heads/improve/audit-and-reports.zip -OutFile cp.zip -UseBasicParsing; Expand-Archive cp.zip . -Force; cd cp-linux-hardening-improve-audit-and-reports\windows; powershell -ExecutionPolicy Bypass -File .\Forensics-Report.ps1
   ```
   and hands over the README and the report. Do not copy files into the image yourself.
2. The config author writes the config (as `windows/configs/bf-<image>.psd1`; never commit it: it holds forensics answers and the repo is public) and hands back ONE command, run in that same `windows` folder:
   ```powershell
   [IO.File]::WriteAllBytes("$PWD\cp-config.psd1",[Convert]::FromBase64String('<base64 of the file>')); powershell -ExecutionPolicy Bypass -File .\CP-Run.ps1 -ForensicsDone
   ```
   Before writing it, look in the README for a sentence on the idle time before the file server disconnects a session ("idle sessions must stay connected for 65535 minutes"): put that number in `SmbServer = @{ AutoDisconnect = 65535 }`, or the run sets its own 15 minutes over the README's value.
   Base64 of the exact file bytes (`base64 -w0 file`). No separate `-Audit` round trip: the report's SYSTEM SUMMARY already lists what the run acts on. Use `-Audit` only when something is unclear.
3. With `ForensicsAnswers` filled in, set `ForensicsDone = $true`: the run writes the answers before it fixes anything.
4. Afterwards the person sends the score and `CP-Errors-*.txt`. Missing points: `.\CP-Run.ps1 -Verify` (read-only) re-checks the registry values and services the run set, WMI, firewall, Defender and the README accounts (on a domain controller also the privileged groups and the password policy) and prints the fix command for anything reverted. User rights and the audit policy are not re-checked.

## Mapping

| README / report | Setting | Notes |
|---|---|---|
| Authorized Administrators | `Admins` | Names only. Drop "(you)" and all `password:` lines. |
| Authorized Users | `Users` | All of them, plus any new account the README asks you to create. A name must not be in both lists. Anyone on the machine but in neither list is deleted. |
| A service the README says must stay available ("must remain operational", "staff connect with Remote Desktop", "file and printer sharing must keep working", "spooler must keep running") | `CriticalServices` | Keywords: `RDP`, `IIS`, `SMB`, `FTP`, `DNS`, `SSH`, `Print`, `WinRM`, `SNMP`, `Telnet`, `SMTP`, `NFS`, `LPD`, `TFTP`, `BranchCache`; otherwise the exact service name or its display name. Leave out what the README does not need: an unneeded Print Spooler or Remote Registry is a scored removal. `FTP` also turns anonymous FTP logon off (named accounts only). |
| Remote Desktop must work / must be disabled | `RemoteDesktop = 'required'` / `'off'` | `'leave'` when the README is silent. |
| The README says nothing is shared from this machine ("does not use file sharing", "nobody should be able to browse its folders from another PC") | `FileSharing = 'off'` | Stops and disables the Server service. `'leave'` when the README is silent or anything must stay shared. |
| Software employees need / that must stay installed | `RequiredApps` | Part of the display name: `'VLC'`, `'Firefox'`, `'7-Zip'`, `'Notepad++'`. Include authorized tools that look like hacking tools, so they are kept. |
| Software to be kept up to date | `UpdateApps` | winget ids: `Mozilla.Firefox`, `7zip.7zip`, `Google.Chrome`, `Mozilla.Thunderbird`, `TheDocumentFoundation.LibreOffice`, `Notepad++.Notepad++`, `OpenRocket.OpenRocket`, `WinSCP.WinSCP`, `PuTTY.PuTTY`. Also put the app in `RequiredApps` (uninstalling it never scores). |
| "The guest account must be enabled" | `KeepGuest = $true` | Rare. Otherwise Guest is always disabled. |
| "Internet Explorer must be available / installed" | `RequiredApps` += `'Internet Explorer'` | Keeps (and turns on) the IE feature, which is otherwise removed. |
| Default browser | `DefaultBrowser` | `'Chrome'`, `'Firefox'` or `'Edge'`. |
| "Create group X and add a, b" | `Groups = @{ 'X' = @('a', 'b') }` | |
| A folder the README says must stay shared | `Shares = @( @{ Name = 'ShareName'; Path = 'C:\Path' } )` | Also add `'SMB'`. A share with Everyone: Full Control that the README does not name stays OUT of `Shares`: removing it is the scored fix. |
| Another share that must stay, without a path in the README | `KeepShares = @('Name')` | Shares in `Shares` are kept anyway. |
| Business files that must not be removed ("everything under C:\X is business data, including audio and video") | `KeepPaths` | Full folder paths. Media under them is kept. |
| A hosts file entry that must stay ("the hosts entry for server1.example is ours"), and every device or host the README names with its name or address (a printer, a file server, a backup box, an intranet site) | `KeepHosts` | Read the whole README for host names and IP addresses and list each one the hosts file has a line for (the report's hosts section shows the lines); every other hosts line except localhost is removed. As a safety net the run also keeps, with a warning, a line whose address the README names or whose name it names with an address on this network; a README name sent to an address outside the network is still removed. |
| The README is not on the desktop as an .html, .txt or a shortcut to a file on this computer | `ReadmePath` | The README saved as a file (`'C:\Users\Public\README.html'`), so the hosts check above can read it. |
| "Chrome must not get round the web filter", "the browser is used by students / a supervised group" | `ChromeSupervised = $true` and `Fix += 'ChromeSettings'` | Private (Incognito) windows and the guest profile off, DNS over HTTPS off, Google SafeSearch forced, besides the usual Chrome settings. |
| Remote Desktop limits ("idle sessions end after 15 minutes", "disconnected sessions are closed after 1 minute", "no copying through the clipboard", "users must not map their drives", "Restricted Admin must stay available", "the client must not connect to a server it cannot verify") | `RdpSettings` | `@{ IdleMinutes = 15; DisconnectedMinutes = 1; NoClipboard = $true; NoDriveRedirection = $true; RestrictedAdmin = $true; ClientServerAuth = 'refuse' }`, only the keys the README names. Without it idle sessions end after 30 minutes, drives are not redirected, Restricted Admin is refused and the client warns. |
| The README describes a required program's own settings line by line ("ExampleApp must accept at most 40 connections", "its guest access must be off", "it logs to C:\Logs") | `AppSettings` | One line per setting: `'ExampleApp \| %ProgramData%\ExampleApp\settings.json \| server/max_connections \| <=40'` (service or `-`, file, key, value). Find the file in the program's folder or ProgramData (the report's program list shows where it is) and write the key as the file spells it: `[section]key` in an ini file, `a/b` in json and yaml, `a/b@attr` or `appSettings/add[@key=Name]@value` in xml. Values: exact, `<=N`, `>=N`, `[a, b]`. `-Audit` shows each line with the value now. |
| "Only administrators may change ExampleApp" (its folder gives Everyone or Users Full Control or Modify) | `AdminOnlyFolders` | The program's folders: `@('C:\Program Files\ExampleApp')`. Write rights of Everyone, Authenticated Users and Users there become read and run. |
| A scheduled task the README says must stay ("the nightly sync task must keep running") | `KeepTasks` | The task's name or full path, e.g. `@('\Example\Nightly sync')`. A kept task stays even when its COM handler looks planted. |
| SMB server values ("idle sessions must stay connected for 60 minutes", "the idle time before the file server disconnects a session must stay 65535 minutes", "SMB traffic must be encrypted", "refuse unencrypted clients", "audit SMB1 access") | `SmbServer` | `@{ AutoDisconnect = 60; EncryptData = $true; RejectUnencryptedAccess = $true; AuditSmb1Access = $true }`, only the ones the README names; the README's value may be written with its unit ('65535 minutes', '2 hours', '1 day'; hours and days become minutes, an unknown unit is warned about). Without AutoDisconnect the run sets 15 minutes; without the other three it turns all three on, so write `$false` only when the README turns one off. Turn encryption off (`EncryptData = $false; RejectUnencryptedAccess = $false`) when the README names an old device or program that uses a share: a scanner, a copier, a Windows 7 PC, an SMB 2 client; those cannot encrypt and would be turned away. |
| Domain controller: a sentence says one of these must stay as it is or stay off: LDAP bind logging, strong certificate mapping, the full PAC signature, Schannel certificate mapping, sealed Netlogon, strict replication consistency, DNS cache locking / socket pool / DNSSEC / version answer / event logging | `DcSettings` | The run sets all of them on a domain controller (DNS ones where DNS Server is installed). Put `'-Name'` for each one the README needs left alone, for example `@('-DnsSec')`. Names: `LdapBindLogging`, `KdcStrongCertMapping`, `KdcPacSignature`, `SchannelCertMapping`, `NetlogonRequireSeal`, `StrictReplication`, `DnsCacheLocking`, `DnsSocketPool`, `DnsSec`, `DnsHideVersion`, `DnsEventLog`. |
| Windows Time: the time sources, poll interval, "serve time to the clients", "no other time source", secure requests only, logging of time changes, a largest correction, "no Group Policy for time" | `TimeService` | `@{ NtpServers = @(...); SpecialPollInterval = 900; OnlyListedSources = $true; Serve = $true; RequireSecure = $true; LogEvents = $true; MaxPhaseCorrection = 3600; NoPolicy = $true }`, only the keys the README names. |
| A web folder open to everyone ("anyone may download from the files folder", "the API is public") | `KeepWebOpen` | `@('Site/files')` (an IIS path) or `@('C:\inetpub\api')`. Anonymous access and a CORS `*` header stay there; elsewhere a folder weaker than its site gets the site's setting. |
| The sign-in (logon) method for a web site or folder ("users of the upload folder sign in with a network logon", "basic authentication must use clear-text logon") | `IisLogonMethod` | `@{ 'Site1/upload' = 'Network' }`: IIS path = `Interactive`, `Batch`, `Network` or `ClearText`. Written as the README says, also when it is weaker than the site's. |
| An admin or user listed with "password: ..." | `KeepPasswords` | Names only, never the password. Everyone else gets a new strong password. |
| "Make sure X has to choose a new password next time they log in" | `ChangeAtLogon = @('X')` | |
| Domain controller: a logon script the README gives a single account | `KeepLogonScripts = @('name.bat')` | Exactly as in the account's script path. |
| Forensics answers worked out from the report | `ForensicsAnswers = @{ 1 = '...'; 2 = '...' }` | Number = the number in the file name. Several `ANSWER:` lines: `3 = @('a', 'b')`. Leave out questions the run solves itself (see below). |
| "Extra findings" lines in the report summary (`[Winlogon] ...`) | `Fix = @('Winlogon', ...)` | See "Extra findings". |
| "Do not install feature updates" | `InstallWindowsUpdates = $false` | `$true` installs security updates only. |
| README needs OneDrive | `DisableOneDrive = $false` | |
| README needs a setting the CIS baseline changes (telemetry, lock screen, printing over HTTP ...) | `BaselineSkip = @('registry name')` | all of them: `Baseline = $false` |
| A required program is blocked by Defender's attack surface rules | `DefenderExtras = $false` | |

Read the report's "Installed programs" section (SYSTEM SUMMARY) for that list: a program there that the README does not name, such as an archiver beside the README's own (WinRAR when the README names 7-Zip), goes in `RemoveSoftware` under the rule below.
Installed programs the README does not authorize but the run cannot judge (a second browser such as LibreWolf, WinRAR, a media app): put part of the display name in `RemoveSoftware` only when the README says they are not allowed or lists the only allowed software. Portable programs are not in that list: when the README forbids games or self-installed software, a program the report shows in a user's folder (an `.exe` under `Downloads` or `Desktop`, often in its own subfolder, in "Files changed in the last 14 days") goes in `RemoveFiles` by full path; the run only flags these ("Left in place, check it"). Leave alone: `RemoveSoftware = @()` otherwise, `RemoveFiles = @()` otherwise, `ResetPasswords = $true`, `NewPassword = ''`, `WindowsUpdateMode = 4`, `ScanRoots = @()`, `QuarantineSensitiveInShares = $true`.

Never put README passwords in the file.

## Forensics answers from the report

- Read the EVIDENCE under each question and the SYSTEM SUMMARY. Typical answers: the account not in the README (intruder), the share with `Everyone=Full`, a non-Windows task that runs a script as SYSTEM, the WMI filter name.
- Read triggers exactly: "at every logon" means the task with trigger `Logon`, not the one with `Boot`.
- The run solves these on its own, so leave them out of `ForensicsAnswers`: MD5/SHA-1/SHA-256/SHA-384/SHA-512/RIPEMD-160 of a file (full path, ~user path, or just a file name when only one file has it); "the share name" / "the absolute path of the directory being shared" when exactly one non-default share exists; base64, hex or binary in a named file; rot13 only when the question says rot13 (a Caesar shift is answered by hand); URL-encoded text only when the question says URL-encoded/decoded; "who owns file X". If the report already shows the decoded text, you may still put it in.
- The report opens what a question points at: folders it names (every file inside, with `.gz`/`.zip` contents and the public IP addresses in them, and the subject of `.cer`/`.crt`/`.pem` certificates), shares it names (NETLOGON, SYSVOL, others), every account's PowerShell history when the question mentions command history (with the hosts its URLs name), Application/System events a question names by ID or source, and registry keys it names (for a hive root such as `HKEY_USERS\.DEFAULT`, the values under its non-Windows `Software` subkeys). Answer from those lines.
- Real CyberPatriot files show an example answer (`EXAMPLE: ...`) above the blank `ANSWER:` line. Never answer with the example; the run only fills blank / `<Type Answer Here>` lines and ignores example text.

## Extra findings (`Fix`)

The report's SYSTEM SUMMARY and `-Audit` list extra findings by name: `PrivGroups`, `PasswordRequired`, `Winlogon`, `AppInit`, `SilentExit`, `PortProxy`, `PsProfile`, `PortRules`, `RootCerts`, `Proxy`, `Firefox`, `EventLogs`, `LegalNotice`, `StoreGames`, `DcAdmins`, `DcUsers`, `DnsZones`, `DcDirectory`, `LsaPackages`, `NetshHelpers`, `AppCertDlls`, `UnquotedPaths`, `ServicePerms`, `ForcedExtensions`, `OfficeMacros`, `BitsJobs`, `PolicyFile`, `ExploitProtection`, `ChromeSettings`, `PowerSettings`, `DefaultProfile`, `ComTasks`, `MozillaPrefs`, `LibreOfficeMacros`, `ProfilerEnv`, `NetProviders`, `GpScripts`, `AccessibilityAT`, `AdProfilePath`, `AdDescription`, `TimeProvider`, `DsrmLogon`, `DnsBlockList`, `ServiceFailure`, `PrintMonitor`, `SignInHooks`, `CmdAutoRun`, `ActiveSetup`, `RogueWsus`, `GppHistory`, `AdminSshKey`, `PsPolicy`, `AeDebug`, `PrintProcessors`, `TermServiceDll`, `BootExecute`, `Shims`, `OpenCommand`, `StartupFolder`, `OfficeTest`, `AmsiOff`, `VerifierDlls`. A forced extension is never needed unless the README names it.

- Add a name to `Fix` only when the summary shows that finding and the README does not need it. No finding, no name.
- `PrivGroups` keeps anyone the README's `Groups` lists in that group.
- `RootCerts` removes only thumbprints you list in `RemoveRootCerts`; list one only when it is clearly not a public CA (self-made names, the attacker's name, recent and unexplained).
- `PortRules` keeps the port of a README critical service, required program or share open; read its warnings for the rules it kept.
- `RogueWsus`: do not add when the README says the company has its own update server. `Shims`: do not add when an old program needs one.
- `PolicyFile` covers the computer and the user `Registry.pol` (and on a domain controller every domain policy); the run also removes the weakened security entries on its own, but list it whenever the summary shows it.
- `MozillaPrefs` and `LibreOfficeMacros` close Firefox / Thunderbird / LibreOffice before writing; they keep a required program working.
- `DcUsers` disables, never deletes. Use `DcAdmins`/`DcUsers`/`DcDirectory` only on a domain controller.
- Findings not in `Fix` still appear in `CP-Errors` for a person to decide.

## What the run already handles (no config needed)

Unauthorized users and admins, weak/blank passwords, Guest and built-in Administrator, password/lockout/audit policy, security options, user rights, firewall, Defender (exclusions, policy blocks), SMBv1/signing, RDP NLA, services, prohibited programs, games (installed, in program folders, loose `.exe`), media outside `KeepPaths`, password files (by name or "do not share" content), backdoor tasks/Run keys/Startup files/services/WMI subscriptions/IFEO debuggers/replaced accessibility tools/renamed tools in System32/script listeners, IIS directory browsing and hardening, Windows Update policy.

## Output

1. Write the file with a one-line comment above each block quoting the README sentence or report line it came from.
2. Count the names in `Admins` and `Users` against the README. A dropped or misspelled name gets that account deleted.
3. Check syntax: balanced `@( )` and `@{ }`, single quotes only, backslashes in paths not doubled. `Import-PowerShellDataFile` must load it.
4. Hand back the one-paste command, then a short list: forensics answers and why, accounts to be removed/demoted, backdoors the run should catch, `Fix` names added and why, and anything the README asks that the config cannot express (to be done by hand).
