# To do (Windows scripts)

Test each item on a Bluefire practice image once Bluefire can plant it (see Bluefire's TODO.md).

## Cover more of a real CyberPatriot image

- [ ] **App update requirements.** Verify `UpdateApps` on images with outdated apps the README says to keep up to
      date: every built-in direct download (Chrome, Firefox, Thunderbird, Notepad++, 7-Zip, LibreOffice, OpenRocket)
      actually upgrades, the old version is removed, and the check sees the new version. Add direct downloads for
      apps that only winget covers today (WinSCP and others). Report apps that are installed but not updated.
- [x] **Random installed apps.** On images with a random mix of apps: nothing the README requires is removed
      (`RequiredApps`), unknown legitimate apps are reported rather than removed, prohibited ones are removed.
      The audit lists every installed program with its verdict (KEEP / REMOVE / UNKNOWN). Needs a practice-image check.
- [x] **Games.** Installed games (Settings > Apps) and game folders that are not installed programs
      (`C:\Program Files\<Game>`, `C:\Games`): removed or quarantined; extend `$GamePattern` from what new images plant (extended with common games; check on an image).
- [ ] **Fake malicious files and backdoors.** Implemented, still to check on a practice image: script launchers
      (task / Run key / service running a .cmd .bat .ps1 .vbs .js .wsf outside Windows and Program Files), backdoor
      services (`Get-SuspectServices`, deleted + quarantined), IFEO debuggers (audited, script target quarantined),
      replaced sethc / utilman (restored with `sfc /scanfile`), listeners running a script (killed, launcher removed).
      Still to check: a renamed tool in System32 started by a service, task or Run key; hacking-tool files and
      archives in user folders. Watch for false positives: an unsigned vendor service in Program Files is flagged.

## Known noise from the Windows 11 runs

- [x] `C:\Shared` reported as "not an installed program" after its share is removed (an empty folder, no exe):
      skip folders with no executables, or the parent folders of removed shares.

## Speed

- [x] System32 renamed-tool scan no longer waits for the Windows features window (waits and rechecks only when
      something is flagged). Main run 6:10 -> 4:02.
- [x] Services: disable all, stop them together (was one Stop-Service at a time, 41 s).
- [x] System32 scan waits for the features window only when a flagged file is one that window removes
      (telnet/tftp/tcpsvcs); a planted dwmhostsvc.exe cost 84 s of waiting.
- [x] Listener snapshots 3 x 5 s (was 3 x 8 s); network adapter unbinds batched per adapter.
- [ ] Defender settings section still ~40 s (Set-MpPreference); time it on the next run before touching it.

## Server

- [x] FTP critical: anonymous logon off at site defaults and every FTP site (Bluefire reads site defaults).
- [x] IIS: appcmd arguments PowerShell 5.1 mangled (-section: split at the colon, unquoted comma, vdir name).
- [x] Final check / -Verify read IIS directory browsing and FTP anonymous logon the way the engine does.
- [ ] DNS critical: zone transfers off, secure updates on AD zones - untested on a DNS image.

## Extra findings (CP-Extras.ps1) - shown always, fixed only when named in Fix

- [x] Privileged groups, password-not-required, Winlogon, AppInit, SilentProcessExit, portproxy, PowerShell profiles,
      port-only firewall rules, root certificates, proxy, Firefox prefs, event log sizes, legal notice, Store games,
      DC admins / users, DNS zones. Unit-tested (Fix gate, Firefox prefs); none run on a practice image yet.
- [ ] Bluefire: plant some of these so they can be tested end to end (Winlogon, portproxy, proxy, privileged group).
- [x] Forensics auto-answers: rot13 (only when the question names it), URL-encoded text, file owner.
