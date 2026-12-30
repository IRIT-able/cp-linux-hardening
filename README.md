# CyberPatriot Linux hardening scripts

> **Windows:** the Windows 10/11 and Server scripts are in [`windows/`](windows/README.md), with their own README and config format.

Bash scripts for Ubuntu 22.04 / 24.04, Linux Mint 21 / 22 and Debian 12 practice and competition prep, with a separate set for FreeBSD 14 / 15 in `freebsd/` (see "FreeBSD" below).

**Debian 12 and Mint 21 differences.** Debian uses the same tools as Ubuntu (apt, PAM with `pam-auth-update`, systemd, `sudo` group), so the modules run unchanged. Known differences the scripts account for: GDM settings live in `/etc/gdm3/daemon.conf`; login events are in the journal rather than `/var/log/auth.log`; `ufw` is not installed by default (module 40 installs it); the browser package is `firefox-esr`; package sources may be in `/etc/apt/sources.list.d/debian.sources`. Things to watch on a Debian image: `sudo` may not be installed or the `(you)` account may not be in the `sudo` group; root often has a real password, which is only reported; and the lockout recipe used is the Ubuntu one.

**Test status: read this first.** Real runs so far: the CP19 Training Round 2 Mint 21 and Debian 12 images, both scored 100 of 100 after script fixes learned from them (details in `coverage.md`), and later Mint and Debian practice and State-round images, whose fixes went into the scripts (history in `CHANGELOG.md`; no scores are recorded for them). No scored run on an Ubuntu 22.04 or 24.04 image is recorded. The FreeBSD scripts have not been scored on a real image. Other checks:

- every script passes `bash -n`;
- the text-editing helpers (PAM lines, `sshd_config`, `sysctl.conf`, `login.defs`) and the package-protection checks were tested on sample files;
- the FreeBSD parsers have offline tests in `freebsd/tests/`;
- every Linux module's `--audit` mode was run on an Ubuntu 24.04 desktop inside an unprivileged sandbox (so without real root, and without being able to read `/etc/shadow`).

Run `--apply` on a snapshotted practice VM before trusting it on a new kind of image.

## Quick start: get the scripts into a VM

The VM downloads the scripts itself, so it does not matter whether the host PC runs Windows or Linux, and nothing has to be copied in from the host. Use whichever source the team hosts them on.

**From GitHub** (public repository):

```bash
cd ~ && wget -qO- https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads/main.tar.gz | tar -xz && mv cp-linux-hardening-main cp-linux && cd cp-linux
```

**From a Nextcloud public share link** (share the `cp-linux.tar.gz` file, then add `/download` to the link):

```bash
cd ~ && wget -qO cp-linux.tar.gz "https://YOUR-NEXTCLOUD/s/SHARE-TOKEN/download" && tar -xzf cp-linux.tar.gz && cd cp-linux
```

If `wget` is missing, `curl -L URL -o cp-linux.tar.gz` does the same. To build the tarball for Nextcloud, run this in the scripts folder on any Linux machine or WSL:

```bash
tar --exclude=config.conf --exclude=freebsd/config.conf --exclude='*.pdf' --exclude=__pycache__ --exclude=.git --transform 's,^\./,cp-linux/,' -czf cp-linux.tar.gz .
```

Then, inside the VM:

```bash
cp config.conf.example config.conf && nano config.conf     # fill in from the README on the desktop
sudo ./run-all.sh --audit                                  # changes nothing; read the output
sudo ./recon.sh                                            # optional: what did the image author change? (read-only)
sudo ./forensics-helpers.sh help                           # answer the forensics questions first (forensics-answer.py suggests answers)
nano config.conf                                           # set FORENSICS_DONE="yes", add DISABLE_SERVICES / REMOVE_PACKAGES
sudo ./run-all.sh --apply                                  # type APPLY; keep a second terminal open with: sudo -i
```

Two filled-in examples are in `configs/` (the CP19 Training Round 2 Mint 21 and Debian 12 images). For those images: `cp configs/debian12-cp19-tr2.conf config.conf`. On FreeBSD use the same steps with the `freebsd/` scripts (see "FreeBSD").

Before a real competition round, check the current CyberPatriot rules with your coach about which scripts and outside help a team may use. These were built for practice.

## Files

| File | Purpose |
|---|---|
| `config.conf.example` | Template. Copy to `config.conf` and fill in from the round's README. |
| `configs/` | Filled-in examples for two practice images: `mint21-cp19-tr2.conf`, `debian12-cp19-tr2.conf` (no passwords). |
| `docs/config-from-readme-linux.md` | Procedure for turning a README into `config.conf` (Linux and FreeBSD). A person can follow it; with an AI agent, give it this file, the example config, the README text and the audit output, and check what it returns against the README. |
| `.claude/skills/cp-config/SKILL.md` | Pointer to the file above for Claude Code. Nothing else depends on it. |
| `run-all.sh` | Menu, or `--audit` / `--apply` for all or selected modules. `--apply` starts with the config check. |
| `lib/config-check.sh` | The config check: README sentences no config line covers, account mistakes, README_SETTINGS lines that cannot be read. Read-only, a few seconds; Linux and FreeBSD (`docs/config-from-readme-linux.md`, "Config check"). |
| `10-users.sh` … `120-updates.sh` | One module per category. Each takes `--audit` (default) or `--apply`, and `--config FILE`. |
| `recon.sh` | Read-only reconnaissance before hardening: what the image author changed (files, packages, listeners, cron, accounts), ending in a prioritised list. `--deep` also diffs conffiles against freshly downloaded `.deb`s. Log: `/root/cp-recon-<time>.txt`. |
| `forensics-helpers.sh` | Read-only search and decode tools for forensics questions. Answers nothing. |
| `forensics-answer.py` | Works out answers to the `Forensics Question*.txt` files from evidence on the machine and prints them; `--apply` writes an answer only when exactly one was found (backup in `/root/cp-state/forensics-backup`). Without `--apply` it also prints, under each question, the evidence a player would open; `--show` prints only that. Check each answer. Linux and FreeBSD. |
| `collect.sh` | Practice only: uploads the run log to a receiver on the host PC for debugging (default URL is a practice-network address; pass your own). Not needed normally. |
| `lib/common.sh` | Shared code: logging, backups, config, protection rules. |
| `freebsd/` | The FreeBSD 14/15 version: modules `10-users.sh` … `120-updates.sh`, `run-all.sh`, `required-last.sh` (the last check of required services), `full-audit.sh`, `config.conf.example`, `lib/`, and offline `tests/`. See "FreeBSD". |
| `catalog.md` | Every scored item and penalty from the answer keys. |
| `coverage.md` | Per key: what is fixed automatically, reported, or manual. |
| `CHANGELOG.md` | What changed and when, including what each practice round taught. |
| `AGENTS.md` | Conventions for AI agents (and people) working on this repository. |

## Run order

1. **Practice only:** take a VM snapshot.
2. Read the README on the image's desktop. Read every Forensics Question. Change nothing yet.
3. `cp config.conf.example config.conf` and fill it in (next section; `docs/config-from-readme-linux.md` has the full procedure). Optional: `sudo ./recon.sh` first.
4. `sudo ./run-all.sh --audit` — changes nothing. Read the output. `WOULD CHANGE` is what apply will do; `REPORT` needs a person.
5. Answer the forensics questions (`sudo ./forensics-helpers.sh help`; `sudo python3 -I ./forensics-answer.py` prints suggested answers and the evidence). Check each answer, save each question file.
6. Set `FORENSICS_DONE="yes"` in `config.conf`. Add anything the audit suggested to `DISABLE_SERVICES` / `REMOVE_PACKAGES`.
7. Open a second terminal, run `sudo -i`, and leave it open.
8. `sudo ./run-all.sh --apply` (type `APPLY`). Or go one module at a time — `sudo ./run-all.sh --apply 10` — and check the scoring report after each. This is the better way in practice, because it shows which module earned or lost points.
9. In the second terminal test `sudo -k; sudo true` and `su - <your user>`. Only then close the root shell.
10. Work through the `REPORT` lines: `grep REPORT /root/cp-log-*.txt`. Then do the "always by hand" list below.
11. `sudo ./run-all.sh --audit` again. It should show no `WOULD CHANGE` except things you declined.

Logs go to `/root/cp-log-<timestamp>.txt`. Backups of every edited file go to `/root/cp-backup/<timestamp>/` with the original path underneath, so `/etc/pam.d/common-auth` is restored with `cp -a /root/cp-backup/<timestamp>/etc/pam.d/common-auth /etc/pam.d/`. `run-all.sh` uses one timestamp for all modules of a run. Files the scripts keep for you (generated passwords, forensics answer backups) go under `/root/cp-state/`.

Environment variables: `CP_ASSUME_YES=1` answers yes to the per-item questions for an unattended run (it never answers `APPLY` or the "type YES" prompts); `CP_CONFIG=/path/config.conf` (or `--config FILE` on a module) selects another config; `CP_STATE_DIR` moves the log, backup and state folders away from `/root` (for testing the scripts themselves).

## Filling in config.conf from a README

| README text | Config line | Notes |
|---|---|---|
| `Authorized Administrators:` list | `AUTHORIZED_ADMINS=(…)` | Names only. Drop `(you)` and the `password:` lines. |
| `Authorized Users:` list | `AUTHORIZED_USERS=(…)` | |
| The account marked `(you)` | `CURRENT_USER="…"` | Never deleted, never loses sudo, password never changed. |
| `Critical Services:` list, and sentences like "sshd is a critical service" | `REQUIRED_SERVICES=(…)` | `sshd` and `ssh` are the same. |
| "must have access to the latest version of Firefox, Thunderbird and Perl" | `REQUIRED_PACKAGES=(firefox thunderbird perl)` | apt package names. Audit tells you if a name is not installed (Chrome is `google-chrome-stable`). |
| "Management now requires … X2GO server installed" | `INSTALL_PACKAGES=(x2goserver)` | |
| "add the user mariya to the pioneers group" | `GROUP_ADD=("mariya:pioneers")` | One entry per user. |
| "create a group called spider" | `GROUPS_CREATE=(spider)` | |
| "create a new administrator account for edarby" | `NEW_USERS=("edarby:admin")` | Also add the name to `AUTHORIZED_ADMINS`, and a password to `SET_PASSWORDS`. |
| An admin whose listed password is weak (`alice` / `alice`) | `SET_PASSWORDS=('alice:…')` | Single quotes. At least 12 characters. |
| "must change password at next login" | `FORCE_PW_CHANGE=(edarby)` | |
| A service the README does not need (after reading the audit) | `DISABLE_SERVICES=(nginx)` | Otherwise apply asks about each one. |
| Software the README does not allow (after reading the audit) | `REMOVE_PACKAGES=(aisleriot)` | Otherwise apply asks about each one. |
| Hacking-tool archive or similar the audit reports (not a package) | `REMOVE_FILES=(/usr/games/pyrdp-master.zip)` | Absolute paths. Deleted after `FORENSICS_DONE="yes"`. |
| Business media directories the README says to keep | `MEDIA_KEEP_PATHS=(/srv /var/www …)` | Media there is reported, never deleted. |
| A port the README needs that no required service explains | `UFW_ALLOW=("8080/tcp")` | Ports of required services are opened automatically; a database, cache or message store only with its own setting (`MYSQL_NETWORK`, `PG_NETWORK`, `MEMCACHED_REMOTE`) or an entry here. |
| "This machine routes traffic" | `ALLOW_IP_FORWARD="yes"` | Otherwise `"no"`. With a required VPN server (OpenVPN, WireGuard) or container service, forwarding that is on stays on and is reported; `"off"` switches it off even then. |
| FTP users log in only as anonymous | `FTP_MODE="anonymous-only"`, `FTP_ROOT`, `FTP_ANON_ROOT` | Only used when `vsftpd` is in `REQUIRED_SERVICES`. |
| LAN machines relay mail through Postfix | `POSTFIX_MYNETWORKS="… 10.0.0.0/24"` | Replaces an open `mynetworks`. |
| Users who log in with SSH keys | `SSH_KEYS_KEEP=(user …)` | Other users' `authorized_keys` are moved aside (`SSH_KEYS_FIX`). |
| README states a password rule | `PASS_MINLEN`, `PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_REMEMBER`, `PASS_CLASSES`, `ENABLE_LOCKOUT` | Defaults `12`, `90`, `2`, `5`, `"yes"`, `"ask"` satisfy every key read so far. |
| Everything is answered | `FORENSICS_DONE="yes"` | Until then apply deletes no users, media, packages or files and kills no listeners. |

The remaining keys in `config.conf.example` are on/off switches, all `"yes"` by default (`SYSCTL_EXTRA`, `SYSCTL_PER_INTERFACE`, `SUDOERS_FIX`, `SUID_FIX`, `PERSIST_FIX`, `PERSIST_UNIT_FIX`, `CRED_FILES_FIX`, `PII_FILES_FIX`, `SHADOW_COPY_FIX`, `WEB_BACKUP_FIX`, `SYSTEM_SHELL_FIX`, `PWQUALITY_INSTALL`, `UFW_PRUNE`, `FIREFOX_POLICY`, `NGINX_HARDEN`, `APACHE_HARDEN`, `SCREEN_LOCK_FIX`, `SSH_KEYS_FIX`, `DM_HARDEN`, `CHROMIUM_PROFILE_HARDEN`, `CHROMIUM_CLOSE`, `PURGE_GAMES_SECTION`, `SYSDIR_PERM_FIX`, `KEY_PERM_FIX`, `IMMUTABLE_FIX`, `APT_SAFE_FIX`, `APT_HOLD_FIX`, `AUTO_UPDATES_INSTALL`, `UFW_HARDEN`, `LOG_FIX`, `AUDITD_INSTALL`, `CTRL_ALT_DEL_OFF`, `LOGIN_FIX`, `UMASK_FIX`, `GRUB_FIX`, `RTRUST_FIX`, `WEB_USER_FIX`, `NFS_FIX`, `WEBSHELL_FIX`). Each has a comment in the file saying what it does. Set one to `"no"` only when the README forbids that change; the module then reports instead of changing. `ADMIN_ONLY_GROUPS` (default `adm lpadmin`) lists groups only administrators may be in.

The scripts refuse to add, remove or change any user when both user lists are empty, when your own account is not in `AUTHORIZED_ADMINS`, or when the config would delete as many accounts as it keeps.

## What each module does

`[key]` = a fix taken from the answer keys. `[std]` = standard Ubuntu configuration that no key has scored; untested for points.

| Module | Changes in `--apply` | Reports only |
|---|---|---|
| `10-users.sh` | Creates requested groups and users, adds users to groups `[key]`. Deletes unauthorized accounts with UID ≥ 1000 `[key]`. Offers to delete system-UID accounts that have a password `[key]`. Removes non-admins from `sudo`, adds authorized admins `[key]`. Removes NOPASSWD and `!authenticate` from sudoers rules (`SUDOERS_FIX`); deletes unlisted UID 0 accounts; gives system accounts with a login shell `nologin` (`SYSTEM_SHELL_FIX`); removes non-admins from `ADMIN_ONLY_GROUPS` and everyone from `nopasswdlogin`; takes sudo rules of non-admins out (also by UID, alias, group administrator or a second group with sudo's ID; `SUDO_GROUPS_KEEP` lists groups and users the README gives rights to), each edit checked with `visudo`; clears `chattr +i` from system files (`IMMUTABLE_FIX`). | UID 0 accounts, duplicate IDs, odd shells, privileged groups, other sudoers rules. |
| `20-passwords-pam.sh` | `pam_faillock` lockout via `pam-auth-update`, after you type `YES` `[key]`. Removes `nullok` `[key]`. `minlen` and `remember` `[key]`. `PASS_MAX_DAYS`/`PASS_MIN_DAYS` in `login.defs` `[key]`. Sets `SET_PASSWORDS`. Locks root if its password is blank `[key]`. `chage -M 90` per user `[key]`. Installs `libpam-pwquality` when missing and sets `pwquality.conf` (`PWQUALITY_INSTALL`, `PASS_CLASSES`). Moves password hashes into shadow, replaces md5/des in `pam_unix`, fixes weak `umask` lines, closes idle shells (`SHELL_TMOUT`). | Empty passwords, root with a usable password, passwords equal to the user name or a few common words. |
| `30-ssh.sh` | `PermitRootLogin no` `[key]`, `PermitEmptyPasswords no` `[std]`, `UsePAM yes`; weak lines in `Match` blocks (`SSH_EXTRA`), in included files, in `SSHD_OPTS` and `SetEnv`, and keywords sshd does not know. Validated with `sshd -t` before the file is replaced; sshd is reloaded, never stopped (restarted only when options were taken out of `SSHD_OPTS`). | Other settings in effect, `Match` blocks. |
| `40-firewall.sh` | Allows ports for required services, then `ufw enable` `[key]`. Default incoming policy to deny `[std]`. Deletes `ufw` allow rules for ports nothing needs (`UFW_PRUNE`). IPv6, forwarding, logging and lines added to ufw's own rule files (`UFW_HARDEN`). Deletes deny rules in front of a required port and rules that allow everything; leaves ufw off when a rule a required service needs could not be added. | Rules with addresses, raw lines in `user.rules`. The rule list. |
| `50-services.sh` | Starts and enables required services. Installs `INSTALL_PACKAGES` `[key]`. Disables services in `DISABLE_SERVICES`; asks about other known network services `[key]`. Turns logging, AppArmor and the time service back on (`LOG_FIX`); installs `auditd` with rules (`AUDITD_INSTALL`). `DISABLE_SERVICES` takes aliases, sockets and timers. At the end of a full run every required service is checked again (`lib/required-last.sh`). | Everything listening on the network. |
| `60-software.sh` | Purges packages in `REMOVE_PACKAGES` (names, patterns, Flatpak and snap applications); asks about known hacking tools, games, file sharing and insecure remote-access packages `[key]`, TFTP servers and port forwarders (rinetd). Simulates each purge first and refuses if a required package would go too. Never runs `apt autoremove`. | What `autoremove` would take, snaps, files no package owns in `/usr/games` and `/usr/local`, archives and installers. |
| `70-media.sh` | Deletes audio/video under `/home`, one directory at a time, after you say yes `[key]`. Deletes password-list text files and personal-data CSVs in home directories, and database dumps and backup archives under web roots (`CRED_FILES_FIX`, `PII_FILES_FIX`, `WEB_BACKUP_FIX`; copies kept in the backup folder). `WEB_BACKUP_KEEP` names what stays in a web root. | Media outside `/home` or under `MEDIA_KEEP_PATHS`, images, media content hiding under another extension, odd hidden files in home directories, files a running site may use (`.env`, databases, keys, archives not named like a backup). |
| `80-permissions.sh` | `/etc/shadow` to 640 `[key]`; `passwd`, `group`, `gshadow`, `sudoers` to Ubuntu defaults `[std]`; removes world-write from files under `/etc`, `/usr`, `/boot`. Removes SUID/SGID from shells, tools that should never have it and files no package owns (`SUID_FIX`); deletes world-readable copies of the shadow file (`SHADOW_COPY_FIX`). Sticky bit on `/tmp`; closes world-writable system folders and logs (`SYSDIR_PERM_FIX`) and private keys (`KEY_PERM_FIX`). Access lists that give people write access to homes under `/home` or rights on system files are removed. | World-writable files elsewhere, SUID/SGID outside the usual set on parts of required packages, folders under `/home` that are no account's home, ownerless files. |
| `90-sysctl.sh` | SYN cookies on, IP forwarding off (it stays on for a required VPN server or container service), ASLR on `[key]`. Redirect, source-route and reverse-path settings `[std]` (turn off with `SYSCTL_EXTRA="no"`). Kernel options in GRUB that switch protections off (`GRUB_FIX`), core dumps, unused kernel modules (`MODULES_OFF`). Sees to it that the settings are applied at boot (the `99-sysctl.conf` link, `systemd-sysctl.service`) and on every IPv6 interface. | Conflicting values in `/etc/ufw/sysctl.conf` or in a package's own late file. |
| `100-persistence.sh` | Removes cron lines that start a netcat listener `[key]`; offers to kill the netcat process `[key]`. Also removes planted persistence: listener lines in `rc.local` and shell start-up files, sudo/su aliases and PATH hijacks, `ld.so.preload` and `pam_exec` entries from no package (`PERSIST_FIX`); lines that run decoded text (`base64 -d`, `rev`, `tr`, `xxd -r`, `openssl ... -d`, `printf` escapes, piped into a shell) in cron tables, units, hooks and start-up files; hooks of apt, dpkg, udev, systemd, the network, log-in and run-parts folders that start a program from no package (`HOOK_FIX`); stops and deletes listener units no package installed (`PERSIST_UNIT_FIX`); removes the script, process and cron lines of a backdoor after a yes; moves aside `authorized_keys` of users not in `SSH_KEYS_KEEP` (`SSH_KEYS_FIX`); removes jobs and units whose script opens a listener or a shell, and `hosts.equiv`/`.rhosts` (`RTRUST_FIX`). | Listening interpreters and shells with who launches them, all user crontabs, suspicious cron lines, the programs of a required service, listeners on 127.0.0.1, systemd units no package owns, `rc.local`, autostart entries, shell start-up files, `ld.so.preload`, `authorized_keys`, executables in temp directories. |
| `110-apps-desktop.sh` | Switches off the LightDM guest session `[std]`. Also: GDM/LightDM hardening (`DM_HARDEN`), Apache leaks, nginx `server_tokens`/`autoindex`, an open Postfix `mynetworks`, the Firefox system policy, screen lock, Chromium-family profiles, and the vsftpd anonymous-only setup. Service changes are tested and rolled back if the service stops answering. nginx/Apache no longer run as root (`WEB_USER_FIX`); NFS `root_squash` (`NFS_FIX`). Auto-login of another account than yours (`AUTOLOGIN_OTHERS_FIX`). Then the settings of about 110 server programs in `lib/apps` (on FreeBSD about 145: also those the Linux modules handle themselves) when the README names them (chat, telephony, name servers, FTP and file sync, databases, directories, mail, web applications, proxies, VPN, monitoring, logs, code and backup, media, printing, time, UPS; the list is in `coverage.md`, the options in `docs/config-from-readme-linux.md`); each is tested, restarted and put back when the program refuses a setting. Last, `README_SETTINGS`: any other setting the README gives word for word (`docs/readme-settings.md`). | Your own account's auto-login, other settings for vsftpd, Apache, nginx, Samba, MySQL, PHP, PostgreSQL. Only the Apache, Postfix and vsftpd items above were scored on a practice image; no key scored the rest. |
| `120-updates.sh` | `APT::Periodic` daily check and unattended upgrades `[std]`. After you say yes, `apt-get full-upgrade` keeping existing config files `[key]`. On Mint, tries `mintupdate-automation upgrade enable` (untested). Removes `trusted=yes` apt sources that are not an official mirror (`PERSIST_FIX`). apt options that accept unsigned packages (`APT_SAFE_FIX`), held or pinned packages (`APT_HOLD_FIX`), installs `unattended-upgrades` (`AUTO_UPDATES_INSTALL`) and clears its blacklist and whitelist. Installs no update while a source of another release is active. A mirror that fails a 10-second test download is replaced for the run by a second one (`UPDATE_SECOND_MIRRORS`); the network part stops after `UPDATE_MAX_MIN` minutes and names in red what was not updated. | Sources of another release, missing security/updates sources, third-party sources, snap updates, reboot needed. |

### Safety rules built in

- **Audit is the default.** Audit takes no backups and edits nothing.
- **Forensics gate.** Until `FORENSICS_DONE="yes"`, apply will not delete users, media or packages, kill listeners, or edit cron.
- **Protected.** Anything in `REQUIRED_SERVICES`, `REQUIRED_PACKAGES` or `INSTALL_PACKAGES`; `sudo`; your own account; and anything whose path or name contains `CyberPatriot`, `CCS`, `scoring report`, or `bluefire` (the scoring engine on Bluefire practice images).
- **Validated before use.** `sshd_config` with `sshd -t`; PAM files with a structural check (there is no official PAM validator) and restored from backup if `pam-auth-update` produces something unusable; every edited sudoers file with `visudo -c` before it replaces the old one.
- **Idempotent.** Each change is preceded by a check of the current state, so a second run reports `OK`.

## What must always be done by hand

1. **Forensics questions.** Before anything destructive. The helper finds and decodes; a person answers.
2. **Reading the README** for anything unusual: required software versions, a browser that must come from a PPA rather than a snap, a display manager that must not change, machines that route traffic.
3. **GUI update settings**, until a practice run confirms the file-level equivalents score: Ubuntu *Software & Updates → Updates → check Daily*, and the "Important security updates" boxes; Mint *Update Manager → Preferences → Automation* (both switches), and repairing sources if it says the APT configuration is corrupt.
4. **Backdoors that are not netcat-in-cron.** The script shows the listener, its command line and what references its file. You kill it and delete the file and its launcher (the Mint key: `rm -f /usr/share/zod/kneelB4zod.py; pkill -f kneelB4zod.py`).
5. **Hacking-tool archives and unpackaged files** (`/usr/games/pyrdp-master.zip` in the Mint keys). Reported; you delete.
6. **Every `REPORT` line**: UID 0 accounts, sudoers rules, unusual SUID files, empty passwords with no entry in `SET_PASSWORDS`, extra firewall rules, authorized SSH keys.
7. **Application hardening** for any service the README requires (vsftpd, Apache, Samba, MySQL, PHP). The script prints current values next to the usual hardening; you edit and restart.
8. **Firefox settings**, per user, in the browser.
9. **`apt autoremove`**. Run it yourself only after reading what the script says it would remove.
10. **Checking the scoring report** after each module, and noting any penalty immediately.

## Most likely to break on a different image

| Risk | Why | What happens / what to check |
|---|---|---|
| Account lockout (`pam-auth-update`) | Images often have hand-edited `/etc/pam.d/common-*`; `pam-auth-update` may then decline to rewrite them. The Ubuntu and Mint recipes differ. | The script checks that `pam_faillock.so` appeared and the file is still well-formed, otherwise restores the backup and reports. Test on a snapshot. Unlock with `faillock --user NAME --reset`. |
| `minlen` / `remember` on `pam_unix.so` | Different images have different module lines (`pam_pwquality` present or not). | Both lines are set when present. Whether the scorer reads one or the other is unknown. |
| Scoring-engine protection | The protected names are a pattern guess (`CyberPatriot`, `CCS`), not read from an image. | On the practice VM run `systemctl list-units \| grep -i ccs` and `ls /opt` and confirm they match. |
| SSH on Ubuntu 24.04 | `ssh.service` is started on demand by `ssh.socket`, so it can look inactive; settings may also live in `/etc/ssh/sshd_config.d/`. | Handled in code but never run on 24.04 with sshd installed. |
| Package names | `REQUIRED_PACKAGES` must be apt names. On stock 22.04 the `firefox` apt package is a stub that installs the snap. | Audit reports names it cannot find. |
| Service unit names | `REQUIRED_SERVICES` entries are matched to units through a small alias table. | Audit reports a required service with no unit. |
| Hidden users | Only system-UID accounts **with a password** are offered for deletion. The Mint keys do not say whether their hidden user had one. | If not, it is reported instead and you delete it by hand. |
| `chage -M 90` | On a password older than 90 days this would force a change at next login. | Such accounts are skipped and reported. |
| SUID list | The "usual set" was written from memory, not taken from a clean image. | Expect a few false alarms; report only. |
| Password idempotence | The "already set?" check uses Python's `crypt` module, which is gone in Python 3.13. | Without it the password is simply set again each run. |
| `deluser --remove-home` | Needs the full `perl` package; fails if perl was removed. | Reported as an error; use `userdel -r`. |
| `ufw` default deny | Blocks any service whose port is not allowed. | Ports for required services are allowed first; add others to `UFW_ALLOW`. |
| Broken apt sources | Installs and upgrades fail. | Reported; repair by hand, then rerun module 120. |
| `sysctl` extras | `ufw` applies its own `/etc/ufw/sysctl.conf` when it starts. | Conflicts are reported. |
| Media deletion | Not backed up (a copy would still be a prohibited file). | Each directory is listed and confirmed; path, size and hash go in the log. |

## FreeBSD

`freebsd/` holds the same workflow for FreeBSD 14 / 15 images. It shares `lib/common.sh` (logging, `fix`, `confirm`, the forensics gate, protected names) and replaces what differs on FreeBSD. It has not been scored on a real image yet.

| Path | Purpose |
|---|---|
| `freebsd/config.conf.example` | Template. Copy to `freebsd/config.conf` (ignored by git). Every module has its own on/off switches, all `"yes"` by default; the key names and defaults are in the file. `PASS_MIN_DAYS`, `PASS_REMEMBER` and `ENABLE_LOCKOUT` do nothing on FreeBSD. |
| `freebsd/run-all.sh` | Menu, or `--audit` / `--apply [NN …]` and `--config FILE`, same as the Linux runner. Runs `freebsd/required-last.sh` at the end of a full run. |
| `freebsd/10-users.sh` … `120-updates.sh` | `10` users, hidden and UID 0 accounts, `wheel`, `doas.conf` and sudoers; `20` `login.conf`, `pam_passwdqc`, `nullok`, expiry, weak passwords (generated ones are saved in `/root/cp-state/generated-passwords.txt`); `30` sshd; `40` pf (or ipfw, or leave alone: `FIREWALL`); `50` rc.d services, `sendmail`, `inetd`, `syslogd`; `60` pkg removals and the games category; `70` media; `80` permissions, SUID/SGID and `chflags`; `90` sysctl, `loader.conf`, `rc.conf`; `100` cron, `rc.d`, `rc.local`, shell rc files, listeners, kernel modules; `110` LightDM, browsers, Apache/nginx/PHP/vsftpd/Samba/MySQL; `120` periodic, `freebsd-update`, `pkg upgrade` (slow; last). |
| `freebsd/full-audit.sh` | Read-only, 10-20 minute audit of the whole image with a prioritised findings list (P1 likely scored or dangerous, P2 probably, P3 look at it). `--no-net` skips the `pkg audit -F` and `freebsd-update IDS` fetches. Report: `/root/cp-full-audit-<time>.txt`. |
| `freebsd/lib/` | `common.sh`, and `audit.sh`, `inetd.sh`, `kernel.sh`, `owned.sh`, `pam.sh`, `persist.sh`, `pf.sh`, `services.sh`, `updates.sh` (parsers and editors used by the modules). |
| `freebsd/tests/` | Offline tests (below). |

Run it:

```sh
cp freebsd/config.conf.example freebsd/config.conf && vi freebsd/config.conf
sudo ./freebsd/full-audit.sh                  # read-only; read the P1 and P2 findings first
sudo ./freebsd/run-all.sh --audit
sudo ./freebsd/run-all.sh --apply 10          # one module at a time; type APPLY; keep a second root shell open
```

If a command answers `sudo: command not found` (or `bash: not found`, `python3: not found`), your shell's PATH lacks
`/usr/local/bin`, where FreeBSD packages put `sudo`, `bash` and `python3`. Type the full path once, or add the folders
to PATH for this shell:

```sh
/usr/local/bin/sudo ./freebsd/run-all.sh --audit                 # full path, any shell
export PATH="$PATH:/usr/local/sbin:/usr/local/bin"               # sh or bash: then sudo works as usual
set path = ($path /usr/local/sbin /usr/local/bin); rehash        # csh or tcsh
su -m root -c './freebsd/run-all.sh --audit'                     # no sudo installed: the root password instead
```

`run-all.sh`, `full-audit.sh` and `forensics-answer.py` start with such a PATH by themselves (they add those folders),
so only `sudo` itself needs the full path. `freebsd/tests/test-short-path.sh` checks that.

The run order, the forensics gate, `CP_ASSUME_YES`, log and backup folders, and the "by hand" list above apply unchanged. The FreeBSD scripts refuse to run on another OS unless `CP_ALLOW_NON_FREEBSD=1` (used by the tests).

Tests, run from the repository root on any machine with bash (they use sample files only, no FreeBSD tools): `bash freebsd/tests/test-lib.sh` and the other `freebsd/tests/test-*.sh`, and `python3 -I freebsd/tests/test-forensics.py` (needs a Unix `grp` / `pwd`, so not Windows).
