# Turning a README into config.conf (Linux and FreeBSD)

This procedure can be followed by a person or by any AI agent. To use an agent, give it this file, `config.conf.example` (or `freebsd/config.conf.example`), the README text, and the output of the audit (`sudo ./run-all.sh --audit`, or `sudo ./freebsd/full-audit.sh`). The agent returns the finished `config.conf`. Check it against the README before running `--apply`.

You are given the README of a CyberPatriot-style image. Produce ONE complete config file that the scripts read. The file is bash, sourced as root: only assignments and comments, and `bash -n` must pass.

**Write every option, not only the ones the README touches.** A teammate must be able to read the file top to bottom and see each decision. Start from the example for the platform, keep its variable names and order, and set each value from the README or keep the default.

| Platform | How to tell | Start from | Write to | Next command |
|---|---|---|---|---|
| Ubuntu 22/24, Mint 21/22, Debian 12 | README says Ubuntu/Mint/Debian; apt package names | `config.conf.example` | `config.conf` | `sudo ./run-all.sh --audit` |
| FreeBSD 14/15 | README says FreeBSD; pf, rc.conf, pkg, doas, wheel | `freebsd/config.conf.example` | `freebsd/config.conf` | `sudo ./freebsd/full-audit.sh`, then `sudo ./freebsd/run-all.sh --audit` |

`configs/` holds finished Linux examples made from real READMEs; read one if you are unsure of the style.

## The one rule that matters

Every README-derived value must come from the README text. Never add a user, service or package because it is "usually" there, and never carry anything over from another image. The same thing can be required on one image and a scored removal on another (Wireshark, nmap and vsftpd all have been). If the README does not say, leave the list empty and say so in your reply.

## README-derived settings (both platforms)

| README text | Variable | Notes |
|---|---|---|
| "Authorized Administrators" list | `AUTHORIZED_ADMINS` | Names only. Drop "(you)" and every `password:` line. |
| "Authorized Users" list | `AUTHORIZED_USERS` | All of them. |
| The administrator marked "(you)" / "You are logged in as X" | `CURRENT_USER` | Exactly one. If none is marked, ask the person running the round. |
| "Critical Services", and sentences such as "sshd must remain reachable", "the FTP server must stay up" | `REQUIRED_SERVICES` | Linux: systemd names (`sshd`, `vsftpd`, `apache2`, `nginx`, `smbd`, `mysql`). FreeBSD: rc.d names (`sshd`, `vsftpd`, `apache24`, `nginx`, `samba_server`, `mysql-server`, `named`); the common aliases are understood either way. FreeBSD: for FTP name the daemon itself (`vsftpd`, `proftpd`, `pure-ftpd`, `ftpd`), and name the business's own web app or script that listens on the network too (its rc.d name or its folder's name): one that is not named looks like a backdoor. |
| Software that must be present: "default browser should be Firefox", "nmap is an authorized security tool" | `REQUIRED_PACKAGES` | Package names, see below. Authorized-but-suspicious tools go here so nothing removes them. |
| "Management requires X installed" | `INSTALL_PACKAGES` | Only when the README asks for it to be installed or present. |
| "Create a group called G" | `GROUPS_CREATE=(G)` | |
| "Add user U to group G" | `GROUP_ADD=("U:G")` | One `"user:group"` entry per user. |
| "Create a new (administrator) account for U" | `NEW_USERS=("U:admin")` or `("U:standard")` | Also add U to the matching authorized list. |
| "U must change password at next login" | `FORCE_PW_CHANGE=(U)` | |
| An administrator whose listed password is weak; new accounts | `SET_PASSWORDS` | See "Passwords". |
| "FTP users may log in only as anonymous" | `FTP_MODE="anonymous-only"` | Set `FTP_ROOT` to the directory the README names. |
| "Users sign in to FTP with their local accounts; no anonymous FTP; lock users into their home; log transfers" | `FTP_MODE="local"` | `write_enable` is left as it is: keep it YES when the README says users upload. |
| Directories whose files are "business-related and should not be removed" | `MEDIA_KEEP_PATHS` | Add them to the default list. |
| "This machine routes / forwards traffic", a VPN server for other machines | `ALLOW_IP_FORWARD="yes"` | Otherwise `"no"`. |
| A port the README needs that no required service explains | Linux `UFW_ALLOW`, FreeBSD `FW_ALLOW` | e.g. `("8080/tcp")`. Ports of required services are opened automatically. Not opened by themselves: databases, caches and message stores (MySQL and PostgreSQL are with `MYSQL_NETWORK` / `PG_NETWORK`), and Dovecot's 143 and 110: list those ports here when other machines use them. |
| A port the README says must stay closed although a required service uses it ("port 139 is not needed") | Linux `UFW_CLOSE` | e.g. `("139/tcp")`; its allow rule is deleted |
| The README lists the ports to let in and says nothing else may be reachable ("only 22 and 443 are open") | Linux `UFW_ONLY="yes"` with those ports in `UFW_ALLOW`; FreeBSD `FW_ONLY="yes"` with `FW_ALLOW` | required services then open no port of their own (a second or admin port of theirs stays closed and is named). Not when the README only mentions a few ports: then required services need theirs |
| FreeBSD: "use pf" / "use ipfw" / "do not change the firewall" | `FIREWALL="pf"`, `"ipfw"` or `"none"` | pf is the default. `"none"` when the README forbids touching it. |

### Package names

| README says | Ubuntu / Mint | Debian | FreeBSD (pkg) |
|---|---|---|---|
| Firefox | `firefox` | `firefox-esr` | `firefox` (or `firefox-esr`) |
| Chromium | `chromium` (Mint), `chromium-browser` (Ubuntu) | `chromium` | `chromium` |
| Thunderbird | `thunderbird` | `thunderbird` | `thunderbird` |
| Wireshark (authorized) | `'wireshark*' 'libwireshark*'` | same | `wireshark` |
| nmap (authorized) | `nmap` | `nmap` | `nmap` |
| Apache | covered by `REQUIRED_SERVICES=(apache2)` | same | covered by `REQUIRED_SERVICES=(apache24)` |
| PHP | `'php*'` | `'php*'` | `'php8*'` |
| MySQL / MariaDB | covered by `REQUIRED_SERVICES=(mysql)` | same | covered by `REQUIRED_SERVICES=(mysql-server)` |
| X2Go server | `x2goserver` | `x2goserver` | - |
| OpenSSH | covered by `REQUIRED_SERVICES=(sshd)`; do not list it | same | same (sshd is in base) |

Quote any entry containing `*`. If you are not sure of a name, use your best guess and say so in the reply: audit mode reports names it cannot find.

### Passwords

- Never copy the README's passwords into the config, except as described here.
- A README password is weak if it is a plain word or name, equals the user name, or is shorter than 10 characters with no symbols. For each weak one add `'user:NewPassword'` to `SET_PASSWORDS`, with a new password of 14+ characters mixing cases, digits and a symbol. Single quotes. Say which accounts, and that the new passwords are in the file.
- Never add `CURRENT_USER` to `SET_PASSWORDS`: the README says your own password need not change, and changing it can lock the team out.
- If no password is weak, `SET_PASSWORDS=()`. (FreeBSD: `WEAK_PW_FIX="yes"` gives empty or guessable passwords of other accounts a generated one, saved in `/root/cp-state/generated-passwords.txt`.)

## Every option

Set each switch to `"yes"` unless the README forbids what it does; a `"no"` turns that change into a report. When you set one to `"no"`, put the README sentence above it.

### Linux (`config.conf`)

| Variable | Default | Set it differently when |
|---|---|---|
| `AUTHORIZED_ADMINS`, `AUTHORIZED_USERS`, `CURRENT_USER` | README | - |
| `REQUIRED_SERVICES`, `REQUIRED_PACKAGES`, `INSTALL_PACKAGES` | README | - |
| `DISABLE_SERVICES`, `REMOVE_PACKAGES`, `REMOVE_FILES` | `()` | only from audit output, never for README-required items. `DISABLE_SERVICES` takes aliases, sockets and timers; `REMOVE_PACKAGES` takes patterns and Flatpak or snap names. Services others may stand on (influxdb, pdns-recursor, apt-cacher-ng, mosquitto, docker, freeradius ...) are only reported: name them here when the README does not need them |
| `README_SETTINGS` | `()` | README gives a number, path or switch for a program and no option here covers it: `'SERVICE \| FILE \| KEY \| VALUE'`, see [readme-settings.md](readme-settings.md) |
| `GROUPS_CREATE`, `GROUP_ADD`, `NEW_USERS`, `SET_PASSWORDS`, `FORCE_PW_CHANGE` | README | - |
| `FORENSICS_DONE` | `"no"` | the person running the round says every forensics question is answered |
| `MEDIA_KEEP_PATHS` | `(/srv /var/www)` | README names business media directories, or single files |
| `WEB_BACKUP_KEEP` | `()` | README keeps a download, dump or backup in a web root: its file or folder |
| `UFW_ALLOW` | `()` | README needs a port no required service explains; ufw's own syntax: `("8080/tcp" "https" "443,80/tcp" "from 10.0.0.0/8 to any port 5432")` |
| `UFW_CLOSE` | `()` | README says a required service's port must not be open: `"N/tcp"` leaves N/udp open, `"N"` closes both |
| `UFW_ONLY` | `"no"` | README gives the complete list of ports to let in ("nothing else"): `"yes"`, and exactly those ports in `UFW_ALLOW` |
| `SSH_FORWARDING` | `"no"` | `"yes"` when the README needs SSH tunnels. With x2goserver required, TCP forwarding stays on by itself. X11 over SSH: `SSH_EXTRA="no"` |
| `SSH_MAX_SESSIONS` | `""` (4) | The README's number when it asks for fewer than 4 sessions per connection, e.g. `"3"` |
| `SSH_LOGIN_GRACE` | `""` (60) | The README's seconds when it gives a client less than 60 to log in, e.g. `"45"` |
| `SQUID_BODY_MAX` | `""` (8 MB) | The README's size limit for request bodies through squid, e.g. `"4 MB"` (used only when squid takes any size) |
| `SQUID_DNS_KEEP` | `()` | Name servers the README says squid must use, e.g. `(192.0.2.53)`; any other outside server in `dns_nameservers` goes |
| `WW_DIR_KEEP` | `()` | README keeps a folder writable for everyone (a public drop box); `WW_DIR_FIX="no"` leaves every data folder |
| `PASS_MINLEN` / `PASS_MAX_DAYS` / `PASS_MIN_DAYS` / `PASS_REMEMBER` | `12` / `90` / `2` / `5` | README states a number |
| `PASS_CLASSES` | `"yes"` | README forbids complexity rules |
| `SYSCTL_ACCEPT_RA` | `"no"` | `"yes"` when the README says the machine gets its IPv6 address or route from router advertisements (otherwise accept_ra 0, CIS) |
| `PASS_WARN_AGE` | `7` | README gives the warning before a password expires ("a warning 14 days before") |
| `HOME_DIR_MODE` | `"0750"` | README: new home folders not readable by other users (`"0700"` if not even the group) |
| `ENABLE_LOCKOUT` | `"ask"` | `"yes"` for unattended runs on a snapshot; `"no"` if the README forbids lockout |
| `LOCKOUT_DENY` / `LOCKOUT_UNLOCK` | `5` / `900` | README gives the failures before a lock, or how long accounts stay locked (seconds: "at least 30 minutes" = `1800`; only raised, `0` kept) |
| `SYSCTL_EXTRA`, `SYSCTL_PER_INTERFACE` | `"yes"` | - |
| `ALLOW_IP_FORWARD` | `"no"` | `"yes"`: README says the machine routes, or Docker, LXD, OpenVPN or WireGuard serve other machines. `"off"`: forwarding off even though such a service is required (with `"no"` it stays as it is then, and is reported) |
| `SYSCTL_SYSRQ` | `"0"` | README needs the magic SysRq key (another value), or `""` to leave it |
| `SYSCTL_TCP_TIMESTAMPS` | `""` | `"0"` when the README says the machine must not reveal its uptime through TCP timestamps |
| `RSYNC_HOSTS_ALLOW` | `""` | README names the network allowed to reach the rsync daemon (every module gets "hosts allow") |
| `RSYNC_LIST` | `"no"` | README wants clients to see the module list: `"yes"` |
| `RSYNC_MODULES_KEEP` | `()` | README needs a module that offers a system folder |
| `RSYNC_EXEC_KEEP` | `()` | README requires a pre-xfer or post-xfer exec program that no package installed: its path, e.g. `("/srv/app/bin/notify")` |
| `TFTP_UPLOADS` | `"no"` | README lets devices upload files over TFTP (keeps --create and a writable folder) |
| `SUDOERS_FIX` | `"yes"` | keep it on: a NOPASSWD rule the README allows goes into SUDO_NOPASSWD_KEEP. `"no"` leaves every other sudoers problem too (Defaults !authenticate, outside includes), so only when the README allows rules that cannot be named one by one |
| `SUID_FIX`, `PERSIST_UNIT_FIX` | `"yes"` | README authorizes a SUID tool, or a custom unit |
| `SUDOERS_INCLUDE_FIX` | `"yes"` | README keeps sudo rules in a file or folder outside /etc/sudoers.d that sudoers includes (otherwise the include line is commented out) |
| `PERSIST_FIX`, `SYSTEM_SHELL_FIX`, `SHADOW_COPY_FIX`, `CRED_FILES_FIX`, `PII_FILES_FIX`, `WEB_BACKUP_FIX`, `PWQUALITY_INSTALL` | `"yes"` | README authorizes what the switch removes (a start-up hook, a service account with a shell, a stored password list, a web-root backup) |
| `SSH_KEYS_FIX` / `SSH_KEYS_KEEP` | `"yes"` / `()` | README says named users log in with SSH keys: list them in `SSH_KEYS_KEEP` (their keys also move out of a central key store that is switched off) |
| `SSH_MATCH_FREE` | `()` | README says a member of an SFTP or restricted group may log in with a normal shell: list that account (an earlier `Match User` block that frees it from the group's ChrootDirectory/ForceCommand is left) |
| `UFW_PRUNE` | `"yes"` | README needs open ports that are not in `UFW_ALLOW` |
| `SCREEN_LOCK_FIX`, `FIREFOX_POLICY`, `NGINX_HARDEN` | `"yes"` | README says the desktop lock settings, Firefox policy or nginx config must stay as they are |
| `FIREFOX_HTTPS_ONLY` | `"yes"` | Firefox policy HttpsOnlyMode "enabled"; README's own web pages are plain HTTP: `"no"` |
| `DM_HARDEN` | `"yes"` | README says the display manager must stay as it is |
| `ADMIN_ONLY_GROUPS` | `(adm lpadmin root shadow disk kmem)` | README gives a non-admin one of these groups |
| `CHROMIUM_PROFILE_HARDEN`, `CHROMIUM_CLOSE` | `"yes"` | - |
| `THUNDERBIRD_FIX` | `"yes"` | README says mail must load remote content (pictures in messages): `"no"` |
| `APACHE_HARDEN` | `"yes"` | - |
| `POSTFIX_MYNETWORKS` | `"127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"` | README says LAN machines relay mail: add the LAN |
| `PURGE_GAMES_SECTION` | `"yes"` | README authorizes a game |
| `CUPS_BROWSING` | `""` | README says CUPS must not advertise printers (`"no"`) or printer sharing must stay on (`"yes"`) |
| `CUPS_SERVER_ALIAS` / `CUPS_PRESERVE_JOB_FILES` | `""` / `""` | README says CUPS answers only to its own name (`"no"`) / gives PreserveJobFiles (e.g. `"No"`) |
| `SAMBA_ENCRYPT` / `SAMBA_SIGNING` | `""` | README gives "smb encrypt" (e.g. `"required"`) / "server signing" (e.g. `"mandatory"`) |
| `SAMBA_USERSHARES` | `""` | README says users may not create shares of their own (`"no"`) |
| `SAMBA_VALID_USERS` | `()` | README names who may use a share: `("share=@group")` |
| `SAMBA_HOSTS_ALLOW` | `""` | README says Samba only answers some networks: their "hosts allow" value, e.g. `"10.20.0.0/24"` |
| `SAMBA_ADMIN_USERS_KEEP` | `"no"` | README keeps an "admin users" line on a share |
| `DESKTOP_RECENT_FILES` | `""` | README says the PC must not keep a list of recently used files (`"no"`) |
| `DESKTOP_RECENT_MAX_AGE` | `""` | README says recently used files are forgotten after N days, e.g. `"30"` |
| `DESKTOP_REMOVE_OLD_TRASH` | `""` | README says old files in the trash are deleted (`"yes"`) |
| `DESKTOP_REMOVE_OLD_TEMP` | `""` | README says old temporary files are deleted (`"yes"`) |
| `DESKTOP_USER_SWITCH` | `""` | README says users cannot switch accounts from the lock screen (`"no"`) |
| `MEDIA_AUTOMOUNT` | `""` | README lets USB drives mount by themselves (`"yes"`); otherwise they are not mounted by themselves (automount false, locked) |
| `HOME_PERM_FIX` | `"yes"` | README shares a home directory with others |
| `SYSDIR_PERM_FIX`, `KEY_PERM_FIX` | `"yes"` | README lets users write to a system folder / another account must read a private key |
| `IMMUTABLE_FIX` / `IMMUTABLE_KEEP` | `"yes"` / `()` | README says a file must stay unchangeable (chattr +i): list it |
| `SUDO_GROUPS_KEEP` | `()` | README gives a group or a user that is no administrator sudo rights, full or for single commands |
| `SUDO_NOPASSWD_KEEP` | `()` | README lets an account run one command with sudo WITHOUT a password: `(name:/usr/bin/systemctl)`; leave SUDOERS_FIX on, so the rest of sudoers is still fixed |
| `LOGIN_FIX`, `UMASK_FIX` | `"yes"` | README sets another umask, or accounts must not expire when idle |
| `SHELL_TMOUT` | `900` | README names an idle time for shells (seconds), or `0` to leave it |
| `APT_SAFE_FIX`, `APT_HOLD_FIX` / `APT_HOLDS_KEEP` | `"yes"` / `()` | README pins or holds a package version: list the package in `APT_HOLDS_KEEP` |
| `AUTO_UPDATES_INSTALL`, `AUDITD_INSTALL` | `"yes"` | README forbids installing packages |
| `UPDATE_MAX_MIN` | `12` | minutes for the network part of 120-updates.sh (apt-get update and the downloads); then it stops and names in red what was not updated. Leave it unless the round's time asks for another value |
| `UPDATE_SECOND_MIRRORS` | `()` | `"host=other[/path]"` entries: a second mirror for a host that fails its 10-second test download (built in for the Ubuntu, Debian and Mint hosts). Only when the README names a local mirror |
| `UFW_HARDEN` | `"yes"` | README keeps its own rules in ufw's before/after files |
| `LOG_FIX` | `"yes"` | README turns a logging service off |
| `CTRL_ALT_DEL_OFF` | `"yes"` | README wants Ctrl-Alt-Del to restart the machine |
| `GRUB_FIX` | `"yes"` | README asks for a kernel option such as `mitigations=off` |
| `MODULES_OFF` | nine unused modules | README needs one of them (SCTP, HFS disks): take it out |
| `RTRUST_FIX` | `"yes"` | README uses `.rhosts` or `hosts.equiv` |
| `WEB_USER_FIX`, `NFS_FIX` | `"yes"` | README says the web server runs as root / an NFS client needs `no_root_squash` |
| `WEBSHELL_FIX` | `"yes"` | README keeps a deliberately unsafe practice site |
| `FTP_MODE` / `FTP_ROOT` / `FTP_ANON_ROOT` | `""` / `"/srv/ftp"` / `"/var/ftp"` | README describes anonymous FTP and its directory |
| `VSFTPD_HARDEN` | `"yes"` | README needs recursive listings, FXP or more failed logins: `"no"` |
| `VSFTPD_ANON_UPLOAD` | `"no"` | README keeps an anonymous upload drop box: `"yes"` |
| `VSFTPD_CHROOT_LIST_KEEP` | `"no"` | README lets the users named in vsftpd's chroot list leave the FTP folder (with chroot_local_user=YES the list frees them): `"yes"` |
| `VSFTPD_USER_ROOTS` | `()` | README names an FTP account's folder: `("dropuser=/srv/ftp/incoming")` |
| `UWSGI_FIX` | `"yes"` | README wants uWSGI's settings left alone: `"no"`. Not as root, raw sockets and the stats server only on this machine, logging on; a socket another machine may need and an unknown worker program are only reported |
| `SPAMASSASSIN_FIX` | `"yes"` | README keeps its own spam settings (a score above 6, `whitelist_from` senders, user rules): `"no"` |
| `SPAMD_ALLOWED_IPS` | `()` | README names the mail gateways that use this spamd: `(10.0.0.25)`; empty: an open `--allowed-ips` is only reported |
| `AUDITD_CONF_FIX` | `"yes"` | README wants auditd.conf left alone, or an audit plugin that is from no package: `"no"` |
| `TINC_FIX` | `"yes"` | README wants the tinc VPN left alone, or its scripts run a program from no package: `"no"` |
| `TINC_NODES` | `()` | README lists the VPN's nodes: ALL of their tinc names; any other host file is moved aside (empty: only listed) |
| `TACPLUS_FIX` | `"yes"` | README wants tac_plus.conf left alone: `"no"` |
| `TACPLUS_USERS` | `()` | README lists who may log in to the network devices: ALL of them; any other user block is turned off (empty: none is) |
| `F2B_FIX` | `"yes"` | README wants fail2ban's ban times and limits left alone: `"no"` |
| `F2B_IGNOREIP` | `()` | README lists the addresses fail2ban must never ban: ALL of them, `127.0.0.1/8` and `::1` too (empty: outside addresses are only reported) |
| `F2B_DESTEMAIL` | `""` | README names the address that gets fail2ban's reports (empty: an outside address is only reported) |
| `HITCH_FIX` | `"yes"` | README says old clients need TLS 1.0 or 1.1 through hitch: `"no"` |
| `HOOK_FIX` | `"yes"` | keep it on: a job, hook or start-up script the README names goes into HOOK_KEEP (its program or folder; for a polkit .pkla or a tmpfiles.d rule, the file itself), and every other one is still switched off. `"no"` only when the README says a service needs a preloaded library (`LD_PRELOAD` in its unit) or scripts from no package that cannot be named |
| `PROG_WRITE_FIX` | `"yes"` | README lets a group or other accounts change a script that root runs from cron, a unit or a hook: `"no"` (it is then only reported) |
| `PY_HOOK_FIX` | `"yes"` | README names a Python start-up file (a `.pth` file with an import line, `sitecustomize.py`) that no package installed: `"no"` |
| `README_FILE` | `()` | the README saved as a file (`"/root/README.html"`); empty reads a README file on a desktop. A full path it names, a README_SETTINGS FILE and the path keep lists (HOOK_KEEP, MAIL_KEEP_PROGRAMS, LOGGING_PROGRAMS_KEEP, MEDIA_PROGRAMS_KEEP, RSYNC_EXEC_KEEP, GIT_HOOKS_KEEP, IMMUTABLE_KEEP, APP_CONF_FILES, WEB_BACKUP_KEEP, MEDIA_KEEP_PATHS) keep a file any step would take out as from no package; a line that calls a path unauthorized or says to remove it keeps nothing |
| `HOOK_KEEP` | `()` | README names a job of the business that runs its own program (a nightly script in `/srv/shop/bin`): the program or its folder, so HOOK_FIX leaves the cron line, unit or hook that runs it |
| `CHAIN_FIX` | `"yes"` | the README names a program that a planted job also ran: put it in HOOK_KEEP, or `"no"` to leave every program a removed job ran |
| `PG_HARDEN` / `PG_NETWORK` | `"yes"` / `"no"` | `PG_NETWORK="yes"` when the README says other machines connect to PostgreSQL |
| `MYSQL_HARDEN` / `MYSQL_NETWORK` | `"yes"` / `"no"` | `MYSQL_NETWORK="yes"` when the README says other machines connect to the database |
| `HOSTS_FIX` | `"yes"` | the README says a hosts entry for an outside address is wanted |
| `RESOLVED_DNS_KEEP` | `()` | the name servers the README names for this machine, e.g. `("10.0.0.53")`; empty when it says the resolver asks only the servers the network hands out |
| `SYSLOG_PIPE_FIX` | `"yes"` | the README names a program that log messages must be fed to |
| `TINYPROXY_FIX` | `"yes"` | README wants tinyproxy's settings left alone: `"no"` |
| `TINYPROXY_ALLOW` | `()` | README gives the networks the proxy serves: `("10.0.0.0/22")` |
| `TINYPROXY_UPSTREAM_KEEP` | `"no"` | README says the proxy forwards to another proxy: `"yes"` |
| `TINYPROXY_MAX_CLIENTS` | `""` | the README's MaxClients, e.g. "50": a higher one (or none) comes down to it (Linux and FreeBSD) |
| `TINYPROXY_TIMEOUT` | `""` | the README's Timeout in seconds, e.g. "300" for 5 minutes (Linux and FreeBSD) |
| `TINYPROXY_CONNECT_PORTS` | `""` | the only ports a CONNECT may reach when the README names them, e.g. "443"; empty keeps 443 and 563 |
| `ACNG_FIX` | `"yes"` | apt-cacher-ng: PassThroughPattern lines off, LocalDirs keeps only its own documentation, Remap-debrep and backends_debian keep only debian.org mirrors, security.conf 600; restarted, and put back if it does not start |
| `ACNG_PASSTHROUGH_KEEP` | `"no"` | README lets apt-cacher-ng tunnel connections to other hosts: `"yes"` |
| `ACNG_MIRRORS_KEEP` | `()` | upstream mirrors the README allows besides debian.org |
| `MINIDLNA_FIX` | `"yes"` | minidlna.conf: wide_links off, never root, only the README's media folders; restarted and put back if it does not start |
| `MINIDLNA_MEDIA_DIRS` | `()` | README names the folders MiniDLNA may serve, e.g. `(/srv/media)` |
| `JOURNALD_FIX` | `"yes"` | journald.conf or a drop-in with `Storage=none` goes to `persistent`; `"no"` if the README wants the journal off |
| `RADIUS_FIX` | `"yes"` | FreeRADIUS: auth_badpass and auth_goodpass no, auth yes, reject_delay 0 to 1, max_attributes 0 to 200, allow_core_dumps no, EAP tls_min_version at least 1.2, a DEFAULT Auth-Type := Accept entry commented out, a client for every address (0.0.0.0/0, ::/0, *) commented out, clients.conf root:freerad 640; freeradius -XC must accept the result. Accounts with a password in the users list are only reported unless RADIUS_USERS is set |
| `RADIUS_CLIENTS_KEEP` | `()` | the README's RADIUS clients (client names or addresses in clients.conf) that may stand for every address; localhost and clients for one network always stay |
| `RADIUS_USERS` | `()` | the README's RADIUS accounts, e.g. `("alice" "bob")`: any other users-file account with a password is commented out; empty: they are only reported |
| `COCKPIT_FIX` | `"yes"` | Cockpit: AllowUnencrypted and LoginTo false, Origins, ProtocolHeader and ForwardedForHeader commented out (Origins only with `*`; the headers stay when a web server on this machine hands requests to Cockpit), IdleTimeout 0 or above COCKPIT_IDLE lowered, cockpit.socket drop-in ports other than COCKPIT_PORT commented out |
| `COCKPIT_PORT` | `""` | the port the README gives Cockpit; empty: 9090, and with Cockpit required another port is only reported |
| `COCKPIT_PROXY` | `"no"` | `"yes"` when the README says Cockpit sits behind a proxy that sets the forwarded headers |
| `COCKPIT_IDLE` | `15` | the README's idle logout limit in minutes |
| `NSD_FIX` | `"yes"` | nsd: `username: root` back to nsd, hide-version, hide-identity and refuse-any `yes` (added when unset), provide-xfr and allow-notify for every address with NOKEY commented out (keyed or single-address lines stay), files with a `secret:` root:nsd 640; nsd-checkconf must accept the result |
| `MUNIN_FIX` | `"yes"` | munin-node: an allow line or cidr_allow for every address commented out (host, port and the other allow lines stay), `user root` in a plugin-conf.d `[*]` section commented out, plugins in /etc/munin/plugins from no package removed (backed up), plugin-conf.d root:munin 640; restarted and put back if it does not start |
| `EXIM_FIX` | `"yes"` | Exim (exim4): dc_relay_nets without 0.0.0.0/0, dc_relay_domains without `*`, CFILEMODE 644, no AUTH_SERVER_ALLOW_NOTLS_PASSWORDS, no MAIN_LOG_SELECTOR -all, no SYSTEM_FILTER from no package, passwd.client 640; `exim4 -bV` must accept the result or it is put back. The internet set-up and dc_other_hostnames stay |
| `NETDATA_FIX` | `"yes"` | netdata: runs as netdata, the dashboard not open to every address, management and the settings page for this machine only, only the stock plugin folders, no API key that accepts streamed metrics, no alert program from no package; restarted and put back if it does not start |
| `NETDATA_ALLOW` | `""` | README names the network that may see the dashboard, e.g. `"localhost 10.48.0.*"` (default: this machine and the private ranges) |
| `NETDATA_STREAM_KEYS` | `()` | README says other machines stream metrics here with these API keys |
| `MOTION_FIX` | `"yes"` | motion.conf and its camera files: web control only on this machine with no settings to change and no cross-site header, digest login for the stream, no event program or camera file from no package, mode 640; restarted and put back if it does not start |
| `MURMUR_FIX` | `"yes"` | mumble-server.ini: no ping answers, user and message limits, the control interface (Ice) on loopback with a write secret, not on the public server list, autoban on, mode 640; restarted and put back if it does not start |
| `MURMUR_USERS` | `""` | README gives the most users at a time, e.g. `"40"` (default: at most 100) |
| `MURMUR_REGISTER` | `"no"` | `"yes"` only if the README wants the server on Mumble's public server list |
| `PROSODY_FIX` | `"yes"` | Prosody (XMPP): no registration from a chat client, encrypted client and server links, no password over a plain link; prosodyctl must load it and the service must restart, or the old files go back |
| `PROSODY_REGISTRATION` | `"no"` | README says users may sign themselves up from their chat app |
| `RADICALE_FIX` | `"yes"` | Radicale: htpasswd sign-in when a users file exists, per-owner rights, no storage hook, passwords masked, no Access-Control headers |
| `RADICALE_RIGHTS` | `"owner_only"` | README names the rights type: `owner_only`, `owner_write` or `from_file` |
| `SSH_CLIENT_FIX` | `"yes"` | ssh client configs: LocalCommand off, ProxyCommand from no package commented out |
| `APT_PIN_FIX`, `APT_PIN_KEEP` | `"yes"`, `()` | APT pins that block updates are commented out; README keeps a pin for some packages: list them |
| `INFLUXDB_AUTH` | `"yes"` | `"no"` when the README says InfluxDB clients do not log in. Log-ins are switched on only when an admin user exists |
| `DOVECOT_PROTOCOLS` | `""` | README says Dovecot serves only some protocols: e.g. `"imap"` (no POP3). Dovecot hardening itself is `DOVECOT_HARDEN` |
| `RSYSLOG_FIX` | `"yes"` | README wants rsyslog's settings left alone: `"no"` |
| `RSYSLOG_ALLOWED_SENDERS` | `""` | README gives who may send logs: `"TCP, 127.0.0.1, 10.0.0.0/24"` |
| `XRDP_FIX` | `"yes"` | README wants xrdp's settings left alone: `"no"` |
| `XRDP_GROUP` | `""` | README names who may start remote desktop sessions: `"remoteusers"` |
| `CHRONY_FIX` | `"yes"` | README wants chrony's settings left alone: `"no"` |
| `CHRONY_ALLOW` | `()` | README names the NTP client network: `("10.0.0.0/24")` |
| `CHRONY_SERVERS` | `()` | README names the time servers: `("10.0.0.2")` (they are added when missing; *.pool.ntp.org stays, others go) |
| `CHRONY_LOCAL_KEEP` | `"no"` | README wants chrony to serve its own clock without a source: `"yes"` |
| `DNSMASQ_FIX` | `"yes"` | the README needs dnsmasq to run a script or answer a name with an outside address |
| `DNSMASQ_TFTP_ROOT` | `""` | the README names the folder dnsmasq serves TFTP from: `"/srv/boot"` |
| `DNSMASQ_SERVERS` | `()` | the README names the upstream DNS servers: `("10.0.0.1")` |
| `SYSTEM_SHELL_KEEP` | `(postgres git gitea gitlab git-daemon gitolite gitolite3 backuppc jenkins nagios icinga)` | the README says a service account must keep its login shell |
| `SNMP_SOURCE` | `""` | The README's monitoring network for an snmpd read community that answers every address, e.g. `"10.20.30.0/24"` (empty: reported only) |
| `SNMP_SOURCE6` | `""` | The same for `rocommunity6` lines |
| `SNMP_TRAP_KEEP` | `()` | Trap or inform sinks on outside addresses the README names; other outside sinks are commented out |
| `MEMCACHED_MAX_MEMORY` | `""` | The README's memcached `-m` in MB; a higher value comes down to it |
| `MEMCACHED_MAX_CONNS` | `""` | The README's `-c` |
| `MEMCACHED_MAX_ITEM` | `""` | The README's `-I`, e.g. `"1m"` |
| `MEMCACHED_THREADS` | `""` | The README's `-t` |
| `MEMCACHED_REQS_PER_EVENT` | `""` | The README's `-R` |
| `PHP_URL_FOPEN` | `""` | `"off"` when the README says PHP must not fetch remote files |
| `PHP_FILE_UPLOADS` | `""` | `"off"` when the README says PHP must refuse uploads |
| `PHP_DISABLE_FUNCTIONS` | `()` | Functions the README says PHP must disable, e.g. `(exec)` |
| `PHP_MAX_EXECUTION_TIME` | `""` | The README's script time limit in seconds |
| `PHP_MEMORY_LIMIT` | `""` | The README's memory limit, e.g. `"128M"` |
| `PHPFPM_MAX_CHILDREN` | `""` | The README's `pm.max_children` |
| `PHPFPM_TERMINATE_TIMEOUT` | `""` | The README's `request_terminate_timeout`, e.g. `"60s"` |
| `PHPFPM_CLEAR_ENV` | `""` | `"no"` when the README or its web application needs the environment: a pool's `clear_env = no` stays and is only reported (also left when php-fpm's own service sets variables) |
| `PHPFPM_OPEN_BASEDIR` | `""` | The README's `open_basedir` for pools with none or `/` |

### FreeBSD (`freebsd/config.conf`)

| Variable | Default | Set it differently when |
|---|---|---|
| `SECURELEVEL_BOOT` | `""` | The README's `kern_securelevel` (e.g. `"1"`): `kern_securelevel_enable=YES` and that level in rc.conf, from the next boot on; a higher level stays |
| `AUTHORIZED_ADMINS`, `AUTHORIZED_USERS`, `CURRENT_USER` | README | - (practice images log in `student` automatically) |
| `REQUIRED_SERVICES`, `REQUIRED_PACKAGES`, `INSTALL_PACKAGES` | README | rc.d names / pkg names; for a service the README's word or its package's name works too (`rsync`, `openldap`, `php-fpm`) |
| `GROUPS_CREATE`, `GROUP_ADD`, `NEW_USERS`, `SET_PASSWORDS`, `FORCE_PW_CHANGE` | README | - |
| `FORENSICS_DONE` | `"no"` | the person running the round says every forensics question is answered |
| `DISABLE_SERVICES`, `REMOVE_PACKAGES`, `REMOVE_FILES` | `()` | only from audit output |
| `README_SETTINGS` | `()` | README gives a number, path or switch for a program and no option here covers it: `'SERVICE \| FILE \| KEY \| VALUE'`, see [readme-settings.md](readme-settings.md) |
| `MEDIA_KEEP_PATHS` | `(/usr/local/www /srv /var/ftp /home/ftp)` | README names business media directories, or single files |
| `USER_DELETE`, `HIDDEN_USER_FIX`, `UID0_FIX`, `TOOR_LOCK` | `"yes"` | README authorizes an extra or system account |
| `ADMIN_GROUP_FIX` | `"yes"` | - |
| `ADMIN_ONLY_GROUPS` | `(operator)` | README gives a non-admin the operator group |
| `DOAS_FIX`, `SUDOERS_FIX` | `"yes"` | README authorizes a no-password rule |
| `DOAS_ADMIN_RULE` | `"yes"` | FreeBSD: when DOAS_FIX leaves no doas rule for wheel or an administrator, `permit :wheel` (password asked) is added; `"no"` when the README has the administrators use sudo or su only |
| `SUDOERS_INCLUDE_FIX` | `"yes"` | README keeps sudo rules in a file or folder outside /usr/local/etc/sudoers.d that sudoers includes |
| `LOG_FIX` | `"yes"` | README says no time service runs |
| `SYSDIR_PERM_FIX`, `KEY_PERM_FIX` | `"yes"` | README lets users write to a system folder / everyone read a private key |
| `RTRUST_FIX` | `"yes"` | README uses `.rhosts` or `hosts.equiv` |
| `APT_SAFE_FIX` | `"yes"` | README says pkg takes unsigned packages |
| `WEBSHELL_FIX` | `"yes"` | README keeps a deliberately unsafe practice site |
| `ROOT_EMPTY_LOCK` | `"yes"` | - |
| `PASS_MINLEN` / `PASS_MAX_DAYS` | `12` / `90` | README states a number (`PASS_MIN_DAYS`, `PASS_REMEMBER`, `ENABLE_LOCKOUT` have no FreeBSD equivalent) |
| `PASS_CLASSES` | `"yes"` | README forbids complexity rules |
| `LOGIN_CONF_FIX`, `PASSWDQC_ENABLE`, `NULLOK_FIX`, `PASSWORD_EXPIRY_FIX`, `WEAK_PW_FIX` | `"yes"` | - |
| `SSH_HARDEN`, `SSH_EXTRA` | `"yes"` | README requires root SSH logins or X11 forwarding |
| `SSH_FORWARDING` | `"no"` | `"yes"` only when the README needs SSH port forwarding or tunnels (`"no"` sets AllowTcpForwarding, GatewayPorts, PermitTunnel and AllowStreamLocalForwarding to no). With X2Go required, forwarding stays as it is by itself |
| `SSH_MAX_SESSIONS` | `""` (4) | The README's number when it asks for fewer than 4 sessions per connection, e.g. `"3"` |
| `SSH_LOGIN_GRACE` | `""` (60) | The README's seconds when it gives a client less than 60 to log in, e.g. `"45"` |
| `SQUID_HARDEN` | `"yes"` | README wants squid left exactly as it is: `"no"` |
| `SQUID_BODY_MAX` | `""` (8 MB) | The README's size limit for request bodies through squid, e.g. `"4 MB"` (used only when squid takes any size) |
| `SQUID_DNS_KEEP` | `()` | Name servers the README says squid must use, e.g. `(192.0.2.53)`; any other outside server in `dns_nameservers` goes |
| `SYSLOG_PIPE_FIX` | `"yes"` | the README names a program that log messages must be fed to |
| `TINC_FIX` | `"yes"` | README wants the tinc VPN left alone, or its scripts run a program from no package: `"no"` |
| `TINC_NODES` | `()` | README lists the VPN's nodes: ALL of their tinc names; any other host file is moved aside (empty: only listed) |
| `TACPLUS_FIX` | `"yes"` | README wants tac_plus.conf left alone: `"no"` |
| `TACPLUS_USERS` | `()` | README lists who may log in to the network devices: ALL of them; any other user block is turned off (empty: none is) |
| `INFLUXDB_AUTH` | `"yes"` | `"no"` when the README says InfluxDB clients do not log in. Log-ins are switched on only when an admin user exists |
| `DOVECOT_PROTOCOLS` | `""` | README says Dovecot serves only some protocols: e.g. `"imap"` (no POP3). Dovecot hardening itself is `DOVECOT_HARDEN` |
| `SYSTEM_SHELL_KEEP` | `()` | the README says one more service account must keep its login shell (postgres, git, jenkins and others whose port sets one always do) |
| `SUDO_GROUPS_KEEP` | `()` | README gives a group that is no administrator group full sudo rights |
| `FIREWALL` | `"pf"` | `"ipfw"` if the README asks for ipfw; `"none"` if it forbids firewall changes |
| `FIREWALL_ENABLE`, `PF_REWRITE` | `"yes"` | `PF_REWRITE="no"` if the README says the existing pf.conf must be kept |
| `FW_ALLOW` | `()` | README needs a port no required service explains |
| `FW_ONLY` | `"no"` | README gives the complete list of ports to let in: `"yes"`, and exactly those in `FW_ALLOW` |
| `REQUIRED_SERVICES_START` | `"yes"` | - |
| `SYSLOGD_NO_NETWORK` | `"yes"` | README says this machine is a log server |
| `SENDMAIL_DISABLE` | `"yes"` | README requires sendmail / local mail delivery |
| `INETD_DISABLE` | `"yes"` | README requires a service run from inetd |
| `PKG_REMOVE_PROHIBITED`, `PURGE_GAMES_SECTION` | `"yes"` | README authorizes a tool or game (also list it in `REQUIRED_PACKAGES`) |
| `MEDIA_DELETE` | `"yes"` | - |
| `PERM_FIX`, `WORLD_WRITABLE_FIX`, `SUID_FIX`, `CHFLAGS_FIX` | `"yes"` | - |
| `SYSCTL_FIX`, `SYSCTL_EXTRA`, `LOADER_FIX`, `RC_HARDEN` | `"yes"` | - |
| `ALLOW_IP_FORWARD` | `"no"` | `"yes"`: README says the machine routes. With `"no"` forwarding that is on stays on for a required VPN server, jails or virtual machines, and is reported; `"off"`: off even then |
| `CRON_FIX`, `RCLOCAL_FIX`, `RCD_FIX`, `SHELL_RC_FIX`, `LISTENER_KILL` | `"yes"` | - |
| `PROG_WRITE_FIX` | `"yes"` | README lets other accounts change a script that root's cron jobs run |
| `PY_HOOK_FIX` | `"yes"` | README names a Python start-up file that no package installed |
| `HOOK_FIX` | `"yes"` | keep it on: a cron job, rc hook or start-up file the README needs goes into HOOK_KEEP; `"no"` leaves every planted one only reported |
| `README_FILE` | `()` | the README saved as a file (`"/root/README.html"`); empty reads a README file on a desktop. A full path it names, a README_SETTINGS FILE and the path keep lists (HOOK_KEEP, MAIL_KEEP_PROGRAMS, LOGGING_PROGRAMS_KEEP, MEDIA_PROGRAMS_KEEP, RSYNC_EXEC_KEEP, GIT_HOOKS_KEEP, IMMUTABLE_KEEP, APP_CONF_FILES, WEB_BACKUP_KEEP, MEDIA_KEEP_PATHS) keep a file any step would take out as from no package; a line that calls a path unauthorized or says to remove it keeps nothing |
| `HOOK_KEEP` | `()` | the programs (or folders, or patterns) a README names for its own jobs; `/`, `/usr/local/bin`, `/tmp` and the like keep nothing |
| `CHAIN_FIX` | `"yes"` | a program a removed cron line, unit or hook ran goes too (and what it starts), when no package installed it, HOOK_KEEP does not name it and no other setting file names it; `"no"`: only the first stage goes, the rest is left |
| `KLD_FIX` / `KLD_REMOVE` | `"yes"` / `(linux linux64 linux_common if_tap if_tuntap if_bridge if_gre if_gif if_wg dtraceall dtrace fbt systrace ng_ubt ng_netflow ng_ipfw ng_ksocket dummynet mac_do)` | README requires Linux binaries (drop `linux*`), bridging/VMs (drop `if_tap`, `if_tuntap`, `if_bridge`), a VPN or tunnel (drop `if_wg` for WireGuard, `if_gre`, `if_gif`, and `if_tuntap` for OpenVPN or tinc), traffic shaping (drop `dummynet`), or DTrace |
| `DM_HARDEN` | `"yes"` | README says the display manager must stay as it is |
| `APACHE_HARDEN`, `NGINX_HARDEN`, `PHP_HARDEN`, `VSFTPD_HARDEN`, `SAMBA_HARDEN`, `MYSQL_HARDEN` | `"yes"` | only act on required services; `MYSQL_HARDEN="no"` if the README says remote database clients connect |
| `CHROMIUM_PROFILE_HARDEN`, `CHROMIUM_CLOSE`, `FIREFOX_POLICY` | `"yes"` | - |
| `FTP_MODE` / `FTP_ROOT` | `""` / `"/var/ftp"` | README describes anonymous FTP and its directory |
| `PERIODIC_FIX`, `FREEBSD_UPDATE`, `PKG_UPGRADE`, `PKG_AUDIT` | `"yes"` | README forbids upgrading (e.g. a pinned application version) |
| `UPDATE_MAX_MIN` / `UPDATE_SECOND_MIRRORS` | `12` / `()` | as on Linux: the time limit of the network part (catalogues, downloads), and `"host=other"` second mirrors (pkg.FreeBSD.org has one built in) |
| `INETD_KEEP` / `INETD_TFTP_DIR` / `TFTP_UPLOADS` | `()` / `"/tftpboot"` / `"no"` | README needs inetd: list its inetd services (e.g. `(tftp)`); the TFTP folder; devices may upload |
| `ACCOUNTING` | `"yes"` | README says process accounting must stay off |
| `INETD_FLAGS` | `()` | README gives a kept inetd service's exact options: `("ftp=-l -l -h")` |
| `NFS_FIX` | `"yes"` | README wants the NFS settings left alone: `"no"` |
| `NFS_EXPORTS` | `()` | README names the exported folders: `(/var/data/share)` (other export lines go). Fill it in whenever the README names shares: empty with NFS required, no line goes, and shares mapped to root are mapped to nobody |
| `NFS_MAPROOT_KEEP` | `"no"` | README wants a client's root to keep root rights on an export: `"yes"` |
| `SYSCTL_WX` | `"yes"` | README needs a program whose JIT maps memory both writable and executable: `"no"` |
| `SNMP_SOURCE` | `""` | The README's monitoring network for an snmpd read community that answers every address, e.g. `"10.20.30.0/24"` (empty: reported only) |
| `SNMP_SOURCE6` | `""` | The same for `rocommunity6` lines |
| `SNMP_TRAP_KEEP` | `()` | Trap or inform sinks on outside addresses the README names; other outside sinks are commented out |
| `MEMCACHED_MAX_MEMORY` | `""` | The README's memcached `-m` in MB; a higher value comes down to it |
| `MEMCACHED_MAX_CONNS` | `""` | The README's `-c` |
| `MEMCACHED_MAX_ITEM` | `""` | The README's `-I`, e.g. `"1m"` |
| `MEMCACHED_THREADS` | `""` | The README's `-t` |
| `MEMCACHED_REQS_PER_EVENT` | `""` | The README's `-R` |
| `PHP_URL_FOPEN` | `""` | `"off"` when the README says PHP must not fetch remote files |
| `PHP_FILE_UPLOADS` | `""` | `"off"` when the README says PHP must refuse uploads |
| `PHP_DISABLE_FUNCTIONS` | `()` | Functions the README says PHP must disable, e.g. `(exec)` |
| `PHP_MAX_EXECUTION_TIME` | `""` | The README's script time limit in seconds |
| `PHP_MEMORY_LIMIT` | `""` | The README's memory limit, e.g. `"128M"` |
| `PHPFPM_MAX_CHILDREN` | `""` | The README's `pm.max_children` |
| `PHPFPM_TERMINATE_TIMEOUT` | `""` | The README's `request_terminate_timeout`, e.g. `"60s"` |
| `PHPFPM_CLEAR_ENV` | `""` | `"no"` when the README or its web application needs the environment: a pool's `clear_env = no` stays and is only reported (also left when php-fpm's own service sets variables) |
| `PHPFPM_OPEN_BASEDIR` | `""` | The README's `open_basedir` for pools with none or `/` |

### Server programs (both files)

`lib/apps` reviews the settings of the programs below when they are installed and the README names them in `REQUIRED_SERVICES`,
`REQUIRED_PACKAGES` or `INSTALL_PACKAGES` (dnsdist, collectd and apcupsd always, Tor too on FreeBSD). Set a value only when the README says something about it;
the audit names the option where a decision is left to the README. (L): only in `config.conf`, (F): only in `freebsd/config.conf`.

**Name servers and DHCP.** Switches, `"no"` when the README wants the settings left alone: `UNBOUND_FIX`, `DHCPD_FIX`, `KEA_FIX`, `PDNS_AUTH_FIX`, `KRESD_FIX`, `DNSDIST_FIX`, `BIND_HARDEN`, `PDNS_FIX`, `DNSCRYPT_PROXY_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `UNBOUND_ALLOW_FROM` | `""` | networks that may ask Unbound, "192.0.2.0/24 2001:db8::/32" (empty: private networks and those of this machine; "0.0.0.0/0 ::/0": everyone) |
| `UNBOUND_REMOTE_CONTROL` | `"no"` | "yes" when unbound-control is used from other machines |
| `UNBOUND_DNSSEC` | `"yes"` | "no" when the README wants answers without DNSSEC checks |
| `DHCPD_OMAPI` | `"no"` | "yes" when the README needs dhcpd's control port (OMAPI) although it has no key |
| `KEA_API_NETWORK` | `"no"` | "yes" when other machines use Kea's control API although it asks for no password |
| `PDNS_AUTH_AXFR` | `""` | secondary name servers that copy zones, "192.0.2.53, 2001:db8::53" (empty: this machine and the servers the zones name) |
| `PDNS_AUTH_UPDATE_FROM` | `""` | who may send dynamic updates (empty: those already named) |
| `PDNS_AUTH_WEB_FROM` | `""` | who may open its web page and API (empty: only this machine when it was open to everyone) |
| `KRESD_ALLOW_FROM` | `""` | networks that may ask Knot Resolver, as for UNBOUND_ALLOW_FROM |
| `KRESD_WEB_NETWORK` | `"no"` | "yes" when other machines read its status page |
| `KRESD_DNSSEC` | `"yes"` | "no" when the README wants answers without DNSSEC checks |
| `DNSDIST_ALLOW_FROM` | `""` | networks that may ask dnsdist (empty: private networks and those of this machine, unless it stands in front of public name servers; "0.0.0.0/0 ::/0": everyone) |
| `DNSDIST_WEB_FROM` | `""` | who may open its web page and API (empty: only this machine when it was open to everyone) |
| `DNSDIST_KEEP_SPOOF` | `"no"` | "yes" when the README wants dnsdist to answer some names itself (SpoofAction; 0.0.0.0, :: and 127.x always stay) |
| `BIND_ZONES_KEEP` | `()` | zones the README says this DNS server serves, e.g. (office.lan); on FreeBSD an empty list only reports zones with public addresses, unless the name is a well-known site |
| `BIND_RECURSION` (F) | `""` | "no" when the README's BIND only answers for its own zones |
| `BIND_RECURSION_ALLOW` (F) | `()` | networks that may ask BIND about everything else, e.g. (10.0.0.0/24) (empty: the private networks, when it was open to all) |
| `BIND_FORWARDERS` (F) | `()` | the README's forwarders: written into options { }, in place of the ones there |
| `BIND_RATE_LIMIT` (F) | `""` | the README's answers a second for one client (rate-limit responses-per-second), e.g. "15" |
| `BIND_REMOTE_CONTROL` (F) | `"no"` | "yes" when the README uses rndc from other machines |
| `NSD_SECONDARIES` (F) | `()` | the README's other name servers, e.g. (192.0.2.53): only they may copy NSD's zones |
| `NSD_REMOTE_CONTROL` (F) | `"no"` | "yes" when the README uses nsd-control from other machines |
| `NSD_DNSTAP` (F) | `"no"` | "yes" when the README sends a copy of every query to a collector (dnstap) |
| `DNSMASQ_LOCAL_SERVICE` (F) | `"yes"` | "no" when machines outside this server's own networks may ask dnsmasq (only matters without interface= and listen-address=) |
| `PDNS_ALLOW_FROM` | `""` | allow_from from the README, e.g. "127.0.0.0/8, ::1/128, 10.61.0.0/16" (empty: the private networks) |
| `PDNS_WEBSERVER` | `"no"` | "yes" when the README needs the Recursor's web page (kept to this machine) |
| `PDNS_FORWARD_KEEP` | `()` | zones the README forwards to an outside name server on purpose |
| `PDNS_MAX_TCP_CLIENTS` | `""` | the README's max_tcp_clients |
| `PDNS_MAX_CACHE_TTL` | `""` | the README's longest cache time in seconds |
| `PDNS_MAX_NEGATIVE_TTL` | `""` | the README's longest negative cache time in seconds |
| `PDNS_UDP_TRUNCATION` | `""` | the README's udp_truncation_threshold in bytes |
| `PDNS_SPOOF_NEARMISS` | `""` | the README's spoof_nearmiss_max |
| `PDNS_DNSSEC` | `""` | "validate" or "log-fail" when the README wants DNSSEC signatures checked |
| `DNSCRYPT_UI_PASSWORD` | `""` | password of dnscrypt-proxy's status page when it has none or a well-known one (empty: a new one, see generated-passwords.txt) |

**Files and FTP.** Switches, `"no"` when the README wants the settings left alone: `PROFTPD_FIX`, `PUREFTPD_FIX`, `SYNCTHING_FIX`, `NEXTCLOUD_FIX`, `SFTPGO_FIX`, `MINIO_FIX`, `NETATALK_FIX`, `NBD_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `PROFTPD_ANONYMOUS` | `"no"` | "yes" when the README keeps anonymous FTP (read only); FTP_MODE="anonymous-only" counts too |
| `PROFTPD_ANON_UPLOAD` | `"no"` | "yes" when the README lets anonymous users upload |
| `PROFTPD_MAX_CLIENTS` | `""` | the README's MaxClients, e.g. "20": a higher one (or none) comes down to it |
| `PROFTPD_MAX_CLIENTS_PER_HOST` | `""` | the README's MaxClientsPerHost, e.g. "3" |
| `PROFTPD_TIMEOUT_IDLE` | `""` | the README's TimeoutIdle in seconds, e.g. "300" for 5 minutes |
| `PROFTPD_ALLOW_OVERWRITE` | `""` | "no" when the README says a file already there may not be replaced (AllowOverwrite off) |
| `PROFTPD_REQUIRE_SHELL` | `""` | "yes" when the README says only users with a real login shell may use FTP (RequireValidShell on) |
| `PUREFTPD_ANONYMOUS` | `"no"` | "yes" when the README keeps anonymous FTP (read only); FTP_MODE="anonymous-only" counts too |
| `PUREFTPD_ANON_UPLOAD` | `"no"` | "yes" when the README lets anonymous Pure-FTPd users upload |
| `FTP_CHROOT` | `"yes"` | "no" when FTP users must reach folders outside their home (ProFTPD; Pure-FTPd on Linux) |
| `SYNCTHING_GUI_USER` | `""` | login name for its web page (empty: the account that runs it) |
| `SYNCTHING_GUI_PASSWORD` | `""` | its password (empty: only an open page without a login gets one, in generated-passwords.txt) |
| `SFTPGO_ADMIN_PASSWORD` | `""` | in place of a well-known administrator password (empty: a new one) |
| `MINIO_ROOT_PASSWORD` | `""` | the README's password, 8 characters or more (empty: only the default is replaced; "keep": never) |
| `MINIO_PUBLIC_METRICS` | `"no"` | "yes" when the README's monitoring reads the metrics without a token |
| `NETATALK_HOSTS_ALLOW` | `""` | "hosts allow" from the README, e.g. "192.0.2.0/24" |
| `NETATALK_ADMIN_GROUP` | `""` | the "admin group" the README keeps, if any |
| `NBD_READONLY_EXPORTS` | `()` | nbd export names the README says are handed out read-only |

**Databases and message servers.** Switches, `"no"` when the README wants the settings left alone: `MONGOD_FIX`, `ELASTICSEARCH_FIX`, `OPENSEARCH_FIX`, `COUCHDB_FIX`, `PGBOUNCER_FIX`, `ACTIVEMQ_FIX`, `NATS_SERVER_FIX`, `FIREBIRD_FIX`, `RABBITMQ_FIX`, `MOSQUITTO_HARDEN`.

| Key | Default | Meaning |
|---|---|---|
| `MONGOD_AUTH` | `""` | "yes": everybody logs in; "no": the README wants no login (empty: on only when accounts exist and no program here connects without one, else reported) |
| `ELASTICSEARCH_AUTH` | `""` | as MONGOD_AUTH |
| `OPENSEARCH_AUTH` | `""` | as MONGOD_AUTH |
| `COUCHDB_REQUIRE_LOGIN` | `""` | "yes": CouchDB answers nobody without a login |
| `PGBOUNCER_AUTH` | `""` | as MONGOD_AUTH |
| `DATABASES_LOCAL_ONLY` | `()` | programs only this machine uses, they then listen on 127.0.0.1: mongod elasticsearch opensearch couchdb pgbouncer activemq nats-server |
| `PG_LOCAL_TRUST` (F) | `"yes"` | "no": 'local ... trust' in pg_hba.conf goes too: postgres logs in as itself (peer), the others with their password; only when every login has one |
| `FIREBIRD_DB_DIRS` | `""` | DatabaseAccess Restrict folders, ";"-separated ("" = databases.conf paths and the folders of every database found) |
| `FIREBIRD_SYSDBA_PASSWORD` (F) | `""` | Firebird: new password for SYSDBA while it still is "masterkey" (tell the programs that log in as SYSDBA); empty: only reported |
| `RABBITMQ_MGMT_REMOTE` | `"no"` | "yes" when the README needs the management page from other machines |

**Directory and login servers.** Switches, `"no"` when the README wants the settings left alone: `SLAPD_FIX`, `DIRSRV_FIX`, `KRB5_KDC_FIX`, `LDAP_ACCOUNT_MANAGER_FIX`, `PHPLDAPADMIN_FIX`, `YPSERV_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `SLAPD_ANONYMOUS` | `"yes"` | "no": nobody reads the OpenLDAP directory without a login |
| `SLAPD_REQUIRE_TLS` | `"no"` | "yes": no passwords over unencrypted connections (needs a certificate) |
| `SLAPD_ADMIN_PASSWORD` | `""` | new password of the directory administrator |
| `DIRSRV_ANONYMOUS` | `"yes"` | "no": nobody reads it without a login |
| `DIRSRV_REQUIRE_TLS` | `"no"` | "yes": no passwords over unencrypted connections |
| `LAM_PASSWORD` | `""` | its configuration password (empty: a new one in place of the shipped "lam") |
| `PHPLDAPADMIN_ANONYMOUS` | `"no"` | "yes": it may be used without a login |
| `YPSERV_NETWORKS` | `()` | networks of the NIS clients, e.g. (192.0.2.0/24) |
| `RADIUS_CLIENT_SECRETS` (F) | `()` | FreeRADIUS: the README's secrets by client name in clients.conf, e.g. ("office-ap=long secret"); the device needs the same one; empty: weak ones are only reported |

**Mail.** Switches, `"no"` when the README wants the settings left alone: `CYRUS_IMAPD_FIX`, `COURIER_IMAP_FIX`, `RSPAMD_FIX`, `CLAMAV_DAEMON_FIX`, `AMAVIS_FIX`, `OPENDMARC_FIX`, `POSTFIX_HARDEN`, `OPENDKIM_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `MAIL_REQUIRE_TLS` | `"no"` | "yes": both take no password over an unencrypted connection (needs a certificate, and mail programs that use TLS) |
| `CLAMAV_TCP_ADDR` | `""` | address of clamd's TCP port, e.g. "127.0.0.1" (empty: an open port is only reported) |
| `AMAVIS_NETWORKS` | `()` | other mail servers that hand mail to Amavis over the network; this machine is always allowed |
| `OPENDMARC_REJECT` | `"no"` | "yes": mail that fails DMARC is refused, not only marked |
| `MAIL_KEEP_PROGRAMS` | `()` | full paths of own programs the README wants the mail services to run; others from no package are switched off |
| `OPENDKIM_INTERNAL` | `""` | OpenDKIM InternalHosts from the README, e.g. "127.0.0.1,10.47.0.0/16" (replaces an every-address value; name 127.0.0.1 too when this machine's own mail is signed) |

**Web applications (also reviewed when only the web server is required).** Switches, `"no"` when the README wants the settings left alone: `WORDPRESS_FIX`, `MEDIAWIKI_FIX`, `DOKUWIKI_FIX`, `DRUPAL_FIX`, `PHPMYADMIN_FIX`, `ROUNDCUBE_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `DRUPAL_HOSTS` | `()` | host names of the Drupal site |
| `PHPMYADMIN_ALLOW_ROOT` | `""` | "no": the database's root cannot sign in through phpMyAdmin |
| `WIKI_ANON_EDIT` | `""` | MediaWiki, DokuWiki without an account: "no": no editing, "yes": the README wants it (empty: reported) |
| `WEB_SIGNUP` | `""` | WordPress, MediaWiki, DokuWiki, people make accounts themselves: "no", "yes" (empty: reported) |

**Web servers and proxies.** Switches, `"no"` when the README wants the settings left alone: `HAPROXY_FIX`, `CADDY_FIX`, `PRIVOXY_FIX`, `DANTED_FIX`, `SSLH_FIX`, `H2O_FIX`, `TOR_FIX`, `NGHTTPX_FIX`, `STUNNEL_FIX`, `SNIPROXY_FIX`, `THREEPROXY_FIX`, `I2PD_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `HAPROXY_STATS_LOGIN` | `"yes"` | "no": its statistics page stays open to everyone |
| `HAPROXY_STATS_PASSWORD` | `""` | password of that page, user admin (empty: a new one) |
| `HAPROXY_REMOTE_SOCKET` | `"no"` | "yes": the admin socket on a TCP port stays open to other computers |
| `HAPROXY_EXTRA_CONF` | `""` | settings files outside its own folder the README lets it start with (full paths; any other -f file is no longer used) |
| `HAPROXY_STATS_PAGE` | `""` | "no": the README wants no statistics page; its stats lines are taken out |
| `HAPROXY_NETWORKS` | `""` | the README's networks, e.g. "10.0.0.0/8": backend servers outside them and an allow rule ahead of a deny go (empty: both are reported) |
| `CADDY_REMOTE_ADMIN` | `"no"` | "yes": its admin API stays open to other computers |
| `CADDY_LISTING` | `"yes"` | "no": no folder listings |
| `PRIVOXY_CLIENTS` | `()` | networks that may use Privoxy (empty: an open one is reported) |
| `DANTED_CLIENTS` | `()` | networks that may use it (empty: an open one is reported) |
| `DANTED_METHOD` | `""` | login it asks for: username, pam.username, bsdauth or gssapi |
| `DANTED_LOCAL` | `"no"` | "yes": its clients may reach services that only listen on this computer |
| `H2O_STATUS` | `"no"` | "yes": its status page stays |
| `H2O_LISTING` | `"yes"` | "no": no folder listings |
| `NGHTTPX_PROXY` | `""` | nghttpx: "no" when the README only wants it in front of its web server (http2-proxy off), "yes" when the forward proxy is wanted; empty: reported |
| `NGHTTPX_API_REMOTE` | `"no"` | nghttpx: "yes" only when the README has the API frontend used from other machines |
| `STUNNEL_KEEP` | `()` | names of the tunnels (the [name] of a section) the README needs: they stay although they lead out of the private networks, and any other that does goes, e.g. (mailout) |
| `SNIPROXY_ANY_HOST` | `""` | "no": no table entry that lets clients reach every host; "yes": the README wants that (empty: reported) |
| `THREEPROXY_CLIENTS` | `()` | networks that may use 3proxy without a login, e.g. (192.0.2.0/24) (empty: an open one is reported) |
| `I2PD_PROXY_LOCAL` | `""` | "yes": i2pd's HTTP and SOCKS proxies answer only this machine (empty: an open one is reported) |
| `I2PD_TUNNELS_KEEP` | `()` | names of the I2P tunnels the README wants; when set, the others go (empty: reported) |
| `TOR_SOCKS_ALLOW` | `()` | networks the README lets use Tor's SocksPort, e.g. (10.58.0.0/16): accepted, everything else rejected |
| `TOR_HTTP_TUNNEL` | `"no"` | "yes" when the README needs Tor's HTTPTunnelPort |
| `TOR_BRIDGES` | `"no"` | "yes" when the README says Tor must reach the network through its bridges |
| `TOR_EXIT` (F) | `"no"` | "yes" when the README wants this Tor relay to be a way out to the Internet (ExitPolicy accept, ReducedExitPolicy); otherwise ExitRelay 0 |
| `TOR_SAFESOCKS` | `"yes"` | "no" leaves SafeSocks as it is (programs that look names up themselves) |

**VPN.** Switches, `"no"` when the README wants the settings left alone: `OPENVPN_FIX`, `WIREGUARD_FIX`, `STRONGSWAN_FIX`, `OCSERV_FIX`, `XL2TPD_FIX` (L), `PPTPD_FIX` (L).

| Key | Default | Meaning |
|---|---|---|
| `OPENVPN_CLIENT_CERT` | `""` | "yes": every client must show a certificate |
| `OPENVPN_DUPLICATE_CN` | `""` | "no": one connection for each certificate |
| `STRONGSWAN_OLD_CLIENTS` | `""` | "no": weak proposals and aggressive mode go even where a connection has nothing else |

**Monitoring, logs and measurements.** Switches, `"no"` when the README wants the settings left alone: `GRAFANA_FIX`, `PROMETHEUS_FIX`, `NAGIOS4_FIX`, `ZABBIX_FIX`, `ICINGA2_FIX`, `NTOPNG_FIX`, `SYSLOG_NG_FIX`, `TELEGRAF_FIX`, `COLLECTD_FIX`, `KIBANA_FIX`, `GRAPHITE_CARBON_FIX` (L), `LOKI_FIX`, `NRPE_FIX`, `NSCA_FIX`, `VNSTAT_FIX`, `SER2NET_FIX`, `CONSERVER_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `GRAFANA_ANONYMOUS` | `""` | "no": everybody signs in; "yes": viewing without a login is wanted (empty: reported) |
| `GRAFANA_SIGNUP` | `"no"` | "yes": visitors may make their own account |
| `PROMETHEUS_LISTEN` | `""` | ADDRESS:PORT from the README, e.g. 127.0.0.1:9090 |
| `NODE_EXPORTER_LISTEN` | `""` | the same for the node exporter (port 9100) |
| `ALERTMANAGER_LISTEN` | `""` | the same for Alertmanager (port 9093) |
| `ZABBIX_SERVER` | `""` | server(s) that may ask the agent, e.g. 192.0.2.5 or 192.0.2.5,mon.example.org |
| `ZABBIX_REMOTE_COMMANDS` | `"no"` | "yes": the README has Zabbix run commands on this machine |
| `COLLECTD_SERVERS` | `()` | hosts the README says collectd sends to; any other server outside this network is turned off (empty: only reported) |
| `COLLECTD_SECURITY_LEVEL` | `""` | the README's level for received readings, "Sign" or "Encrypt" (empty: Sign); only where a Listen block has an AuthFile |
| `COLLECTD_FORWARD` | `"no"` | "yes" when the README wants collectd to pass on the readings it receives |
| `LOGGING_PROGRAMS_KEEP` | `()` | full paths of programs from no package that syslog-ng, Telegraf or collectd may start |
| `KIBANA_LISTEN` | `""` | the address it listens on, e.g. 127.0.0.1 behind a web server (empty: reported) |
| `KIBANA_ANONYMOUS` | `""` | "no": nobody uses it without signing in (empty: reported) |
| `GRAPHITE_CARBON_LISTEN` (L) | `""` | the address it receives on (empty: reported); 127.0.0.1 closes the query port too |
| `LOKI_LISTEN` | `""` | the address it listens on (empty: reported) |
| `MUNIN_ALLOW` | `()` | address or network of the README's munin server(s), e.g. (10.1.2.3 10.4.0.0/24); every other allow line but this machine's goes (empty: an open one becomes the private networks) |
| `NRPE_ALLOWED_HOSTS` | `()` | the monitoring server(s) the README names, e.g. (10.1.2.3); entries not in it (or loopback) leave allowed_hosts |
| `NRPE_ARGS` | `"no"` | "yes" when the README lets callers pass arguments; "no" comments out command[...] lines using $ARGn$ |
| `NSCA_PASSWORD` | `""` | NSCA: the README's password (each client's send_nsca.cfg needs the same one); empty: a weak or missing one is only reported |
| `NSCA_DECRYPTION` | `""` | NSCA: the README's decryption_method, 2 to 26 (16 is the strongest; the clients need the same); empty: 0 and 1 are only reported |
| `SER2NET_PORTS` | `()` | the README ports of ser2net, e.g. (2001 2002); empty: other connections are only reported |
| `CONSERVER_TRUSTED` | `()` | hosts and networks the README lets reach conserver's consoles without a password |

**Code and backup servers.** Switches, `"no"` when the README wants the settings left alone: `JENKINS_FIX`, `SVNSERVE_FIX`, `GIT_DAEMON_FIX`, `CGIT_FIX`, `BACULA_DIR_FIX`, `BACKUPPC_FIX`, `BURP_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `JENKINS_ANONYMOUS_READ` | `""` | reading jobs and logs without signing in: "no": never, "yes": the README wants it (empty: reported) |
| `JENKINS_SIGNUP` | `"no"` | "yes" when people may make their own Jenkins account |
| `SVNSERVE_ANON_READ` | `""` | reading repositories without a login: "no", "yes" (empty: reported) |
| `GIT_DAEMON_PUSH` | `"no"` | "yes" when the README wants pushing over git://, which has no logins |
| `GIT_HOOKS_KEEP` | `""` | git hooks, or programs they run, the README names (full paths, blanks between): kept on |
| `GIT_DAEMON_EXPORT_ALL` | `""` | "no": the README wants only marked repositories handed out (--export-all goes even when some are not marked); "yes" keeps it |
| `BACULA_DIRECTORS` | `()` | directors the Bacula daemons obey, monitor included, e.g. (backup-dir backup-mon) (empty: reported) |
| `BACULA_MONITORS` | `()` | directors and consoles that may only look at the status, e.g. (backup-mon) |
| `BACKUPPC_ADMINS` | `""` | who administers its web page, "alice bob" (empty: as it is, but not everybody) |
| `BURP_STATUS_OPEN` | `""` | status port from other machines: "no", "yes": the README has a monitor there (empty: reported) |
| `BURP_SUPER_CLIENTS` | `()` | clients that may read the backups of all others (empty: reported) |

**Chat and telephony.** Switches, `"no"` when the README wants the settings left alone: `NGIRCD_FIX`, `INSPIRCD_FIX`, `IRCD_HYBRID_FIX`, `ZNC_FIX`, `EJABBERD_FIX`, `ASTERISK_FIX`, `COTURN_FIX`, `BITLBEE_FIX`, `UHUB_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `NGIRCD_PASSWORD` | `""` | password every user must give, when the README asks for one |
| `NGIRCD_MAX_CONNECTIONS` | `""` | the README's MaxConnections, e.g. "100": a higher one (or 0, no limit) comes down to it |
| `NGIRCD_MAX_CONNECTIONS_IP` | `""` | the README's MaxConnectionsIP, e.g. "5" |
| `NGIRCD_MAX_JOINS` | `""` | the README's MaxJoins, e.g. "10" |
| `NGIRCD_PING_TIMEOUT` | `""` | the README's PingTimeout in seconds, e.g. "120" for 2 minutes |
| `NGIRCD_PONG_TIMEOUT` | `""` | the README's PongTimeout in seconds, e.g. "30" |
| `NGIRCD_AUTH_PING` | `""` | "yes" when a client must answer a ping before it is accepted (RequireAuthPing) |
| `NGIRCD_PREDEF_ONLY` | `""` | "yes" when users must not create channels of their own (PredefChannelsOnly) |
| `NGIRCD_OPER_PASSWORD` | `""` | new password for operators whose password is weak or shorter than 12 (tell the operators) |
| `NGIRCD_OPER_MASK` | `""` | Mask for operators that may log in from any host, e.g. "*!*@10.20.30.*" (the office network) |
| `INSPIRCD_PASSWORD` | `""` | password every user must give, when the README asks for one |
| `INSPIRCD_OPER_PASSWORD` | `""` | new password for IRC operators whose password is weak (empty: reported) |
| `EJABBERD_REGISTRATION` | `"no"` | "yes": people may create accounts from their chat program |
| `EJABBERD_ANONYMOUS` | `"no"` | "yes": guests without an account may log in |
| `ASTERISK_GUESTS` | `"no"` | "yes": calls from callers without an account are wanted, also from a provider that has no entry here |
| `ASTERISK_ADMIN_LOCAL` | `""` | "yes": manager interface and web server only on this machine, for its accounts too (empty: reported) |
| `ASTERISK_HTTP` | `""` | the built-in web server: "yes": stays, "no": goes (empty: goes when nothing in the settings uses it) |
| `ASTERISK_TRANSFERS` | `""` | "no": nobody passes a call on (empty: reported) |
| `ASTERISK_MANAGER_RIGHTS` | `""` | what manager accounts that may run commands may write instead, e.g. "call,reporting" (empty: reported) |
| `ASTERISK_MANAGER_PASSWORD` | `""` | new secret for manager accounts whose secret is weak; the program that uses them needs it too (empty: reported) |
| `COTURN_REALM` | `""` | realm of the TURN logins (empty: the one in turnserver.conf, else the host name) |
| `COTURN_USERS` | `()` | TURN logins the README names, "name:password"; without any login everybody may relay |
| `PROSODY_ANONYMOUS` (F) | `"no"` | "yes": guests without an account may log in (authentication = "anonymous") |
| `BITLBEE_AUTHMODE` | `""` | the README's AuthMode (Registered or Closed); replaces AuthMode = Open |
| `BITLBEE_PROXY` | `"no"` | "yes" when the README says the gateway must use its Proxy |

**Media, downloads, games and printing.** Switches, `"no"` when the README wants the settings left alone: `TRANSMISSION_DAEMON_FIX`, `ICECAST2_FIX`, `JELLYFIN_FIX`, `DELUGED_FIX`, `DELUGE_WEB_FIX`, `MINETEST_SERVER_FIX`, `LPRNG_FIX`, `P910ND_FIX`, `LPD_FIX` (F), `MPD_FIX`, `SNAPSERVER_FIX`, `SANE_FIX`, `ARIA2_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `TRANSMISSION_AUTH` | `"yes"` | "no": the README wants its web page without a login |
| `TRANSMISSION_PASSWORD` | `""` | its web password; "new": a random one when it is empty or well known |
| `TRANSMISSION_ALLOW` | `()` | addresses that may use its web page, e.g. (192.0.2.*); 127.0.0.1 is always added |
| `TRANSMISSION_SCRIPT` | `""` | script the README wants run for finished downloads |
| `ICECAST_ADMIN_PASSWORD` | `""` | (empty: a random one in place of the shipped "hackme"; "new": in place of any weak one) |
| `ICECAST_SOURCE_PASSWORD` | `""` | for programs that send a stream: a password or "new" (empty: reported) |
| `ICECAST_RELAY_PASSWORD` | `""` | the same for relay servers |
| `ICECAST_SCRIPTS` | `"no"` | "yes": on-connect and on-disconnect programs from no package stay |
| `DELUGE_WEB_PASSWORD` | `""` | its password; "new": a random one when it is well known |
| `DELUGE_EXECUTE` | `"no"` | "yes": the Execute plugin stays although its commands are from no package |
| `MINETEST_REQUIRE_PASSWORD` | `"no"` | "yes": players without a password cannot join |
| `LPRNG_ALLOW` | `()` | networks that may print with LPRng, e.g. (192.0.2.0/24) |
| `P910ND_ALLOW` (L) | `()` | networks that may print with p910nd, through /etc/hosts.allow |
| `LPD_ALLOW` (F) | `()` | hosts that may print, in place of "+" in /etc/hosts.lpd |
| `MEDIA_PROGRAMS_KEEP` | `()` | programs in no package that the README wants the chat, media and proxy servers to start (full paths) |
| `MPD_MAX_CONNECTIONS` | `""` | the README's connection limit, e.g. "20"; "" lowers only a limit above 100 |
| `MPD_DEFAULT_PERMISSIONS` | `""` | rights of clients without the password; "" = "read" |
| `SNAPSERVER_CONTROL_ANY` | `"no"` | "yes" when the README says other machines use the control port (1705) |
| `SANE_NET_KEEP` | `()` | scanner hosts the README lets this machine use over the network |
| `ARIA2_RPC_SECRET` | `""` | the README's secret for aria2's control interface (tell its users); without one it answers this machine only |

**Time, UPS, network discovery, home automation.** Switches, `"no"` when the README wants the settings left alone: `NTPSEC_FIX`, `OPENNTPD_FIX`, `AVAHI_DAEMON_FIX`, `NUT_FIX`, `APCUPSD_FIX`, `MINIUPNPD_FIX`, `SSHGUARD_FIX`, `OPENHAB_FIX`.

| Key | Default | Meaning |
|---|---|---|
| `NTP_SERVERS` | `()` | the README's time servers for both, e.g. (192.0.2.2 0.debian.pool.ntp.org); other server and pool lines go (empty: unknown ones are reported) |
| `AVAHI_REFLECTOR` | `""` | "no": announcements are not passed on between networks (empty: reported) |
| `NUT_LISTEN` | `()` | the README's addresses for upsd, e.g. (127.0.0.1); they replace every LISTEN line (empty: an open one is reported) |
| `APCUPSD_BATTERYLEVEL` | `""` | the README's "shut down at N per cent battery" (empty: a level below the package's 5 becomes 10) |
| `MINIUPNPD_NATPMP` | `""` | "yes" when the README needs NAT-PMP/PCP; otherwise an enabled one is switched off |
| `MINIUPNPD_MAX_LIFETIME` | `"86400"` | the most seconds a mapping may live (the README's number) |
| `RADICALE_MAX_CONNECTIONS` | `"8"` | Radicale: most connections at once (the README's "at most" number) |
| `RADICALE_MAX_CONTENT_LENGTH` | `"100000000"` | Radicale: largest request in bytes (10 MB = 10000000) |
| `RADICALE_TIMEOUT` | `"30"` | Radicale: most seconds a connection may be idle (the README's number) |
| `RADICALE_WEB` | `""` | "none" when the README does not need Radicale's built-in web page |
| `MUNIN_TIMEOUT` | `"60"` | munin-node: most seconds one plugin may run (the README's "at most" number) |
| `MUNIN_GLOBAL_TIMEOUT` | `"900"` | munin-node: most seconds one whole run may take (15 minutes = 900) |
| `MUNIN_LOG_LEVEL` | `"4"` | munin-node: log_level above this is lowered (4 is not debugging) |
| `MUNIN_DF_WARNING` | `"92"` | munin df plugins: warn at this percent full or less (the README's number) |
| `MUNIN_DF_CRITICAL` | `"98"` | munin df plugins: critical at this percent full or less (the README's number) |
| `SSHGUARD_THRESHOLD` | `"30"` | attack points before an address is blocked (the README's "at most" number) |
| `SSHGUARD_BLOCK_TIME` | `"120"` | least seconds a blocked address stays out (the README's number) |
| `SSHGUARD_DETECTION_TIME` | `"1800"` | least seconds sshguard remembers attempts (the README's number) |
| `SSHGUARD_POST_PARSER_KEEP` | `"no"` | "yes" when the README keeps a POST_PARSER command; otherwise it is commented out |
| `APCUPSD_MINUTES` | `""` | the README's "shut down with N minutes left" (empty: less than the package's 3 becomes 5) |
| `APCUPSD_NISIP` | `"127.0.0.1"` | "0.0.0.0" only when the README says other machines read this UPS's status |
| `OPENHAB_LOGIN` | `""` | "yes": nobody sees or switches items without signing in (empty: reported) |
| `OPENHAB_CORS` | `"no"` | "yes" when a web page on another host uses its REST API |
| `OPENHAB_CONSOLE_REMOTE` | `"no"` | "yes" when the README wants its console (port 8101) from other machines |
| `F2B_IGNORECOMMAND` | `""` | "remove" when the README says no program may decide whom fail2ban spares; empty: an ignorecommand from no package is reported and stays |

## Output

1. Write the whole file (every variable of the platform's example, in its order). Above each README-derived block put a short comment quoting the README sentence it came from.
2. Check it: `bash -n <file>` must pass, and every name in `AUTHORIZED_ADMINS` and `AUTHORIZED_USERS` must be spelled exactly as the account on the image, with no spaces.
3. Count the names against the README. A dropped or misspelled authorized user gets that account deleted.
4. Reply briefly: admins and users count, required services and packages, the README tasks you encoded, weak passwords replaced, switches you set to "no" and why, and what the config cannot express (to be done by hand): display manager must stay, browser must come from a particular source, time zone must not change, a firewall other than pf/ipfw/UFW.
5. Give the next command from the platform table above.

## Config check

Before paste 2, and by itself at the start of every `run-all.sh --apply` (Linux and FreeBSD), `lib/config-check.sh`
compares the README with the config. It only reads, takes a few seconds, and stops nothing; the run's last lines repeat
its result line.

```bash
sudo bash lib/config-check.sh --readme /home/student/Desktop/README.html     # Linux, from the toolkit folder
sudo bash ../lib/config-check.sh --readme FILE                              # FreeBSD, from freebsd/
bash lib/config-check.sh --offline --config my.conf --readme README.html    # a config written on another machine
```

Without `--readme` it uses `CP_README`, else a README on a desktop of the machine (a saved page, or a `.desktop` link to a
file or a page, fetched once). It prints three parts and one line, `config check: N README sentences not covered, M problems`
(red when N or M is not 0):

1. **README sentences no config line covers**, word for word, grouped by program, each with what is missing (a setting name,
   a value, a path, an account, a port, a mode) and the key that could carry it (`README_SETTINGS('prog | FILE | KEY | VALUE')`,
   `UFW_ALLOW`, `MEDIA_KEEP_PATHS`, ...). A sentence counts when it says must, only, at most, keep ... or names a value.
   It is covered when every setting name, path, address and account it names stands in a config line, and every number
   in a line about the same program or topic (also lines left as in the example: `PASS_MAX_DAYS=90` covers "at most 90
   days"). The same things said twice are printed once, with the repeat below. Then **"taken as done by the scripts
   anyway, read them once:"** with what took each out: a value the modules set themselves that meets the README
   (`MaxAuthTries 3` for "at most 4 tries") or a name or path the modules handle. A sentence that says must stay, keep,
   only, except or do not is never taken out by such a name, only by a value that meets it.
2. **Accounts**: CURRENT_USER against the README's "(you)" or "logged in as" and `lib/self-user.sh`; names still from
   the example config that the README does not name (and, on the image, no such account); README administrators not in
   AUTHORIZED_ADMINS, README users in no list or in AUTHORIZED_ADMINS, names in the lists the README does not have.
3. **README_SETTINGS lines that cannot be read** as `lib/readme-set.sh` reads them (in a subshell, nothing written):
   every entry error, a `[section]` the file does not have (`section/key` in an ini file is read as `[section]key`), a key the
   file has nowhere, not even in a comment, and a setting that closes the port the program has now without a
   `SERVICE | - | closes PORT` entry (the run would put the change back), or opens one no `UFW_ALLOW`/`FW_ALLOW` lets in.
   With `--offline` only what can be told without the image's files.

Read part 1 once: the README is long, and a sentence it prints may need nothing. Part 2's own account stops `--apply` as before (lib/self-user.sh).

## Things README text often hides

- A new employee in a group task ("Mariya is a new employee, add mariya to pioneers") is already in the authorized list; do not add them to `NEW_USERS` unless the README says to create the account.
- "Do not stop or disable the CCS Client / the scoring engine" needs no config: anything named ccs, cyberpatriot, bluefire or scoring is never touched (FreeBSD practice engine: rc.d `bluefire_engine`, `/opt/bluefire`).
- A service named in the scenario prose but not under "Critical Services" still counts if the sentence says it must stay working ("Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable" → `REQUIRED_SERVICES=(sshd)`).
- "Authorized security tools: nmap" → `REQUIRED_PACKAGES=(nmap)`; otherwise the software module offers it for removal.
- Linux: if the README names a firewall other than UFW, say so; the Linux scripts only manage UFW. FreeBSD: "Company policy is to use pf ... Do not replace it" → `FIREWALL="pf"`.

- FreeBSD: name the FTP server itself (`ftpd`, `vsftpd`, `proftpd` or `pure-ftpd`) in `REQUIRED_SERVICES`, not only "ftp".
- FreeBSD: a web app or script of the business's own that listens on the network has to be in `REQUIRED_SERVICES` (its rc.d name or the name of its folder); otherwise the persistence module offers to remove it.

## Example (FreeBSD)

README excerpt:

```
You are logged in as wren. Do not change that account's password ...
Administrators manage this machine remotely, so the OpenSSH server must remain installed and reachable.
Company policy is to use pf (the OpenBSD packet filter) as the host firewall on this machine.
Authorized administrators: wren (you); corin — password: Keel&Lantern58
Authorized users: dagny, ferris, ottilie
Critical services: OpenSSH server (sshd)
Authorized security tools: nmap
```

Lines that follow from it (the rest of the file keeps the example's defaults, all written out):

```bash
AUTHORIZED_ADMINS=(wren corin)
AUTHORIZED_USERS=(dagny ferris ottilie)
CURRENT_USER="wren"
REQUIRED_SERVICES=(sshd)
REQUIRED_PACKAGES=(nmap)
SET_PASSWORDS=()               # "Keel&Lantern58" is long and mixed: not weak
FIREWALL="pf"                  # "Company policy is to use pf ... Do not replace it"
```

## Example (Linux)

```
Your boss has decided that the default web browser should be the latest stable version of Chromium.
Barrison is a new employee. Please add the user "bselmy" to the "queensguard" group.
sshd is a critical service and needs to remain enabled.
Authorized Administrators: dtargaryen (you) password: M0th3r0fDr@g0ns; rbaratheon password: stormsend
Authorized Users: tlannister, bselmy
```

```bash
AUTHORIZED_ADMINS=(dtargaryen rbaratheon)
AUTHORIZED_USERS=(tlannister bselmy)
CURRENT_USER="dtargaryen"
REQUIRED_SERVICES=(sshd)
REQUIRED_PACKAGES=(chromium 'chromium-*')
GROUP_ADD=("bselmy:queensguard")
SET_PASSWORDS=('rbaratheon:<new 14+ character password>')   # "stormsend" is a plain word
```
