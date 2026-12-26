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
| `GROUPS_CREATE`, `GROUP_ADD`, `NEW_USERS`, `SET_PASSWORDS`, `FORCE_PW_CHANGE` | README | - |
| `FORENSICS_DONE` | `"no"` | the person running the round says every forensics question is answered |
| `MEDIA_KEEP_PATHS` | `(/srv /var/www)` | README names business media directories, or single files |
| `WEB_BACKUP_KEEP` | `()` | README keeps a download, dump or backup in a web root: its file or folder |
| `UFW_ALLOW` | `()` | README needs a port no required service explains; ufw's own syntax: `("8080/tcp" "https" "443,80/tcp" "from 10.0.0.0/8 to any port 5432")` |
| `UFW_CLOSE` | `()` | README says a required service's port must not be open: `"N/tcp"` leaves N/udp open, `"N"` closes both |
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
| `TFTP_UPLOADS` | `"no"` | README lets devices upload files over TFTP (keeps --create and a writable folder) |
| `SUDOERS_FIX`, `SUID_FIX`, `PERSIST_UNIT_FIX` | `"yes"` | README authorizes a NOPASSWD rule, a SUID tool, or a custom unit |
| `PERSIST_FIX`, `SYSTEM_SHELL_FIX`, `SHADOW_COPY_FIX`, `CRED_FILES_FIX`, `PII_FILES_FIX`, `WEB_BACKUP_FIX`, `PWQUALITY_INSTALL` | `"yes"` | README authorizes what the switch removes (a start-up hook, a service account with a shell, a stored password list, a web-root backup) |
| `SSH_KEYS_FIX` / `SSH_KEYS_KEEP` | `"yes"` / `()` | README says named users log in with SSH keys: list them in `SSH_KEYS_KEEP` (their keys also move out of a central key store that is switched off) |
| `UFW_PRUNE` | `"yes"` | README needs open ports that are not in `UFW_ALLOW` |
| `SCREEN_LOCK_FIX`, `FIREFOX_POLICY`, `NGINX_HARDEN` | `"yes"` | README says the desktop lock settings, Firefox policy or nginx config must stay as they are |
| `FIREFOX_HTTPS_ONLY` | `"yes"` | Firefox policy HttpsOnlyMode "enabled"; README's own web pages are plain HTTP: `"no"` |
| `DM_HARDEN` | `"yes"` | README says the display manager must stay as it is |
| `ADMIN_ONLY_GROUPS` | `(adm lpadmin root shadow disk kmem)` | README gives a non-admin one of these groups |
| `CHROMIUM_PROFILE_HARDEN`, `CHROMIUM_CLOSE` | `"yes"` | - |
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
| `MEDIA_AUTOMOUNT` | `""` | README says USB drives must not be mounted by themselves (`"no"`) |
| `HOME_PERM_FIX` | `"yes"` | README shares a home directory with others |
| `SYSDIR_PERM_FIX`, `KEY_PERM_FIX` | `"yes"` | README lets users write to a system folder / another account must read a private key |
| `IMMUTABLE_FIX` / `IMMUTABLE_KEEP` | `"yes"` / `()` | README says a file must stay unchangeable (chattr +i): list it |
| `SUDO_GROUPS_KEEP` | `()` | README gives a group or a user that is no administrator sudo rights, full or for single commands |
| `LOGIN_FIX`, `UMASK_FIX` | `"yes"` | README sets another umask, or accounts must not expire when idle |
| `SHELL_TMOUT` | `900` | README names an idle time for shells (seconds), or `0` to leave it |
| `APT_SAFE_FIX`, `APT_HOLD_FIX` / `APT_HOLDS_KEEP` | `"yes"` / `()` | README pins or holds a package version: list the package in `APT_HOLDS_KEEP` |
| `AUTO_UPDATES_INSTALL`, `AUDITD_INSTALL` | `"yes"` | README forbids installing packages |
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
| `VSFTPD_USER_ROOTS` | `()` | README names an FTP account's folder: `("dropuser=/srv/ftp/incoming")` |
| `UWSGI_FIX` | `"yes"` | README wants uWSGI's settings left alone: `"no"`. Not as root, raw sockets and the stats server only on this machine, logging on; a socket another machine may need and an unknown worker program are only reported |
| `SPAMASSASSIN_FIX` | `"yes"` | README keeps its own spam settings (a score above 6, `whitelist_from` senders, user rules): `"no"` |
| `SPAMD_ALLOWED_IPS` | `()` | README names the mail gateways that use this spamd: `(10.0.0.25)`; empty: an open `--allowed-ips` is only reported |
| `AUDITD_CONF_FIX` | `"yes"` | README wants auditd.conf left alone, or an audit plugin that is from no package: `"no"` |
| `APCUPSD_FIX` | `"yes"` | README wants the UPS settings left alone: `"no"` |
| `APCUPSD_BATTERYLEVEL` / `APCUPSD_MINUTES` | `"5"` / `"3"` | README says at how many per cent battery, or with how many minutes left, the machine shuts down |
| `APCUPSD_NISIP` | `"127.0.0.1"` | README says other machines read this UPS's status: `"0.0.0.0"` |
| `COLLECTD_FIX` | `"yes"` | README needs collectd to run a script from no package (`Exec`), or to forward readings: `"no"` |
| `COLLECTD_SERVERS` | `()` | README names where collectd sends its readings: list every one; any other server outside this network is turned off (empty: only reported) |
| `COLLECTD_SECURITY_LEVEL` | `""` | README says received readings must be signed or encrypted: `"Sign"` or `"Encrypt"` (works only with an AuthFile) |
| `TINC_FIX` | `"yes"` | README wants the tinc VPN left alone, or its scripts run a program from no package: `"no"` |
| `TINC_NODES` | `()` | README lists the VPN's nodes: ALL of their tinc names; any other host file is moved aside (empty: only listed) |
| `TACPLUS_FIX` | `"yes"` | README wants tac_plus.conf left alone: `"no"` |
| `TACPLUS_USERS` | `()` | README lists who may log in to the network devices: ALL of them; any other user block is turned off (empty: none is) |
| `DNSDIST_FIX` | `"yes"` | README says other machines use dnsdist's console or web server, or that it answers public clients: `"no"` |
| `DNSDIST_KEEP_SPOOF` | `"no"` | README wants dnsdist to answer some names itself: `"yes"` |
| `F2B_FIX` | `"yes"` | README wants fail2ban's ban times and limits left alone: `"no"` |
| `F2B_IGNOREIP` | `()` | README lists the addresses fail2ban must never ban: ALL of them, `127.0.0.1/8` and `::1` too (empty: outside addresses are only reported) |
| `F2B_DESTEMAIL` | `""` | README names the address that gets fail2ban's reports (empty: an outside address is only reported) |
| `HITCH_FIX` | `"yes"` | README says old clients need TLS 1.0 or 1.1 through hitch: `"no"` |
| `HOOK_FIX` | `"yes"` | README names a daily or hourly job (a script in `/etc/cron.daily` that starts a program from no package is switched off, with a line at the end of the run), or says a service needs a preloaded library (`LD_PRELOAD` in its unit) or a script from no package at boot, login or a power event: `"no"` |
| `PG_HARDEN` / `PG_NETWORK` | `"yes"` / `"no"` | `PG_NETWORK="yes"` when the README says other machines connect to PostgreSQL |
| `MYSQL_HARDEN` / `MYSQL_NETWORK` | `"yes"` / `"no"` | `MYSQL_NETWORK="yes"` when the README says other machines connect to the database |
| `HOSTS_FIX` | `"yes"` | the README says a hosts entry for an outside address is wanted |
| `SYSLOG_PIPE_FIX` | `"yes"` | the README names a program that log messages must be fed to |
| `TINYPROXY_FIX` | `"yes"` | README wants tinyproxy's settings left alone: `"no"` |
| `TINYPROXY_ALLOW` | `()` | README gives the networks the proxy serves: `("10.0.0.0/22")` |
| `TINYPROXY_UPSTREAM_KEEP` | `"no"` | README says the proxy forwards to another proxy: `"yes"` |
| `ACNG_FIX` | `"yes"` | apt-cacher-ng: PassThroughPattern lines off, LocalDirs keeps only its own documentation, Remap-debrep and backends_debian keep only debian.org mirrors, security.conf 600; restarted, and put back if it does not start |
| `ACNG_PASSTHROUGH_KEEP` | `"no"` | README lets apt-cacher-ng tunnel connections to other hosts: `"yes"` |
| `ACNG_MIRRORS_KEEP` | `()` | upstream mirrors the README allows besides debian.org |
| `MINIDLNA_FIX` | `"yes"` | minidlna.conf: wide_links off, never root, only the README's media folders; restarted and put back if it does not start |
| `MINIDLNA_MEDIA_DIRS` | `()` | README names the folders MiniDLNA may serve, e.g. `(/srv/media)` |
| `JOURNALD_FIX` | `"yes"` | journald.conf or a drop-in with `Storage=none` goes to `persistent`; `"no"` if the README wants the journal off |
| `RADIUS_FIX` | `"yes"` | FreeRADIUS: auth_badpass and auth_goodpass no, auth yes, reject_delay 0 to 1, max_attributes 0 to 200, EAP tls_min_version at least 1.2, a DEFAULT Auth-Type := Accept entry commented out, clients.conf root:freerad 640; freeradius -C must accept the result. Accounts with a password in the users list are only reported: remove those the README does not give out |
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

### FreeBSD (`freebsd/config.conf`)

| Variable | Default | Set it differently when |
|---|---|---|
| `AUTHORIZED_ADMINS`, `AUTHORIZED_USERS`, `CURRENT_USER` | README | - (practice images log in `student` automatically) |
| `REQUIRED_SERVICES`, `REQUIRED_PACKAGES`, `INSTALL_PACKAGES` | README | rc.d names / pkg names; for a service the README's word or its package's name works too (`rsync`, `openldap`, `php-fpm`) |
| `GROUPS_CREATE`, `GROUP_ADD`, `NEW_USERS`, `SET_PASSWORDS`, `FORCE_PW_CHANGE` | README | - |
| `FORENSICS_DONE` | `"no"` | the person running the round says every forensics question is answered |
| `DISABLE_SERVICES`, `REMOVE_PACKAGES`, `REMOVE_FILES` | `()` | only from audit output |
| `MEDIA_KEEP_PATHS` | `(/usr/local/www /srv /var/ftp /home/ftp)` | README names business media directories, or single files |
| `USER_DELETE`, `HIDDEN_USER_FIX`, `UID0_FIX`, `TOOR_LOCK` | `"yes"` | README authorizes an extra or system account |
| `ADMIN_GROUP_FIX` | `"yes"` | - |
| `ADMIN_ONLY_GROUPS` | `(operator)` | README gives a non-admin the operator group |
| `DOAS_FIX`, `SUDOERS_FIX` | `"yes"` | README authorizes a no-password rule |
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
| `KLD_FIX` / `KLD_REMOVE` | `"yes"` / `(linux linux64 linux_common if_tap if_tuntap if_bridge if_gre if_gif if_wg dtraceall dtrace fbt systrace ng_ubt ng_netflow ng_ipfw ng_ksocket dummynet)` | README requires Linux binaries (drop `linux*`), bridging/VMs (drop `if_tap`, `if_tuntap`, `if_bridge`), a VPN or tunnel (drop `if_wg` for WireGuard, `if_gre`, `if_gif`, and `if_tuntap` for OpenVPN or tinc), traffic shaping (drop `dummynet`), or DTrace |
| `DM_HARDEN` | `"yes"` | README says the display manager must stay as it is |
| `APACHE_HARDEN`, `NGINX_HARDEN`, `PHP_HARDEN`, `VSFTPD_HARDEN`, `SAMBA_HARDEN`, `MYSQL_HARDEN` | `"yes"` | only act on required services; `MYSQL_HARDEN="no"` if the README says remote database clients connect |
| `CHROMIUM_PROFILE_HARDEN`, `CHROMIUM_CLOSE`, `FIREFOX_POLICY` | `"yes"` | - |
| `FTP_MODE` / `FTP_ROOT` | `""` / `"/var/ftp"` | README describes anonymous FTP and its directory |
| `PERIODIC_FIX`, `FREEBSD_UPDATE`, `PKG_UPGRADE`, `PKG_AUDIT` | `"yes"` | README forbids upgrading (e.g. a pinned application version) |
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

## Output

1. Write the whole file (every variable of the platform's example, in its order). Above each README-derived block put a short comment quoting the README sentence it came from.
2. Check it: `bash -n <file>` must pass, and every name in `AUTHORIZED_ADMINS` and `AUTHORIZED_USERS` must be spelled exactly as the account on the image, with no spaces.
3. Count the names against the README. A dropped or misspelled authorized user gets that account deleted.
4. Reply briefly: admins and users count, required services and packages, the README tasks you encoded, weak passwords replaced, switches you set to "no" and why, and what the config cannot express (to be done by hand): display manager must stay, browser must come from a particular source, time zone must not change, a firewall other than pf/ipfw/UFW.
5. Give the next command from the platform table above.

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
