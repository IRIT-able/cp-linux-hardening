# Changelog

This file logs every change to the hardening scripts: the Linux modules 10-120, the FreeBSD scripts, and the Windows scripts under windows/. Entries are newest first, grouped by date, one line per change. The short hash at the end of a line is the commit that made the change. Dates are the commit's author date.

## Pending

- SSH (SSH_EXTRA): on Linux an AuthorizedKeysFile with an extra location is now replaced by the default line .ssh/authorized_keys .ssh/authorized_keys2 written out, not only commented out, so the file says where keys are read; FreeBSD gets the same check (it had only a report).
- FreeBSD: a user's ~/.login_conf that sets a loader variable (LD_PRELOAD, LD_LIBRARY_PATH) in setenv loses it (LOGIN_CONF_FIX), as /etc/login.conf classes already did; the rest of the file stays and is reported. Empty ~/.login_conf files are no longer reported.
- rsyncd on FreeBSD (RSYNC_HARDEN, RSYNC_MODULES_KEEP, RSYNC_HOSTS_ALLOW): the Linux rules now apply to /usr/local/etc/rsync/rsyncd.conf too; rsyncd is restarted and the file restored if it does not come back; secrets files become root-owned 600. The editor moved to lib/common.sh (rsyncd_stream) for both. New RSYNC_LIST="no" (default, both): every module gets "list = no", so a client asking for the module list sees none.
- SSH (Linux and FreeBSD): ClientAliveInterval is held to 300 seconds or less; 0, the default, never checks whether an idle client is still there.
- tinyproxy (TINYPROXY_FIX="yes"): Upstream lines are commented out (TINYPROXY_UPSTREAM_KEEP="yes" keeps them), XTinyproxy No, DisableViaHeader Yes, User and Group tinyproxy, a LogLevel below Connect becomes Connect, and CONNECT is limited to ports 443 and 563. TINYPROXY_ALLOW (the README's networks) makes the Allow lines exactly those plus 127.0.0.1 and ::1; without it an Allow for the whole internet is commented out. The new file is tried on a spare port first and written only if tinyproxy starts with it. The file loses go-w.
- Kernel: vm.mmap_min_addr is set to 65536 (KSPP), so a kernel NULL-pointer bug cannot run code mapped at address zero.
- Fix: files in /etc/logrotate.d and /etc/rsyslog.d that no package installed were removed as hook scripts, which took a site's own log setup with them. They are settings files: they now stay, and only a logrotate script line or an rsyslog action that runs a program from no package is commented out. On FreeBSD a newsyslog.conf.d file that runs such a program now loses only those lines, not the whole file.
- Forensics: new solvers for an IP or account in a rotated, compressed log (night-time lines first when asked), the oldest Received header of a saved email, the host a git alias sends to, the program rsyslog hands messages to (omprog or ^/path), a login-banner script from no package (update-motd.d), a saved Remmina connection's server, the host a menu entry (.desktop) sends a file to, a network document in LibreOffice's recent list, a program xrdp's session scripts start, and a PolicyKit .pkla that grants every action to every user. A zero-padded EXAMPLE ("0000") now gives the answer's width.
- sudo: a rule that gives logrotate, tcpdump, nohup, install, cpio, 7z or unzip to every user or to a non-admin group is now treated as a root shell escape like the others (logrotate and tcpdump -z run commands as root; the rest write any file).
- rsyslog settings (RSYSLOG_FIX="yes"): a $FileCreateMode or fileCreateMode that lets others read or anyone but the owner write becomes 0640, a $DirCreateMode or dirCreateMode that lets group or others write becomes 0755, $EscapeControlCharactersOnReceive off becomes on, and RSYSLOG_ALLOWED_SENDERS (the README's value) replaces the $AllowedSender line for that protocol; rsyslogd -N1 checks the result and the files come back if it fails. rsyslog settings files lose go-w. Network input with no $AllowedSender is reported. New helper rsyslog_stream.
- logrotate: in a packaged logrotate file, a postrotate, prerotate, firstaction or lastaction command that runs a program from no package is commented out (HOOK_FIX).
- xrdp (XRDP_FIX="yes"): security_layer rdp becomes tls, a low crypt_level becomes high, ssl_protocols TLS 1.2 and 1.3 only; sesman listens on the loopback address, no root logins, MaxLoginRetry 3, a disconnected session ends within an hour; XRDP_GROUP sets TerminalServerUsers with AlwaysGroupCheck=true; xrdp is restarted and the files come back if it does not start; both files lose go-w. startwm.sh and reconnectwm.sh lines that run a program from no package are commented out (HOOK_FIX). New helper ini_set_stream.
- Forensics: new solvers for a saved mountd table (mountdtab: the client that had a folder mounted), the daily security run's setuid diff (the program it lists as new) and devd actions (the program a rule runs for an event, one from no package first). An EXAMPLE that is a file name (report.ods) now picks a file name with that extension out of a path; "which buyer/customer/company" takes the whole capitalised name.
- FreeBSD NFS server (NFS_FIX="yes"): export lines with -maproot=root/0 are commented out (NFS_MAPROOT_KEEP="yes" keeps them), with NFS_EXPORTS only the README's folders stay, exports to every host are reported, and mountd is reloaded; weak_mountd_authentication=NO, no -n in mountd_flags, nfs_reserved_port_only=YES (and vfs.nfsd.nfs_privport=1 now). /etc/exports at most 644. devd rules (devd.conf, /etc/devd, /usr/local/etc/devd) whose action runs a program from no package are commented out (HOOK_FIX). kern.elf64/elf32.allow_wx=0 (SYSCTL_WX="no" keeps 1), and a loader.conf that turns nxstack off is set back to 1.
- forensics-answer.py: every blank ANSWER line is filled, one answer per line, and two or more blank lines also mark a question as multi-answer (F-LIN-FQMULTI). An unquoted path with spaces in it is found (F-LIN-FQSPACE). Both former KNOWN tests now run normally.
- Forensics: new solvers for chrony's measurements/statistics logs (a source seconds away from the others), a saved chronyc clients report (the address that sent only command packets), a time server a chrony sources file adds, the clock set by hand in shell history (date -s, timedatectl set-time, hwclock --set; the time of day when asked), and pip's package index (index-url, extra-index-url, find-links, PIP_INDEX_URL; PyPI itself skipped). An EXAMPLE whose runs are joined by - _ or / (M-SCRATCH-F1) now also matches answers with other run lengths.
- SSH (Linux and FreeBSD): MaxAuthTries goes to 3 (was 4; CIS allows at most 4).
- chrony (CHRONY_FIX="yes"): chronyd runs as its own account (user root goes), cmdallow for other machines and a bindcmdaddress off the loopback address are commented out, a local line is commented out (CHRONY_LOCAL_KEEP="yes" keeps it), allow / allow all becomes the README's networks (CHRONY_ALLOW), and with CHRONY_SERVERS given every other server/pool/peer line goes (*.pool.ntp.org stays); chronyd -p checks the result and the files come back if it fails. Config files lose go-w, chrony.keys becomes 640. A required chrony or ntp service opens 123/udp. Without CHRONY_SERVERS, servers in files from no package are reported.
- Kernel: net.ipv6.conf.default.accept_redirects and net.ipv6.conf.default.accept_source_route go to 0 too (CIS: interfaces that come up later), with the usual handling of a later file that sets them back.
- Desktop: the locked system dconf database also sets lock on suspend (Cinnamon lock-on-suspend, GNOME ubuntu-lock-on-suspend). Firefox/Thunderbird default pref files: extensions.blocklist.enabled false, security.enterprise_roots.enabled true and security.cert_pinning.enforcement_level 0 are commented out with the other weak prefs (MOZ_CFG_FIX="no" keeps them).
- vsftpd (any FTP_MODE, VSFTPD_HARDEN="yes"): anonymous visitors read only world-readable files and cannot upload, make, rename or delete (VSFTPD_ANON_UPLOAD="yes" keeps a drop box); xferlog on; max_login_fails 3 and delay_failed_login kept; no ls -R; no pasv/port promiscuous (FXP, FTP bounce); a umask that leaves uploads writable by others becomes 022. Per-account files in user_config_dir: VSFTPD_USER_ROOTS sets the README's local_root; a local_root of / or a system folder goes in the end summary; the files lose go-w. The test image now has vsftpd and rsync, so their container tests run in tests/run-tests.sh.
- Forensics: new solvers for vsftpd's log (the file an anonymous or named session uploaded, downloaded, made or deleted), lftp's transfer log (the host a file was sent to or fetched from), X.509 subject names in KDM/XML files and PEM certificates (O=, CN=, OU=; the recipient's first), a /etc/hosts entry for a host the question names, and pam_exec programs in a service's PAM file (the one given the password first).
- Windows: a Registry.pol policy that lets an administrator take over or watch a Remote Desktop session without asking (Terminal Services Shadow 2 or 4) is set back to asking first (1 or 3). New offline test windows/tests/Test-PolRules.ps1.

- Windows: four weak spots the test suite marked KNOWN are fixed and their tests pass normally. The prohibited-software pattern matches whole words (Hydraulic, Steamship, Concatenate and Burpee are left; hydra, steam, netcat, Burp Suite still found). The built-in Administrator stays enabled when the README lists it. RequiredApps and RemoveSoftware are plain text, not wildcards. A Windows 8.3 short path (RUNNER~1) is no longer read as ~user/path.
- Windows: the forensics report reads Thunderbird mail folders and .eml files (headers and body, base64 and quoted-printable decoded). The Default profile's legacy Windows NT\CurrentVersion\Windows Load and Run values are reported, flagged and removed (DefaultProfile). A Registry.pol rule for HideZoneInfoOnProperties. NirSoft-style password recovery tools (mailpv, WebBrowserPassView, netpass, ...) are tools in the toolkit, audit and sweep lists.
- sysctl: kernel.kexec_load_disabled is left alone when kdump-tools or kexec-tools is installed and the README names it in REQUIRED_SERVICES (crash dumps load their capture kernel with kexec).
- rsync: a module commented out because it offers a system folder is also listed at the end of run-all.sh with the option that keeps it (RSYNC_MODULES_KEEP). New helper end_warn: a REPORT that also goes in that end summary.
- Samba: on a domain controller (server role ... domain controller, or domain logons = yes) restrict anonymous is left as it is and only reported, because domain members look users up anonymously.
- Service accounts: SYSTEM_SHELL_KEEP now also keeps the login shell of git, gitea, gitlab, git-daemon, gitolite, gitolite3, backuppc, jenkins, nagios and icinga, and a required service's account whose home has SSH keys in .ssh/authorized_keys is only reported.
- Forensics: new solvers for ftpd's file-operation log (the file a session from an outside address deleted, uploaded or fetched), base64 commands in at(1)/cron spool jobs (the host the decoded command talks to), host trust files (.shosts, .rhosts, hosts.equiv: the outside host), a login class's command path (login.conf; login.defs ENV_PATH/ENV_SUPATH: the extra folder) and periodic daily/weekly/monthly_local extra scripts.
- Forensics: new solvers for DNS server logs (the client that keeps asking for an outside name, or that name), arpwatch databases (the hardware address seen later for an IP), PDF document properties (author, title, producer, creator; plain and UTF-16 hex strings and XMP), rclone remotes (host, URL host, user, type), dnsmasq address= answers to outside addresses, and dnsmasq dhcp-script programs from no package.
- dnsmasq: user=root goes back to dnsmasq, a log file outside /var/log to /var/log/dnsmasq.log, dhcp-script lines that run a program from no package and address= answers to public addresses or for well-known sites are commented out (dnsmasq --test checked, restored on failure); new options DNSMASQ_TFTP_ROOT and DNSMASQ_SERVERS from the README; the config files and the TFTP folder lose group/others write. A required service's account also loses a login shell (SYSTEM_SHELL_KEEP, default postgres, keeps one). A sysctl file from no package (or applied after sysctl.conf) now gets the right value after its commented-out line, and a core_pattern pipe to a program from no package goes back to core.
- FreeBSD: a base program outside the usual set-UID list whose mode changed after the install loses set-UID/set-GID; vfs.usermount 0 and security.bsd.map_at_zero 0; the periodic security run checks installed ports' checksums; rwhod is found by its rc.d name (rwho); periodic daily/weekly/monthly_local entries from no package are dropped; /etc/ftpchroot lines that name / lose the folder (and the file loses others-write); INETD_FLAGS gives a kept inetd service the README's exact options.
- Passwords: pwquality maxrepeat at most 3 (PASS_MAXREPEAT) and login.defs LOGIN_RETRIES at most 3 (LOGIN_RETRIES_MAX).
- Forensics: tcpdump text summaries (the outside address on a port named by number or service), firewall logs (the outside source blocked most often on a port), the CUPS error log (the host an extra queue sends to), CUPS conversion filters from no package, FileZilla saved servers (base64 passwords), files in a dot-folder (their owner), Chromium-family bookmarks by folder, crontab lines with an encoded command (their weekday), VPN endpoints (NetworkManager, WireGuard, OpenVPN), Samba admin users, the value queried just before a database history export, and the one proper name in a tagged log line.
- Desktop: DESKTOP_RECENT_FILES="no" turns the recently used files list off for every user (GNOME and Cinnamon, locked in the system dconf database). LibreOffice: links in documents open only with Ctrl held down again (HyperlinksWithCtrlClick, LIBREOFFICE_FIX). The config guide lists the new Samba, CUPS, desktop and FreeBSD inetd/accounting options.
- Persistence: X session files (/etc/xprofile, ~/.xsessionrc, ~/.xprofile, ~/.xinitrc, ~/.xsession) that start a program from no package outside /home at desktop login: the line is commented out, or the file removed when that is all it does. sysctl: dev.tty.ldisc_autoload 0, net.core.bpf_jit_harden 2, vm.unprivileged_userfaultfd 0, kernel.kexec_load_disabled 1.
- CUPS: AccessLogLevel none goes back to actions, Sandboxing relaxed to strict, LogFilePerm loses group/other write (0644) and ConfigFilePerm other read (0640); ServerAlias * is commented out (CUPS_SERVER_ALIAS="no" removes every alias); PreserveJobFiles from the README (CUPS_PRESERVE_JOB_FILES); conversion rules (*.convs) with a filter from no package are commented out. SSH (Linux and FreeBSD): ClientAliveCountMax at most 3.
- Samba (Linux): null passwords = no and allow insecure wide links = no always; admin users lines in shares commented out (SAMBA_ADMIN_USERS_KEEP="yes" keeps them); smb.conf loses others-write. From the README: SAMBA_ENCRYPT (smb encrypt), SAMBA_USERSHARES="no" (usershare max shares = 0), SAMBA_VALID_USERS ("share=@group"). A real testparm accepted the result.
- FreeBSD: in system-wide and root's shell start-up files (csh.cshrc, csh.login, profile, skel, ...) a line that runs an executable from no package (not under /etc or /home) is commented out (SHELL_RC_FIX); security.bsd.unprivileged_chroot goes back to 0; process accounting is turned on (ACCOUNTING="yes": accounting_enable=YES and started). progs_in and the new helpers moved to freebsd/lib/persist.sh with offline tests.
- SSH (Linux and FreeBSD): with SSH_FORWARDING="no" (the default) sshd also gets DisableForwarding yes, the one switch that covers every kind of forwarding.
- FreeBSD inetd: when inetd is required, INETD_KEEP lists the README's inetd services and every other active line of /etc/inetd.conf is commented out; a line that runs a program from no package goes whatever its name. A kept tftp line loses -w and -c (TFTP_UPLOADS="yes" keeps them), gets -l and is locked into INETD_TFTP_DIR when it serves / or has no -s. inetd.conf and the TFTP folder lose others-write. Rewrite in freebsd/lib/inetd.sh with offline tests.
- Forensics: TFTP and FTP transfer logs (how many or which files an outside address downloaded; only requests that worked), shell histories with times (csh/tcsh #+EPOCH, bash #EPOCH, zsh) for the command or copied file at a given time, the outside call server or proxy in phone and device configs, MIME-encoded mail subjects, and the account a doas rule lets run a program (a packet capture tool) without a password. The SNMP community solver leaves questions about encoded commands to the history and decode solvers.
- Forensics: the rsync daemon's log (the file a download from outside took, through which module, from which IP) and its extra modules, zsh extended-history durations and start times, ~/.netrc logins (outside hosts first), the odd site in GNU Wget's HSTS database, and the package a capability-carrying copy of a program comes from. A folder named in the question ("under /var/lib") is no longer answered with every package that owns it.
- TFTP (Linux tftpd-hpa, new TFTP_HARDEN and TFTP_UPLOADS): TFTP_OPTIONS always has --secure, --create/--permissive (also inside bundled short flags) go unless TFTP_UPLOADS="yes", TFTP_USERNAME root becomes tftp, the TFTP folder loses group/others write; restart with rollback. New test tests/sh/test-tftpd.sh.
- rsync daemon (Linux, new RSYNC_HARDEN, RSYNC_HOSTS_ALLOW, RSYNC_MODULES_KEEP): modules offering / or a system folder are commented out; pre-xfer/post-xfer/early exec programs from no package are commented out; uid/gid root become the module folder's owner/group (nobody/nogroup if that is root); use chroot, strict modes and transfer logging yes in every module; hosts allow from RSYNC_HOSTS_ALLOW; secrets files root 600; rsyncd.conf not writable by others; restart with rollback. New test tests/sh/test-rsyncd.sh.
- Kernel settings (Linux): a sysctl.d file from no package that sets a key to another value gets that line commented out whatever its name (before, only files that sort after 99-sysctl.conf); new SYSCTL_SYSRQ (default "0") sets kernel.sysrq. New test tests/sh/test-sysctl-files.sh (root, in a container).
- Persistence (HOOK_FIX): kernel package hooks (/etc/kernel/*.d) and initramfs-tools hooks and scripts from no package that run a program from no package; system vimrc lines that run a shell command (:!, system(), job_start) from no package; tmpfiles.d lines from no package that give a file a set-UID or set-GID mode are commented out. progs_in also finds a path right after "!". New test tests/sh/test-hooks-boot.sh (root, in a container).
- Forensics: SNMP community strings in config files and compressed backups (read-write when the question says it can change settings), the real host behind an SSH client Host alias that opens a tunnel (RemoteForward, DynamicForward, LocalForward, ProxyCommand/ProxyJump), the account or group a PolicyKit rule or .pkla file grants everything to, the file name in a tagged log line (uploads first), and the volume label of a removable drive in the recent-files list. New helper readme_admins().
- Permissions (Linux, new WW_DIR_FIX and WW_DIR_KEEP): folders under /srv, /opt, /var/www and /home that everyone may write to and that have no sticky bit lose others-write; folders in WW_DIR_KEEP (and below them) are left. Elsewhere still reported only. New test tests/sh/test-ww-dirs.sh (root, in a container).
- Firewall (Linux, new UFW_CLOSE): ports the README says stay closed although a required service uses them (Samba without NetBIOS 139) are not allowed, and their allow rules are deleted. New test tests/sh/test-ufw-close.sh (runs as root in a container).
- Text consoles (AUTOLOGIN_OTHERS_FIX): a getty unit or drop-in in /etc/systemd/system or /run/systemd/system whose ExecStart passes --autologin USER or -a USER to agetty loses that option for root and for any account but CURRENT_USER; systemd reloads, no console is restarted. New test tests/sh/test-getty-autologin.sh.
- SSH (SSH_EXTRA): LoginGraceTime at most 60 and MaxSessions at most 4 (a stricter value is kept); LogLevel QUIET/SILENT, FATAL or ERROR back to INFO. FreeBSD: sshd_flags in rc.conf, rc.conf.local or rc.conf.d/sshd with -o or -f options is cleared and sshd restarted, so sshd takes its settings from sshd_config alone.
- Samba (SAMBA_FIX, new SAMBA_SIGNING): smbd lines that run a program from no package (root preexec, preexec, postexec, exec, username map script and the other *script options) are commented out; wide links = no; lanman auth = no; ntlm auth = ntlmv2-only instead of yes/ntlmv1-permitted; restrict anonymous = 2 in [global] when no share keeps guests; server signing set to the README's value. testparm-checked as before. New test tests/sh/test-samba-conf.sh.
- Forensics: Samba programs (a share's root preexec/preexec, the global username map script and other sign-in scripts), the NetBIOS name or IP of a client in Samba's connection log (share and guest account the question names), the host an encoded PowerShell command (-EncodedCommand, UTF-16LE) downloads from, search-engine words typed before a visit, commands typed at less's prompt (.lesshst) next to vim's, rsync host:path, and the folder of a removed file in a tagged log line.
- CUPS (Linux, CUPS_HARDEN, CUPS_WEB_INTERFACE, CUPS_BACKEND_FIX): ServerTokens ProductOnly, LogLevel warn or more, DefaultEncryption not Never, FileDevice No, SystemGroup only lpadmin/root/sys/wheel, cups-browsed BrowseRemoteProtocols without "cups"; cups restarted and rolled back if it does not come back. WebInterface set from the README. Backends from no package are moved to the backup folder after the forensics; Debian's backend-available/ copies and links (also under another name) count as stock, in the module and in forensics-answer.py. New test tests/sh/test-cups.sh.
- Forensics: desktop Trash file names (Path= of a named user, inside the folder or share the question names), XMP sidecar creators, CUPS page_log jobs (host, user or printer of the job the question describes; late-night wording prefers 22:00-05:59), CUPS backends from no package, IPs in tagged log messages, certificates in an application's own folder (/etc/<app>/ssl) and the one that names no machine here, and listeners started from /etc/profile, /etc/bash.bashrc and the csh/zsh start-up files (an address before the port no longer reads as the port).
- Forensics: inetd questions (the port of an extra service on a backdoor port; the program a service such as fingerd is told to run), vim command history (.viminfo) hosts, the address in a cron mail body, hex files picked by the number in the question with the password after "user /", and the account an outside address looked up most in a daemon's log lines (finger queries are logged by fingerd; a tie for the local network goes to the private range).
- FreeBSD: run-all.sh, full-audit.sh and forensics-answer.py now start with a short PATH (PATH=/usr/bin:/bin, no /usr/local/bin): a first sh line adds the package folders and then starts bash or python3. README: what to type for "sudo: command not found". New test freebsd/tests/test-short-path.sh.
- Windows: RestrictRemoteSAM is written as administrators-only (O:BAG:BAD:(A;;RC;;;BA)) on a member server or workstation, whatever it held; HTTP.sys DisableServerHeader = 2; ServiceFailure flags and removes every service recovery command except the stock ones (customScript.cmd, not used), not only PowerShell and cmd.exe lines. Full-Audit flags all three.
- Windows DC: AdDescription clears Description, Notes or comment only when the text names a password with a value or holds a password-like word (letters, digits and a symbol, 8 or more characters, not an e-mail address); other matches are reported, and the old text is written to the log before clearing. A per-user logon script is removed only when it downloads or runs encoded code, or when 3 or more accounts share one script and this one belongs to a single account; others are reported.
- Windows: the browser history reader also reads the -wal and -journal files beside each database. The report lists Winlogon Taskman/AppSetup/GinaDLL and .NET profiler environment variables. A new Fix module, ProfilerEnv, removes COR_/CORECLR_ profiler variables, and Winlogon also removes Taskman, AppSetup and GinaDLL. Password-hash dumps (user:RID:LM:NT:::) are found in user folders too. A Registry.pol rule blocks insecure guest logons to file shares. On a DC, Set-DcUserRights writes rights that are still wrong once more, up to twice. Update options 3 and 4 set NoAutoRebootWithLoggedOnUsers, and the run's last lines warn that a restart may install updates for a long time. Full-Audit flags all of these.
- Windows domain controller: DcDirectory removes explicit certificate mappings (altSecurityIdentities) and a user's own logon script when it is not the one most accounts share, or downloads or runs encoded code (new config key KeepLogonScripts keeps one). AdDescription also reads Notes (info) and comment. Registry.pol rules for unsolicited Remote Assistance and Explorer DEP off, in local files and every domain policy. The Netlogon vulnerable-channel (Zerologon) allow list is removed. Forensics-Report lists each domain user's logon script, certificate mappings, Notes and comment. Full-Audit flags them and reads every domain policy's Registry.pol.
- Mosquitto (MOSQUITTO_HARDEN): allow_anonymous false when accounts exist, connection_messages, no empty client IDs, bridges to brokers outside the private networks commented out, config go-w, password file not world-readable; restart and rollback.
- Mail servers: POSTFIX_HARDEN (smtpd_helo_required, disable_vrfy_command, hidden bcc copies removed; postfix check, reload, SMTP test, rollback), /etc/aliases entries that pipe mail to a program from no package (HOOK_FIX), DOVECOT_HARDEN (no cleartext passwords, ssl = required, no passwords in logs; doveconf-checked, rollback).
- BIND (BIND_HARDEN, BIND_ZONES_KEEP): named runs as bind, key files not readable by others, no zone transfers to any, a master zone from no package that points names at public addresses commented out; named-checkconf, restart, rollback.
- squid (SQUID_HARDEN): http_access allow all commented out (allow localnet when that acl exists) and helper programs from no package; squid -k parse, reload, rollback. profile.d, LightDM *-script and GDM login scripts that run a program from no package (HOOK_FIX). FIREFOX_PROXY_REQUIRED and FIREFOX_BLOCK_ABOUT_CONFIG for READMEs that ask.
- SNMP (SNMP_HARDEN, SNMP_WRITE; Linux and FreeBSD net-snmp): rw community/user lines made read-only, extend/exec/pass lines that run a program from no package commented out, files 600; snmpd restarted, rolled back if it does not come back. Firewall: a required snmpd gets 161/udp.
- Shell start-up files (bashrc, profile, bash_logout, skel, profile.d) that start a program from no package kept in a system folder: those lines are commented out (HOOK_FIX).
- Screen lock: disable-lock-screen=false locked too (GNOME, Cinnamon).
- Forensics: tr-encoded (ROT13 and other tr maps) history commands, the SNMP community of a decoded command, the host of a URL when a host is asked, an outside address in one program's system-log lines, browser titles kept only in the WAL file.
- Fix: MEDIA_AUTORUN_FIX, AUTOLOGIN_OTHERS_FIX and FIREFOX_PASSWORD_MANAGER had no default, so 110-apps-desktop.sh stopped (set -u) with a config written before them and skipped every later section. tests/sh/test-option-defaults.sh checks every option a module reads.
- An account in NEW_USERS is authorized even when the config left it out of the lists (it was not created).
- FreeBSD: LightDM auto-login for another account commented out (AUTOLOGIN_OTHERS_FIX); Firefox policy saves no passwords (FIREFOX_PASSWORD_MANAGER).
- Forensics: the asked-for part of a decoded history command (topic, port, address, user, file); a Mosquitto log client ID (anonymous, outside); a Mosquitto bridge address.
- Linux: auto-login for an account other than CURRENT_USER is switched off (AUTOLOGIN_OTHERS_FIX); removable media autorun off and locked (MEDIA_AUTORUN_FIX); Firefox policy PasswordManagerEnabled false (FIREFOX_PASSWORD_MANAGER); dpkg.cfg pre/post-invoke hooks that run a program from no package (HOOK_FIX).
- FreeBSD: rc.resume/rc.suspend and /usr/share/skel dot files that start a program from no package, mailer.conf entries that hand mail to one (HOOK_FIX); skel and /usr/home in the chflags scan; dumpdev=NO; redis_user read and fixed in rc.conf.d. AllowAgentForwarding no with SSH_FORWARDING=no (Linux and FreeBSD). Forensics: an outside client in a named service log, the key a redis-cli history stored a planted SSH key under.
- FreeBSD Redis (REDIS_HARDEN, REDIS_PASSWORD, REDIS_PW_MIN): loopback bind, protected-mode, a password of 16+ characters (generated and saved when none is given), no DEBUG/MODULE commands, redis_user=redis, config 640 root:redis; restart, PING check, rollback. Shared helpers in lib/common.sh.
- Python .pth files from no package that run code at start-up removed (HOOK_FIX; Linux and FreeBSD). Forensics: SASL sign-in after failures, alias piped to a program, folders named before a full stop, examples with spaced digit groups, a doctored tool not named in the question.
- PASS_DIFOK (pwquality difok, raised only) and LOCKOUT_DENY (faillock.conf deny lowered only, unlock_time 900, deny= on pam_faillock lines) for README password policies.
- Forensics: DNS tunnelling domain from query logs, host a shell history uploaded to, port named in a mail attachment, address an unpackaged BIND zone sends a name to, last part of a history address whose title matches.
- sudo (Linux and FreeBSD): a rule that gives a shell-escape program (pager, editor, interpreter, shell, find/tar ...) to ALL or to a non-admin group is commented out; a negative timestamp_timeout and visiblepw are taken out of Defaults lines (visudo-checked). Scripts in /etc/cron.hourly|daily|weekly|monthly and bash completion files from no package that start a program from no package (HOOK_FIX). fs.protected_fifos=1, net.ipv4.icmp_echo_ignore_broadcasts=1, FreeBSD net.inet.icmp.bmcastecho=0.
- Forensics: the host a client uploaded to through squid (native log, epoch times), the program a display manager runs at login, and history sites that explain a bypass.
- Forensics: the file a ../ request read (web access logs, rotated and percent-encoded), the host an interactive Python/Node/irb history sent data to, and "Which code?" picks the value after the noun.
- FreeBSD: periodic scripts from no package that run a program from no package are deleted (asks); dhclient enter/exit hooks get the HOOK_FIX treatment; login.conf path= drops temp, relative and other-writable directories; kern.sugid_coredump=0; SSH_KEYS_FIX/SSH_KEYS_KEEP, WEB_BACKUP_FIX and PII_FILES_FIX as on Linux.
- Forensics: the history of a named system account (postgres), a certificate's OU=, a note in a folder written in hex or base64, the database role an address signed in as after failing (PostgreSQL/MariaDB logs), and the history site a question describes (sale words weigh most).
- forensics-answer.py: rotation-cipher notes anywhere in a named folder ("code word for May: X" answers X); new solvers for an address hidden in a percent-encoded link in an email, a value shaped like the example in a browser history, the time a file went to the desktop Trash, and the directory a Samba share serves.
- PostgreSQL hardening (PG_HARDEN, PG_NETWORK): listen_addresses localhost, password_encryption scram-sha-256, log_connections on, pg_hba trust on network lines becomes scram-sha-256; restart checked, rolled back if the cluster does not come up.
- Samba: usershare allow guests = no when no share keeps guests. Screen lock: Cinnamon's idle-delay is set and locked too. Firefox policy: OfferToSaveLogins false. Hooks: /etc/X11/Xsession.d, xinitrc.d and lightdm .sh files from no package. sysctl: icmp_ignore_bogus_error_responses 1. World-writable files under /etc, /usr, /boot lose group write as well (go-w).
- forensics-answer.py: the token after the noun a question names ("which tank number"); new solvers for values decoded in a shell history, the account an address got in as after failed logins (vsftpd, sshd), the program a systemd drop-in adds to a service, and the port of a listener started by cron or a systemd timer (from its command line; an IP address is never read as a port).
- forensics-answer.py: an answer shaped like the question's EXAMPLE (letters and digits) is picked out of a note; new solvers for database client histories (export file), failed attempts before an address got in (web access logs, SSH), and the domain a link in an email points to; certificates a named user downloaded are read from that user's home first, never from the stock CA bundle.
- A password set by the toolkit no longer undoes FORCE_PW_CHANGE (the expiry is set again).
- Disabling a service whose socket restarted it (avahi-daemon) now sticks: stopped again after the socket, masked if still running.
- phpinfo() pages in web roots are removed (WEB_BACKUP_FIX); a page with other code is reported.
- MariaDB/MySQL hardening (MYSQL_HARDEN, MYSQL_NETWORK) and FTP_MODE="local" for vsftpd.
- sudo: a secure_path that searches a world-writable, temp, home or relative directory is commented out (sudoers.d) or reset to the stock list (/etc/sudoers).
- /etc/hosts: lines that pin a name to a public address, or any address for a well-known site, are commented out (HOSTS_FIX).
- Windows: on a domain controller the README's groups are created as domain security groups with their members (the toolkit only said to use dsa.msc). DcDirectory also removes constrained delegation (msDS-AllowedToDelegateTo) from users that have no delegation flags, and resource-based delegation from any object. The Registry.pol check also catches the elevation prompt listing administrators, attachments not scanned, and Remote Desktop forced onto the legacy security layer, low encryption or no password prompt. Attachment scanning, the elevation prompt and Edge password saving are set as policy. The policy Run lists (machine and user) are read with the other Run keys. A kept TightVNC asks for a password. A privileged built-in group the config lists (Remote Desktop Users, Backup Operators...) becomes exactly that list. The Default profile check reads Command Processor AutoRun.
- Windows Full-Audit: runs Hunt.ps1's whole-drive sweep and puts its findings in the final list (Hunt.ps1 still runs on its own and now survives files it cannot open). Hunt's heading function was named H, which the Get-History alias shadowed, so every heading call failed. Registry.pol entries are printed with their values and each one is flagged. The Default profile is read from a temporary copy of the hive (autostarts, logon script, Command Processor AutoRun, policies, COM classes, screen saver). Also checked: constrained and resource-based delegation, the TightVNC password, and Edge password saving. Each section's time is listed, along with any that failed or were skipped; repeated findings become one line with a count; sweep findings in installed program folders are P3.
- Firewall: the stock 22/ssh/OpenSSH allow rules are kept only when sshd listens on port 22 (a README that moved SSH to another port wants 22 closed).
- forensics-answer.py: a note or log line that is a sentence answers with the word the question asks for (pick_from_sentence); new solvers for a syslog message by tag, a base64 command in a user's shell history (the IP it sent to), and the pf anchor that opens a port (it used to answer that as a port).
- SSH_FORWARDING (default "no"): AllowTcpForwarding, GatewayPorts, PermitTunnel and AllowStreamLocalForwarding no, on Linux and FreeBSD (FreeBSD had none of them).
- SYSLOG_PIPE_FIX: syslog.conf `|program` actions (FreeBSD) and rsyslog `^program`/omprog actions (Linux) for programs no package installed are commented out.
- freebsd/full-audit.sh: section times, failed and skipped sections listed, `AUDIT COMPLETE` line, findings list grouped like recon.sh's; X11Forwarding and StrictModes are P2 flags.
- recon.sh --deep: R17 reads every file on the local filesystems once (lib/inventory.sh) and flags by owner, mode, age against the author window, type, package ownership, capabilities, ACLs and attributes. Every section is timed; failed and skipped sections are listed; the run ends with `RECON COMPLETE`. The findings list groups repeats (4+, P1 6+) into one line with a count. Offline tests: tests/sh/test-inventory.sh.
- FreeBSD: CUPS_BROWSING sets printer sharing (Browsing in /usr/local/etc/cups/cupsd.conf) from the README, as on Linux.
- Windows: Remote Desktop sessions start only the clipboard helper (an extra rdpwd StartupPrograms entry is quarantined and reset) and no longer accept remote RPC control. The print spooler requires RPC privacy; SEHOP, command lines in process events, ICMP-redirect and source-routing protection are set; IP forwarding is turned off unless the README needs routing. The Registry.pol check also catches Point and Print without warnings, CredSSP default credentials, Explorer kept running after heap corruption, and programs as low-risk file types. The Default profile check covers the policy Run list, a logon script for every new account, and a screen saver without a password; the hive load is retried. The forensics report opens a user's named profile folder, lists what Remote Desktop sessions start, and shows the Default profile's autostarts for a question about new accounts.
- New `tests/run-tests.sh`: every test of the repository with one command and one table, here or on other hosts over ssh, without GitHub Actions. It runs the bats, forensics and FreeBSD library tests in throwaway podman or docker containers and the Pester suite in PowerShell 7, and gives the reason for each skip. New `tests/sh/test-deep-audit.sh`: `recon.sh --deep` runs every section, changes nothing, finds what was planted, and a crash does not look like a finished audit. `tests/Parse-All.ps1` also refuses syntax Windows PowerShell 5.1 cannot parse.
- FreeBSD: `log_family` reads rotated logs oldest first by their rotation number. It sorted by a field of the whole path, so `messages.*` (one dot fewer than `auth.log.*`) and logs in a folder with a dot came in the wrong order, on Linux too.
- Linux and FreeBSD: an audit no longer creates `/root/cp-backup`; only `--apply` does. The read-only audit now leaves nothing but its log.
- Tests: the config test expects a config you own to be tightened, as `load_config` has done since a9339d2; Pester tests that need real files on `C:\` are skipped elsewhere with that reason.
- Linux Samba: `map to guest` becomes `never` when SAMBA_GUEST_SHARES keeps no guest share (Debian ships `bad user`), as FreeBSD already did.
- FreeBSD: `on()` is defined in the shared library, so every module can read an option switch (80-permissions called it without a definition, and the home-directory fix only reported). Login umask is 027 or stricter on both platforms (022 was accepted).
- Linux: new option `CUPS_BROWSING` ("no" / "yes" from the README, "" leaves it) sets CUPS printer sharing (Browsing in cupsd.conf, cupsctl, cups-browsed). FreeBSD: home directories are tightened as on Linux.
- Linux and FreeBSD: the pam.d structure check accepts an OpenPAM `include` line (FreeBSD's `auth include system`), so commenting an unpackaged pam_exec out of `/etc/pam.d/login` is no longer refused.
- FreeBSD: a service account with a real login shell and nothing else suspicious gets nologin (`SYSTEM_SHELL_FIX`, as on Linux; toor is left alone). Non-administrators without a password in `SET_PASSWORDS` get a generated strong one, as on Linux. Both platforms set `StrictModes yes` with SSH_EXTRA.
- forensics-answer.py answers the IP in a log the question names by path, a time of day (not only a date) from Unix timestamps, the directory a libmap file points to, and a letter-rotation note in a named dotfile.
- Linux: SSH_EXTRA also sets `X11Forwarding no`. A home directory that others can read, enter or write, or that its group can write, is tightened (`chmod g-w,o-rwx`; option `HOME_PERM_FIX`) instead of only reported.
- forensics-answer.py answers an e-mail address written in a note inside the folder the question names.
- Linux: a generated password for a non-administrator is set by hash, as the config's passwords are. Plain chpasswd went through PAM, which refused it once pwquality required a symbol. It now has every character class and is recorded root-only in `/root/cp-state/generated-passwords.txt`.
- forensics-answer.py: the apt-history solver reads the account name in `Requested-By` (not the uid), ignores a version's epoch and packages marked automatic; the bank-number solver decodes base64 and quoted-printable mail parts, attachments included.
- Linux: the passwords module no longer dies at the first account that needs a new password. `WEAK_FIX` had no default, so under `set -u` the weak-password and NSS-module checks never ran; it now defaults to "yes" and is in the example config.
- Linux: run-all.sh writes an `[ERROR]` line to the run log when a module exits with an error, so a module that stopped part way shows in the log and not only on the terminal.
- forensics-answer.py reads Firefox ESR and snap profiles too, reads history databases with Python's sqlite3 (the sqlite3 program is often missing), answers the address a syslog drop-in forwards to, and picks the Unix-timestamp line that matches the question when a log holds several dates.
- Linux: a stock config file that a package writes through ucf is no longer taken for a planted hook. The sweep deleted Ubuntu's and Mint's `/etc/rsyslog.d/50-default.conf`, and nothing was logged after that; a changed one is now reported. snapd's own capabilities on `snap-confine` are kept, because no snap (Ubuntu's Firefox included) starts without them. The forensics solver answers a scheduled-job question with an IP address only when the question asks for one.
- Linux: file-capability removal calls `setcap -r` without `--`, which libcap treats as the file name. A skeleton or start-up line that names a missing unpackaged program is disabled even after that program was deleted. Cron lines that decode a blob into a shell, unpackaged tmpfiles rules that write sudoers, unpackaged polkit YES rules, unpackaged D-Bus services, `auth sufficient pam_succeed_if`, unknown NSS modules, an unpackaged AuthorizedKeysCommand, remote database root, `minclass`, and `kernel.unprivileged_bpf_disabled` are fixed. Non-administrator accounts get a strong password when the README did not list one to keep. The stock polkit helper and MariaDB PAM helper keep their SUID bit. forensics-answer.py answers a paste-site upload, an IP hidden in an encoded cron job, a package installed and then removed, a percent-encoded SQL table, a Unix-timestamp date, and a checksum mismatch. Windows (CyberPatriot-Toolkit): an Add/Remove entry with no uninstall command is removed, and clearing a foreign AeDebug debugger also sets Auto to 0.
- Linux, FreeBSD and Windows: the persistence sweep now covers hook directories and registry values it used to skip. Linux removes an unpackaged script in networkd-dispatcher, if-up.d, NetworkManager and dhclient hooks, systemd sleep and shutdown, pm-utils, logrotate, rsyslog, sshrc, and a modprobe install/remove that runs an unpackaged program; it comments an LD_PRELOAD or LD_LIBRARY_PATH that names an unpackaged file or a temp or hidden directory, and clears a file capability on an unpackaged program. FreeBSD removes an unpackaged libmap drop-in and a newsyslog drop-in that runs an unpackaged program, and comments a pam_exec of an unpackaged program, a hosts.allow twist/spawn of one, and a login.access grant of + : ALL : ALL. The stock hosts.allow "ALL : ALL : allow" line is left in place. Windows (CyberPatriot-Toolkit, CP-Extras, Full-Audit) reports and clears an AeDebug debugger that is not a Windows post-mortem debugger, a print processor other than winprint.dll, and an IFEO VerifierDlls value. (pending, PR #22)
- Windows (CP-Extras): Active Setup is a finding only when StubPath is a path outside Windows. A built-in token with no path (`U`, `/UserInstall`) is left alone, so naming ActiveSetup in Fix no longer removes stock components.
- Linux: an obvious password is changed, not only reported. SUID or SGID on a program outside the usual set is removed even when a package owns it. A file capability that can become root (cap_setuid and the same class) is cleared. A skeleton startup line that runs a program from no package is disabled. forensics-answer.py also answers a browser upload host, a host hidden in an autostart command, a bank number in local mail, a package from the compressed apt history, and a file opened from removable media.

## History

### 2026-12-17

- Windows: the apply path now clears the classes a hard image hides outside the usual sweep (a password in an AD description, constrained delegation, a foreign time-provider DLL, DSRM network logon, the DNS query block list, a service failure command, an unknown print monitor, Command Prompt AutoRun, Active Setup, a configured Windows Update server, a cached Group Policy cpassword, an administrators SSH key for a non-local account, and a Bypass execution policy). The forensics report now shows browser-history URLs, those failure commands, and decrypted Group Policy preference passwords, so the questions can be answered from the report.

### 2026-12-17

- Linux: an account with a blank shadow password is locked (`passwd -l`), not only reported. An easy image stayed short of full marks because the script noticed the blank password and left it.
- The read-only audit no longer stops early. `recon.sh` hashes every packaged file, and the FreeBSD full audit and Windows Full-Audit no longer cap the file, password, package, and event-log searches. A semi-finals pass takes as long as the image needs.

### 2026-12-16

- Windows (CyberPatriot-Toolkit): the Group Policy file cleanup keeps a Defender exclusion for the scoring engine (CyberPatriot, CCSClient, Bluefire) instead of removing every policy exclusion. Finding F-WIN-POLEXCL from the independent test suite.
- The `windows` branch is merged into `main`: one branch now holds the Linux, FreeBSD and Windows scripts, and AGENTS.md, the README and this log cover all three. Merge commit.
- Linux/FreeBSD blind-round fixes (PR #14): a world-writable config is tightened instead of refused; plants in login.defs/login.conf, sshd drop-ins, PAM su/sshd, sudo env_keep, systemd generators and drop-ins, udev, APT hooks, ld.so.conf.d, anacron, trojaned ss, late sysctl.d, polkit, autostart, update-motd.d, mozilla.cfg, LibreOffice, Thunderbird and Samba are fixed; new forensics-answer.py solvers; pam_sane accepts @include; apt waits for the dpkg lock and retries a stale index; a package listed to install and remove stops --apply; UPGRADE_MODE=targeted is the default. `952721f`..`47b13fd`

- Docs: added AGENTS.md, CLAUDE.md pointer and this change log; the README-to-config procedures moved out of the Claude skills into normal docs (`docs/config-from-readme-linux.md`); README, catalog and coverage fixed against the scripts.

PRs #7, #8 and #10 merged.

**Linux**
- Debian round: password lists are set by hash so the password-quality check no longer refuses ones that contain the user name; the shadow-copy finder now sees files (it only matched empty ones); a planted Firefox policy removal keeps the pop-up blocker; and new fixes for password hash method, sysctl, extra UFW rules, Firefox policy, nginx, web-root backups, personal-data CSV files, screen lock and unlisted SSH keys. `91c5bb0`
- Credential lists written as `label : user / password` are now caught, and an apt removal that apt cannot solve is reported instead of attempted. `b6d64e0`
- Planted persistence is fixed, not just reported: bad lines in rc.local and shell rc files, sudo/su and PATH hijacks, stray ld.so.preload and pam_exec entries, untrusted apt sources, a planted Firefox policy, system accounts with a shell and no password, and world-readable copies of the password hashes. `581e45a`
- Recursive greps over home and temp skip FIFOs and devices, so one planted FIFO can no longer hang a run. `1a9c9bc`
- Sudoers rules for a single non-admin user are commented out, SUID/SGID is removed from files no package owns, the Debian security source is added when missing, and listener units from no package are removed; recon noise reduced. `c79ebd0`
- recon.sh uses an md5 check of config files instead of a full `dpkg --verify`, which was too slow. `42835b9`
- Unlisted accounts with UID 0 are deleted, and NOPASSWD is taken out of sudoers rules. `d711299`
- Password quality: libpam-pwquality is installed when missing and pwquality.conf is set. `aea75b9`
- Apache directory listing is turned off; password lists, hidden media and netcat are handled; GDM and sshd checks are quieter. `fdf61f3`
- New recon.sh: a read-only survey of what the image author changed, ending with a prioritised findings list. `ed350ba`

**FreeBSD**
- A base package that a vital set needs is reported instead of being deleted and counted as an error. `d06e535`
- pf rules are checked after pf.ko is loaded, and doas.conf is fixed when doas is not installed. `f7b2dfd`
- A jail counts as running only when `jls` lists one (its rc status succeeds even with none). `1203d4c`
- Full audit: X11/ICE socket directories in /tmp and the stock schg flag on /.sujournal and /lib/librt are no longer P1 findings. `1c1cf3f`
- Full audit: security/ libraries pulled in as dependencies are no longer called prohibited. `4ee0ab5`
- Full audit: the password-file search looks at regular files only. `8ec3c4f`
- Full audit: package files are removed from the changed-files list with one join, plus a fast path for package-file checks. `dc01ebb`
- Software audit checksums only security packages, and setup ends with the desktop batch. `8875d50`
- New full-audit.sh: a read-only full audit with prioritised findings. `25cd4ae`
- FreeBSD modules 100-120: persistence and kernel modules, apps and desktop, periodic and updates. `686be93`
- FreeBSD modules 10-50: users and doas, login.conf and passwdqc, sshd, pf/ipfw, rc.conf services. `9376bb1`
- FreeBSD modules 60-90: software, media, permissions and chflags, sysctl/loader/rc.conf. `76c254e`
- FreeBSD base: shared library, config example, runner and parser tests. `e6fe765`

**Docs/tooling**
- The cp-config skill now writes a full config for Debian, Mint, Ubuntu and FreeBSD with every option listed. `3c7d770`
- forensics-answer.py gets FreeBSD branches (sockstat -l, pkg which, /var/cron/tabs, bzip2/xz/zstd logs). `93ecac8`
- New forensics-answer.py: answers Forensics Questions from evidence. `f37ee66`

**Windows**
PR #11 merged into `windows`.

- Windows: domain Group Policy files, DCSync rights, the logon screen's profile, silent uninstallers run one at a time, and shares named in forensics questions. Touches CP-Run, CP-Extras and Forensics-Report. `0617df6`
- Windows: Group Policy files, Default profile, COM-handler tasks, Mozilla and LibreOffice prefs, and more forensics evidence. Touches CP-Run, CP-Extras and Forensics-Report. `9fb3e3e`

PRs #6 and #9 merged.

- Windows BitsJobs (CP-Extras): when this session may not cancel another account's BITS job (batch or remote logon), it is cancelled as SYSTEM, and a job is reported removed only after checking it is gone. `72bb1e2`
- Windows BitsJobs (CP-Extras): finds BITS jobs of any user that run a notification command (persistence that survives reboots), removes them and quarantines the script they run. `4c236b2`
- Windows (CP-Extras, CP-Run, Forensics-Report): new extras for netsh helper DLLs, AppCertDlls, unquoted service paths, services that Everyone or Users may reconfigure, force-installed browser extensions and Office macro settings; DcDirectory also catches Kerberoastable users and user entries on AdminSDHolder; more hardening settings (SafeDllSearchMode, script block logging, WinRM, RDP shadowing, Defender PUA); the forensics report lists events a question names by ID or source. `1890e2b`
- Windows games (CP-Run): game-genre words (puzzle, racer, duel, tycoon and others) are added to the game pattern. `fd6e7f1`
- Full-Audit: more persistence and policy checks, prioritised flags, and a never-touch list. `6930216`
- Windows domain controller (CP-Run): account flags are cleared in one write and checked to have stayed cleared. `4250088`
- Windows forensics (Forensics-Report): answers "which account did the spray guess" from the credential scan. `b25f75b`
- Windows config: PasswordPolicy overrides and SkipSteps. `dde3d0a`

### 2026-12-15

- Chromium-family browser profiles are hardened for every user. `f28f6dd`
- sysctl is set on every network interface and again at each boot; password classes and `obscure` added; minimum password age set per user. `94a588c`
- GDM and LightDM are hardened, admin-only groups are cleaned, and an empty root password is locked. `bcdc453`
- Apache leaks, open Postfix relays and unlisted games are fixed. `630e3bd`
- The Bluefire scoring engine is protected the same way as CyberPatriot's, so an unattended run never disables or removes it. `d95ff8e`
- Stop tracking compiled Python (`__pycache__`), done twice. `32c9724`, `75cc6d1`

### 2026-12-14

- Windows: domain controllers are handled, and the real forensics file layout is read correctly. `f14d958`

### 2026-12-11

PRs #4 and #5 merged.

- Windows Hunt: new Hunt.ps1, a read-only whole-drive sweep for planted files (install-to-boot window), disguised media and programs, games and tools by name, hidden folders, alternate data streams, Recycle Bin, Store apps and browser extensions. `fd9a451`
- Windows Full-Audit: new Full-Audit.ps1, a read-only audit of accounts, AD, security policy, user rights, audit policy, registry hardening, Defender, firewall, services, persistence, network, software, files and logs; findings are listed as FLAGS. `faf04df`
- Windows (CP-Run): the backdoor process scan quarantines the cached path after killing the process (the path is empty once it exits; the step aborted on a DC with chisel running), and the Defender settings read retries while the Defender update window holds it. `0c29d4e`
- Windows games (CP-Run): the game-name pattern covers casual and portable games (bubble shooters, casino/slot, jigsaw, match-3, word search, crossword, racing, zombie); a portable game in Downloads was only listed before. `8403eb3`
- Windows FTP (CP-Run): anonymous FTP logon is turned off on every FTP site whenever an FTP server is installed, even when FTP is not needed. `d2e3e07`
- Windows sharing (CP-Run): `FileSharing = 'off'` keeps the Server service when file or printer sharing is critical or a README share exists; Test-AuditPreview covers the guard. `92c7c8a`
- Windows sharing (CP-Run): `FileSharing = 'off'` removes non-default shares and disables the Server service; yes/no style values are accepted; MSI installs get 25 minutes and a failed LibreOffice upgrade installs fresh. `f4dc649`
- Windows (CP-Run): the backdoor process scan reads each process path once, so a process that exits mid-scan (an uninstaller) no longer aborts the backdoors, autoruns, tasks and listeners step. `26e90d4`
- Windows Forensics-Report: new installed-programs section so a config can list unneeded software such as WinRAR. `7e6ddbb`
- Windows (CP-Run): DISM calls retry when another window holds DISM, and a failed Defender feature read no longer aborts that step. `c79ce19`

### 2026-12-10

PR #3 merged.

- Windows: password minimum length is 14, and the RDP policy blocks drive redirection and ends idle sessions after 30 minutes. `25cf7bd`
- Windows (CP-Run): uninstallers registered with an unquoted path under Program Files (WinRAR) run again. `9cd08f7`
- Windows (CP-Run): Point and Print driver installs are limited to administrators, and CCleaner 7 uninstalls silently. `d903087`
- Windows Forensics-Report: SHA-384, SHA-512 and RIPEMD-160 answers, file-name-only questions, and share name/path questions. `d44f697`
- Windows (CP-Run): README opt-outs: KeepGuest keeps the guest account, and "Internet Explorer" in RequiredApps keeps the IE feature. `a5a79a5`
- Windows (CP-Run, CP-Extras): the real CyberPatriot scoring client (CCSClient) is never touched. `9c50ab4`
- Windows (CP-Run): PuTTY updates directly from the official folder, and FileZilla Server counts as prohibited software. `358c4c1`
- Windows review fixes (CP-Run, Forensics-Report): privileged groups read through ADSI, Store games respect RequiredApps, forensics auto-answers never abort or guess, failed checks never trigger a fix, and more. `91ee66f`

### 2026-12-08

PR #1 merged.

**Windows**
- Windows CP-Extras: opt-in extra findings, shown by the forensics report and `-Audit` and fixed only when named in Fix; rot13, URL and owner forensics answers; DNS hardening is now opt-in. `8561352`
- Faster services, scan, listeners and adapters; IIS and FTP are verified; IFEO appears in the forensics report; DNS zone transfers go off when DNS is critical. `65ee04c`
- Sensitive files: "do not share" credential lists and `*accounts*` file names are caught. `fa11421`
- IIS and FTP: fixed appcmd arguments that PowerShell mangled. `b53b382`
- FTP critical: ftpsvc stays running, anonymous logon is off and basic logon is on for every FTP site. `5cb1819`
- Section timings over 3 seconds are logged to find slow spots. `081ade8`
- Faster run and safe forensics answers. `1308259`
- The final check waits for Defender instead of warning while its scan window is busy. `1d47997`
- Loose game files (for example C:\Games\Pinball\Pinball.exe) are deleted, not only installed games. `6fd4e45`
- WMI: Defender update and scan run after the WMI cleanup, and Wait-Wmi checks every area. `a45a5ec`
- `-Verify` reloads the saved settings one by one on PowerShell 5.1. `7325455`
- Unsigned vendor services in Program Files are reported, not removed. `4c2534e`
- Find-UnknownPrograms filters code files by extension. `2ec77d4`
- Detects script launchers, backdoor services, IFEO and accessibility fakes and script listeners; program verdicts appear in the audit. `809c899`
- LLMNR off, RDP service off when not needed, WMI recovery, and a run that verifies itself (`-Verify`). From a practice image that scored 44 of 46. `d55d16d`
- The System32 read waits until the features window has finished. `9bd5728`
- The audit previews what the run will remove, and the reports say what was removed (first full run on a Windows 11 practice image scored 47 of 47). `daedac0`
- Forensics Questions are answered automatically, before any fix. `fc3b393`
- Covers what the first server run missed, and adds a CP-Run menu. `ef193f3`
- Automates the steps that were left for a person: KeepPasswords, folder permission repair, File and Printer Sharing when critical, and quarantine of scripts a removed task launched. `6bd36a0`
- Fewer false alarms on the Server 2022 run. `307b1a7`
- Forensics-Report: faster indexing with progress, and file contents are decoded. `b467ecb`
- New Forensics-Report.ps1: a read-only evidence report for each forensics question. `c811c55`
- The Bluefire scoring engine is protected, and a Corrin & Vale server config is added. `ca3378f`

**Docs/tooling**
- cp-config-windows skill: one-paste rounds, Fix list, and forensics rules learned from practice rounds; README fast-round section. `f86abce`
- README and TODO: test status from blind rounds, forensics example handling, speed notes. `de34929`
- Example config: multi-part forensics answers. `88b36dc`
- TODO: app updates, random apps and games, malicious files and backdoors. `d8b72bd`

### 2026-12-03

- CP-Run makes `-Config` an absolute path before the elevated relaunch (PR #1, merged 2026-12-08). `be1c79a`

### 2026-11-13

- Added the config-driven Windows scripts under windows/ (untested). `0cf170f`

### 2026-11-12

- Added the cp-config skill, which builds config.conf from an image README. `8edcec2`
- First release: CyberPatriot Linux hardening scripts for Ubuntu, Mint and Debian. `d177454`

## How to add an entry

- Add one line under today's date in the same commit as the change. Create the date heading if it is missing, newest date on top.
- Use plain words: say what changed and what it fixes on a real image.
- Put the short commit hash at the end after the change is merged. Before that, put the PR number instead.
- Keep unmerged work under Pending, marked "(pending, PR #N)". Move it into History when it is merged.
- No IPs, hostnames, passwords or competition data.
- No AI-tool mentions or co-author lines.
- For a Windows-script change, also say which of CP-Run, CP-Extras, Full-Audit, Forensics-Report or Hunt it touches.
- Group a busy date (more than about 6 lines) under **Linux**, **FreeBSD**, **Windows** and **Docs/tooling**.
