#!/usr/bin/env bash
# lib/apps/files-sync.sh, Pure-FTPd on Debian and Ubuntu (one file for each option), with the real server: weak options are
# repaired, the wrapper takes them, the server starts, users get in and strangers do not. FreeBSD's one-file settings are
# done and tested elsewhere (50-services.sh).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need pure-ftpd pure-ftpd; apps_need curl curl; apps_need openssl openssl
# The server gives up in a container that lacks two of the rights it asks for (sys_nice, dac_read_search); it needs neither here.
apps_need tcc tcc libc6-dev; echo 'int cap_set_proc(void *c) { return 0; }' >"$HW/cap.c"; tcc -shared -o /usr/local/lib/qa-cap.so "$HW/cap.c"
D=/etc/pure-ftpd; O=$D/conf; cp -a $D "$HW/stock"
useradd -m -s /bin/bash qamia; echo 'qamia:Qa-Wolke-4711' | chpasswd; echo hello >/home/qamia/note.txt; chown qamia: /home/qamia/note.txt
id ftp >/dev/null 2>&1 || useradd -r -m -d /srv/ftp ftp
FTPHOME=$(getent passwd ftp | cut -d: -f6); mkdir -p "$FTPHOME"; echo free >"$FTPHOME/public.txt"; chown ftp "$FTPHOME"; chmod 755 "$FTPHOME"
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/qa-upload; chmod 755 /usr/local/bin/qa-upload
opt() { printf '%s\n' "$2" >$O/$1; chmod 644 $O/$1; }
val() { grep -vE '^[[:space:]]*(#|$)' $O/$1 2>/dev/null | head -1; }
get() { curl -sS -m 10 "$@" 2>/dev/null; }
stock() { rm -rf $D; cp -a "$HW/stock" $D; }
weak() {
  stock; opt NoAnonymous $'# who may log in\nno'; opt AnonymousCanCreateDirs yes; opt AnonymousCantUpload no; opt AllowAnonymousFXP yes; opt AllowUserFXP on; opt AllowDotFiles 1
  opt MinUID 1; opt Umask '000 000'; opt LimitRecursion '-1 -1'; opt MaxClientsPerIP 5000; opt MaxIdleTime 0; opt SyslogFacility none; rm -f $O/AltLog
  opt TLSCipherSuite ALL:eNULL; opt CallUploadScript yes; sed -i 's,^UPLOADSCRIPT=.*,UPLOADSCRIPT=/usr/local/bin/qa-upload,' /etc/default/pure-ftpd-common
  printf 'qav:x:1500:1500::/home/qamia/./::::::::::::\n' >$D/pureftpd.passwd; chmod 666 $D/pureftpd.passwd $O/MinUID; printf 'MYSQLPassword qa-db-Pfirsich\nMYSQLCrypt      cleartext\nMYSQLDefaultUID 0\n' >$D/db/mysql.conf; chmod 644 $D/db/mysql.conf; }
# As its start script does: with an upload script the server waits until pure-uploadscript reads from its pipe.
hook() { svc_hook pure-ftpd 'for i in 1 2 3 4 5 6; do ss -H -lnt | grep -q ":21 " || break; sleep 0.5; done; pkill -f pure-uploadscript; mkdir -p /var/run/pure-ftpd; s=$(sed -n "s/^UPLOADSCRIPT=//p" /etc/default/pure-ftpd-common | tr -d "\"")
  [ -z "$s" ] || (while ! [ -p /var/run/pure-ftpd.upload.pipe ]; do sleep 0.2; done; sleep 0.5; exec /usr/sbin/pure-uploadscript -r "$s") & LD_PRELOAD=/usr/local/lib/qa-cap.so /usr/sbin/pure-ftpd $(/usr/sbin/pure-ftpd-wrapper --show-options | sed "s/ -B\b//") & echo $! >$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.5; ss -H -lnt | grep -q ":21 " && break; done; kill -0 $!'; "$FAKE/svc-do" restart pure-ftpd; }
files() { ls $O/* $D/pureftpd.passwd $D/db/mysql.conf /etc/default/pure-ftpd-common /etc/ssl/private/pure-ftpd.pem 2>/dev/null; echo $O/ChrootEveryone $O/ProhibitDotFilesWrite $O/AltLog $O/TLS; }

apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(pure-ftpd)'; weak; svc pure-ftpd; hook
eq "the weak server runs and takes files from strangers" "free 0" "$(get ftp://127.0.0.1/public.txt) $(get -T /etc/hostname ftp://127.0.0.1/up1 >/dev/null; echo $?)"
# shellcheck disable=SC2046
app_cycle $(files)
eq "no strangers, and it is said at the end too" "yes 1 1" "$(val NoAnonymous) $(has 'anonymous FTP is switched off here') $(grep -c PUREFTPD_ANONYMOUS "$HW"/state/cp-warn-t$((N_RUN-1)).txt)"
eq "the comment in the file stays" "# who may log in" "$(head -1 $O/NoAnonymous)"
eq "rights for strangers off" "no yes no no no" "$(val AnonymousCanCreateDirs) $(val AnonymousCantUpload) $(val AllowAnonymousFXP) $(val AllowUserFXP) $(val AllowDotFiles)"
eq "system accounts out, umask, limits" "1000|133 022|10000 8|10|15" "$(val MinUID)|$(val Umask)|$(val LimitRecursion)|$(val MaxClientsPerIP)|$(val MaxIdleTime)"
eq "logging back" "ftp clf:/var/log/pure-ftpd/transfer.log" "$(val SyslogFacility) $(val AltLog)"
eq "home lock, dot files" "yes yes" "$(val ChrootEveryone) $(val ProhibitDotFilesWrite)"
eq "ciphers" HIGH "$(val TLSCipherSuite)"
eq "no foreign program for uploads" "no |" "$(val CallUploadScript) |$(sed -n 's/^UPLOADSCRIPT=//p' /etc/default/pure-ftpd-common | tr -d '"')"
eq "password files private, options only written by root" "640 640 644" "$(/usr/bin/stat -c %a $D/pureftpd.passwd) $(/usr/bin/stat -c %a $D/db/mysql.conf) $(/usr/bin/stat -c %a $O/MinUID)"
eq "no certificate: TLS is only reported" "1 " "$(has 'passwords travel unencrypted') $(val TLS)"
eq "database accounts: clear text and root are reported" "1 1" "$(has 'stored in clear text (Crypt cleartext)') $(has 'the rights of root (DefaultUID 0)')"
eq "the wrapper takes it" 0 "$(/usr/sbin/pure-ftpd-wrapper --show-options >/dev/null 2>&1; echo $?)"
eq "a user logs in" hello "$(get -u qamia:Qa-Wolke-4711 ftp://127.0.0.1/note.txt)"
eq "the root folder is the home" 0 "$(get -u qamia:Qa-Wolke-4711 ftp://127.0.0.1//etc/passwd | grep -c root)"
eq "strangers are out" "" "$(get ftp://127.0.0.1/public.txt)"
eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Wolke|Pfirsich')"

# the README keeps anonymous downloads; a certificate is there; a web site is edited over FTP
apps_conf 'PUREFTPD_ANONYMOUS="yes"' 'REQUIRED_SERVICES=(pure-ftpd apache2)'; weak
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=qa -keyout /tmp/k -out /tmp/c 2>/dev/null; mkdir -p /etc/ssl/private; cat /tmp/k /tmp/c >/etc/ssl/private/pure-ftpd.pem; chmod 644 /etc/ssl/private/pure-ftpd.pem
"$FAKE/svc-do" restart pure-ftpd; : >"$SD/calls"
# shellcheck disable=SC2046
app_cycle $(files)
eq "kept: strangers read and do not write" "free 1 no" "$(get ftp://127.0.0.1/public.txt) $(get -T /etc/hostname ftp://127.0.0.1/up2 >/dev/null; echo $(( $? > 0 ))) $(val NoAnonymous)"
eq "certificate there: encryption offered, both kinds of clients get in" "1 hello hello" "$(val TLS) $(get -u qamia:Qa-Wolke-4711 ftp://127.0.0.1/note.txt) $(get -k --ssl-reqd -u qamia:Qa-Wolke-4711 ftp://127.0.0.1/note.txt)"
eq "key private" 640 "$(/usr/bin/stat -c %a /etc/ssl/private/pure-ftpd.pem)"
eq "with Apache required hidden files (.htaccess) may be uploaded" "" "$(val ProhibitDotFilesWrite)"

# things that would lock somebody out are reported
weak; printf 'qaweb:x:33:33::/var/www/./::::::::::::\n' >>$D/pureftpd.passwd; mkdir -p /srv/qashare; ln -sfn /srv/qashare /home/qamia/share; opt AnonymousOnly yes; opt MaxClientsPerIP 0; opt TrustedGID 100; apps_conf 'PUREFTPD_ANONYMOUS="no"'; app_run --apply
eq "virtual user of a system account: MinUID stays" "1 1" "$(val MinUID) $(has '(qaweb) may belong to a system account')"
eq "a group that is not locked in: reported" 1 "$(has 'members of the group with the number 100')"
eq "a limit the server refuses to start with" 10 "$(val MaxClientsPerIP)"
eq "link out of a home: no lock" " 1" "$(val ChrootEveryone) $(has '/home/qamia/share')"
eq "a server only for strangers keeps them" "no 1 1" "$(val NoAnonymous) $(has 'anonymous logins only') $(grep -c yes $O/AnonymousCantUpload)"
rm -f /home/qamia/share

weak; printf '192.0.2.8 - qamia [06/Nov/2026:10:00:00 -0000] "PUT /srv/qaweb/index.html" 200 12\n192.0.2.8 - qamia [06/Nov/2026:10:00:00 -0000] "GET /home/qamia/note.txt" 200 12\n' >/var/log/pure-ftpd/transfer.log; opt AltLog clf:/var/log/pure-ftpd/transfer.log; app_run --apply
eq "transfers outside a home: no lock" " 1" "$(val ChrootEveryone) $(has 'are in use (/srv/qaweb)')"; rm -f /var/log/pure-ftpd/transfer.log

# the package's own files
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(pureftpd)'; stock; rm -f /etc/ssl/private/pure-ftpd.pem; svc pure-ftpd; hook
# shellcheck disable=SC2046
app_cycle $(files)
eq "stock: the home lock and the dot files are new, nothing else" "Only in $O: ChrootEveryone
Only in $O: ProhibitDotFilesWrite" "$(diff -r "$HW/stock" $D | LC_ALL=C sort)"
apps_conf 'FTP_CHROOT="no"'; stock; app_run --apply; eq "FTP_CHROOT=no" "" "$(val ChrootEveryone)"
apps_conf 'PUREFTPD_FIX="no"'; weak; app_run --apply; eq "PUREFTPD_FIX=no only reports" "no 1" "$(val NoAnonymous) $(has 'PUREFTPD_FIX=no')"

# the packages with a database have services of other names
"$FAKE/svc-do" stop pure-ftpd; apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(pure-ftpd-mysql)'; weak; svc pure-ftpd-mysql 21; app_run --apply
eq "the service of the MySQL package is restarted" "yes 1" "$(val NoAnonymous) $(svc_calls | grep -c '^restart pure-ftpd-mysql$')"
# an account below 1000 that somebody logs in with
stock; useradd -r -m -s /bin/bash qasys; echo 'qasys:Qa-Wolke-4711' | chpasswd; opt MinUID 0; app_run --apply
eq "a system account with a password and a shell: not locked out, but root is" "1 1" "$(val MinUID) $(has 'with a password may log in (qasys)')"
usermod -s /usr/sbin/nologin qasys; opt MinUID 1; app_run --apply; eq "without a shell it does not count" 1000 "$(val MinUID)"; userdel -r qasys 2>/dev/null
apps_env linux files-sync; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Pure-FTPd is installed but not in REQUIRED_SERVICES')"
apps_end
