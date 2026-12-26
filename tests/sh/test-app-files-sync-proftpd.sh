#!/usr/bin/env bash
# lib/apps/files-sync.sh, ProFTPD, with the real server: weak settings in proftpd.conf and conf.d are repaired on a stand-in
# Linux and a stand-in FreeBSD, the server accepts them, starts and lets the right people in; stock files need next to nothing.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need proftpd proftpd-core proftpd-mod-crypto curl openssl; apps_need curl curl
cp -r /etc/proftpd "$HW/stock"; id proftpd >/dev/null || useradd -r proftpd
useradd -m -s /bin/bash qamia; echo 'qamia:Qa-Wolke-4711' | chpasswd; echo hello >/home/qamia/note.txt; chown qamia: /home/qamia/note.txt
FTPHOME=$(getent passwd ftp | cut -d: -f6); mkdir -p "$FTPHOME/incoming"; echo free >"$FTPHOME/public.txt"; chown ftp "$FTPHOME/incoming"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=qa -keyout /etc/ssl/qa.key -out /etc/ssl/qa.crt 2>/dev/null
echo drop >"$HW/up"
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/qa-hook; chmod 755 /usr/local/bin/qa-hook
anon() { cat <<'X'
<Anonymous ~ftp>
  User ftp
  Group nogroup
  UserAlias anonymous ftp
  RequireValidShell off
  <Directory incoming>
    Umask 000
    <Limit READ WRITE>
      AllowAll
    </Limit>
  </Directory>
</Anonymous>
X
}
weak() { # main file, extra file, kind of system
  if [[ $3 == linux ]]; then cp "$HW/stock/proftpd.conf" "$1"; sed -i -E 's/^User .*/User root/; s/^Group .*/Group root/; s/^MaxInstances .*/MaxInstances none/; s,^(Transfer|System)Log .*,\1Log none,; s/^DelayEngine on/DelayEngine off/; s/^Umask .*/Umask 000/' "$1"
  else cat >"$1" <<'X'
# the lines of the port's sample file
ServerName			"ProFTPD Default Installation"
ServerType			standalone
DefaultServer			on
ScoreboardFile		/var/run/proftpd/proftpd.scoreboard
Port				21
UseIPv6				on
Umask				000
MaxInstances			none
CommandBufferSize	512
User				root
Group				wheel
#DefaultRoot ~
AllowOverwrite		on
TransferLog none
<Limit SITE_CHMOD>
  DenyAll
</Limit>
Include /usr/local/etc/proftpd.d/
X
    sed -i 's/wheel/root/' "$1"
  fi
  { [[ $3 == linux ]] || cat "$HW/stock/modules.conf"
    cat <<'X'
RootLogin on   
AllowForeignAddress on
UseFtpUsers off
RequireValidShell off
ServerIdent on "ProFTPD 1.3.5 ready"
MaxLoginAttempts 100
SyslogLevel emerg
DebugLevel 9
AllowLogSymlinks on
Trace DEFAULT:20 \
  auth:20
LoadModule mod_tls.c
<IfModule mod_tls.c>
  TLSEngine on
  TLSProtocol SSLv23
  TLSCipherSuite ALL:aNULL:eNULL
  TLSOptions NoSessionReuseRequired AllowClientRenegotiations
  TLSRSACertificateFile /etc/ssl/qa.crt
  TLSRSACertificateKeyFile /etc/ssl/qa.key
</IfModule>
<IfModule mod_exec.c>
  ExecEngine on
  ExecOnConnect /usr/local/bin/qa-hook %a
  ExecOnExit /bin/true
</IfModule>
<IfModule mod_ctrls_admin.c>
  AdminControlsACLs all allow user *
</IfModule>
X
    anon; } >"$2"
  chmod 644 "$1" "$2" /etc/ssl/qa.key; chmod 666 "$2"; }
get() { curl -sS -m 10 "$@" 2>/dev/null; }
# the server detaches itself: its process id is in the file it writes
hook() { svc_hook proftpd "for i in 1 2 3 4 5 6; do ss -H -lnt | grep -q ':21 ' || break; sleep 0.5; done; mkdir -p /run/proftpd /var/run/proftpd; proftpd -n -c $1 >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart proftpd; }

for sys in linux freebsd; do
  apps_env $sys files-sync; apps_conf 'REQUIRED_SERVICES=(proftpd)'
  if [[ $sys == linux ]]; then C=/etc/proftpd/proftpd.conf X=/etc/proftpd/conf.d/site.conf; printf 'OPTIONS="-d 9"\n' >/etc/default/proftpd
  else C=/usr/local/etc/proftpd.conf X=/usr/local/etc/proftpd.d/site.conf; mkdir -p /usr/local/etc/proftpd.d; _stand_in pkg 'echo /bin/true'; printf 'proftpd_enable="YES"\nproftpd_flags="-d 9"\n' >/etc/rc.conf; fi
  weak $C $X $sys; svc proftpd; hook $C
  eq "the weak server runs and takes files from strangers" "free 0" "$(get ftp://127.0.0.1/public.txt) $(get -T "$HW/up" ftp://127.0.0.1/incoming/up1 >/dev/null; echo $?)"
  app_cycle $C $X /etc/ssl/qa.key /etc/default/proftpd /etc/rc.conf
  acct=proftpd; [[ $sys == freebsd ]] && acct=nobody
  eq "not root" "$acct nogroup" "$(app_v User $C) $(app_v Group $C)"
  eq "limits, umask" "30 022 3" "$(app_v MaxInstances $C) $(app_v Umask $C) $(app_v MaxLoginAttempts $X)"
  eq "no root, no FXP, ftpusers counts" "off off on" "$(app_v RootLogin $X) $(app_v AllowForeignAddress $X) $(app_v UseFtpUsers $X)"
  eq "no log over a link" off "$(app_v AllowLogSymlinks $X)"
  eq "accounts without a shell: only told" "off 1" "$(app_v RequireValidShell $X) $(has 'RequireValidShell off')"
  eq "the version is not told" off "$(app_v ServerIdent $X)"
  eq "TLS" "TLSv1.2 TLSv1.3|HIGH:!aNULL:!MD5:!3DES|NoSessionReuseRequired" "$(app_v TLSProtocol $X)|$(app_v TLSCipherSuite $X)|$(app_v TLSOptions $X)"
  eq "transfers logged again" 0 "$(grep -cE '^TransferLog none' $C)"
  eq "a foreign program is not run, one of a package stays" "0 1" "$(grep -c '^ *ExecOnConnect' $X) $(grep -c '^ *ExecOnExit /bin/true' $X)"
  eq "nobody but root controls it" 0 "$(grep -c '^ *AdminControlsACLs' $X)"
  eq "trace lines off, both halves" "0 0" "$(grep -c '^Trace' $X) $(grep -c '^ *auth:20' $X)"
  eq "no debug option" 0 "$(cat /etc/default/proftpd /etc/rc.conf 2>/dev/null | grep -c -- '-d 9')"
  eq "no anonymous block, and it is said at the end too" "0 1 1" "$(grep -c '^<Anonymous' $X) $(has 'anonymous FTP is switched off here') $(grep -c 'PROFTPD_ANONYMOUS' "$HW"/state/cp-warn-t$((N_RUN-1)).txt)"
  eq "users stay in their home" "~" "$(app_v DefaultRoot $C)"
  eq "key private, settings only written by root" "640 root:root 644 root:root" "$(mode /etc/ssl/qa.key) $(mode $X)"
  eq "proftpd accepts it" 0 "$(proftpd -t -c $C >/dev/null 2>&1; echo $?)"
  eq "a user logs in, encrypted and not" "hello hello" "$(get -u qamia:Qa-Wolke-4711 ftp://127.0.0.1/note.txt) $(get -k --ssl-reqd -u qamia:Qa-Wolke-4711 ftp://127.0.0.1/note.txt)"
  eq "TLS 1.1 is refused" 1 "$(get -k --ssl-reqd --tls-max 1.1 --ciphers DEFAULT@SECLEVEL=0 -u qamia:Qa-Wolke-4711 ftp://127.0.0.1/note.txt >/dev/null; echo $(( $? > 0 )))"
  eq "the root folder is the home" 0 "$(get -u qamia:Qa-Wolke-4711 ftp://127.0.0.1//etc/passwd | grep -c root)"
  eq "strangers are out" "" "$(get ftp://127.0.0.1/public.txt)"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -c Wolke)"

  # the README keeps anonymous downloads
  apps_conf 'PROFTPD_ANONYMOUS="yes"'; weak $C $X $sys; "$FAKE/svc-do" restart proftpd; : >"$SD/calls"; app_cycle $C $X
  eq "kept: strangers read, also in the drop box" "free drop" "$(get ftp://127.0.0.1/public.txt) $(get ftp://127.0.0.1/incoming/up1)"
  eq "kept: strangers do not write" "1 1" "$(get -T "$HW/up" ftp://127.0.0.1/incoming/up2 >/dev/null; echo $(( $? > 0 ))) $(get -T "$HW/up" ftp://127.0.0.1/up3 >/dev/null; echo $(( $? > 0 )))"
  apps_conf 'PROFTPD_ANON_UPLOAD="yes"'; weak $C $X $sys; app_run --apply
  eq "kept with uploads: the drop box works" 0 "$(get -T "$HW/up" ftp://127.0.0.1/incoming/up4 >/dev/null; echo $?)"

  # a folder outside the homes is in use
  weak $C $X $sys; mkdir -p /srv/qashare; ln -sfn /srv/qashare /home/qamia/share; app_run --apply
  eq "a link out of a home: not locked in, reported" "0 1" "$(grep -c '^ *DefaultRoot' $C) $(has '/home/qamia/share')"; rm -f /home/qamia/share
  weak $C $X $sys; printf 'Fri Nov  6 10:00:00 2026 0 192.0.2.8 12 /srv/qaweb/index.html b _ i r qamia ftp 0 * c\nFri Nov  6 10:00:00 2026 0 192.0.2.8 12 /home/qamia/note.txt b _ o r qamia ftp 0 * c\n' >/var/log/xferlog; app_run --apply
  eq "transfers outside a home: not locked in, reported" "0 1" "$(grep -c '^ *DefaultRoot' $C) $(has 'are in use (/srv/qaweb')"; rm -f /var/log/xferlog
  "$FAKE/svc-do" stop proftpd; apps_stop; sleep 0.5
done

# files of the packages
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(ftp)'; rm -rf /etc/proftpd /etc/default/proftpd; cp -r "$HW/stock" /etc/proftpd; svc proftpd; hook /etc/proftpd/proftpd.conf
app_cycle /etc/proftpd/proftpd.conf /etc/proftpd/modules.conf
eq "stock file: only the home lock and no empty passwords are new" "> AllowEmptyPasswords off
> DefaultRoot ~" "$(diff "$HW/stock/proftpd.conf" /etc/proftpd/proftpd.conf | grep '^[<>]' | LC_ALL=C sort)"
eq "stock file: the other files stay" "" "$(diff -r "$HW/stock" /etc/proftpd | grep '^Only\|modules')"

# blocks for virtual hosts, guests with a password, settings with a database password, a README account in /etc/ftpusers
C=/etc/proftpd/proftpd.conf; cp "$HW/stock/proftpd.conf" $C
cat >>$C <<'X'
<VirtualHost 127.0.0.2>
  Port 2121
  <Anonymous ~qamia>
    User qamia
    Group qamia
    AnonRequirePassword on
  </Anonymous>
</VirtualHost>
UseFtpUsers off
UserPassword qamia $1$EsnXxyD6$tsO2YwTAT/Tl5u1NYPHIw1
DefaultRoot / staff
X
chmod 644 $C; [[ -f /etc/ftpusers ]] && cp /etc/ftpusers "$HW/fu"; echo qamia >>/etc/ftpusers; app_run --apply
eq "beside virtual hosts new settings go to <Global>" 1 "$(tail -4 $C | grep -c '<Global>')"
eq "a guest account with a password stays" "1 0" "$(grep -c '^  <Anonymous ~qamia>' $C) $(has 'anonymous FTP is switched off')"
eq "UseFtpUsers left, because it would lock out a person" "off 1" "$(app_v UseFtpUsers $C) $(has "names people's accounts (qamia)")"
eq "password hash in the settings: private" 640 "$(/usr/bin/stat -c %a $C)"
eq "a lock with an exception for a group stays, the virtual host gets one too" "1 ~" "$(grep -c '^DefaultRoot / staff' $C) $(app_v DefaultRoot $C)"
eq "proftpd accepts it" 0 "$(proftpd -t -c $C >/dev/null 2>&1; echo $?)"
[[ -f $HW/fu ]] && cp "$HW/fu" /etc/ftpusers || rm -f /etc/ftpusers

# a home lock that is there for one virtual host only, and in a block of a module that is not loaded
cp "$HW/stock/proftpd.conf" $C; sed -i '/^[[:space:]]*LoadModule mod_tls\.c/d' /etc/proftpd/modules.conf
cat >>$C <<'X'
<VirtualHost 127.0.0.1>
  Port 2121
  DefaultRoot ~
</VirtualHost>
<VirtualHost 127.0.0.1>
  Port 2122
</VirtualHost>
<IfModule mod_tls.c>
  TLSEngine on
  TLSRequired on
  DefaultRoot ~
</IfModule>
<IfModule !mod_core.c>
  DefaultRoot ~
</IfModule>
X
rootdir() { local p; for p in 21 2121 2122; do get -u qamia:Qa-Wolke-4711 "ftp://127.0.0.1:$p//etc/passwd" | grep -c '^root:'; done | paste -sd' ' -; }
"$FAKE/svc-do" restart proftpd; eq "before: only one of the three servers has a lock" "1 0 1" "$(rootdir)"
: >"$SD/calls"; app_cycle $C
eq "every server has the home lock" "0 0 0" "$(rootdir)"
eq "TLS of a module that is not loaded: told, and no setting the server refuses" "1 0" "$(has 'passwords travel unencrypted') $(has 'refused and put back')"

# SFTP on a port of its own
cp "$HW/stock/proftpd.conf" $C; rm -f /etc/proftpd/conf.d/site.conf; openssl genrsa -traditional -out /etc/proftpd/qa_host_key 2048 2>/dev/null || openssl genrsa -out /etc/proftpd/qa_host_key 2048 2>/dev/null; chmod 600 /etc/proftpd/qa_host_key
cat >>$C <<'X'
LoadModule mod_sftp.c
SFTPPassPhraseProvider /usr/local/bin/qa-hook
<VirtualHost 127.0.0.1>
  Port 2222
  SFTPEngine on
  SFTPOptions AllowInsecureLogin IgnoreSFTPSetPerms AllowWeakDH
  SFTPCiphers none aes256-ctr 3des-cbc
  SFTPDigests hmac-md5 none hmac-sha2-256
  SFTPHostKey /etc/proftpd/qa_host_key
</VirtualHost>
X
"$FAKE/svc-do" restart proftpd; eq "the weak SFTP server lets a user in" hello "$(get -k -u qamia:Qa-Wolke-4711 sftp://127.0.0.1:2222/home/qamia/note.txt)"
: >"$SD/calls"; app_cycle $C
eq "SFTP: options, ciphers and checksums that weaken it out" "IgnoreSFTPSetPerms|aes256-ctr|hmac-sha2-256" "$(app_v SFTPOptions $C)|$(app_v SFTPCiphers $C)|$(app_v SFTPDigests $C)"
eq "the program that knows the key's password: only told" "1 1" "$(grep -c '^SFTPPassPhraseProvider' $C) $(has 'SFTPPassPhraseProvider runs /usr/local/bin/qa-hook as root')"
eq "the user gets in over SFTP, locked into the home" "hello 0" "$(get -k -u qamia:Qa-Wolke-4711 sftp://127.0.0.1:2222/note.txt) $(get -k -u qamia:Qa-Wolke-4711 sftp://127.0.0.1:2222/etc/passwd | grep -c root)"

# The README's own limits and switches: higher limits (or none) come down, a lower one stays, the log folder closes.
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(proftpd)' 'PROFTPD_MAX_CLIENTS="20"' 'PROFTPD_MAX_CLIENTS_PER_HOST="3"' 'PROFTPD_TIMEOUT_IDLE="300"' 'PROFTPD_ALLOW_OVERWRITE="no"' 'PROFTPD_REQUIRE_SHELL="yes"'
rm -rf /etc/proftpd /etc/default/proftpd; cp -r "$HW/stock" /etc/proftpd; C=/etc/proftpd/proftpd.conf L=/etc/proftpd/conf.d/limits.conf
printf 'MaxClients 100\nMaxClientsPerHost none\nTimeoutIdle 0\nAllowOverwrite on\nRequireValidShell off\n' >$L
mkdir -p /var/log/proftpd; chmod 777 /var/log/proftpd; svc proftpd
app_cycle $C $L
eq "the README's limits" "20 3 300" "$(app_v MaxClients $L) $(app_v MaxClientsPerHost $L) $(app_v TimeoutIdle $L)"
eq "no overwriting, a real shell needed" "off on" "$(app_v AllowOverwrite $L) $(app_v RequireValidShell $L)"
eq "the stock file's own lines follow" "0 0" "$(grep -ciE '^[[:space:]]*(AllowOverwrite[[:space:]]+on|TimeoutIdle[[:space:]]+[0-9]{4})' $C) $(grep -ciE '^[[:space:]]*RequireValidShell[[:space:]]+off' $C)"
eq "log folder closed to others" 755 "$(stat -c %a /var/log/proftpd)"
eq "the server takes the result" 0 "$(proftpd -t -c $C >"$HW/ptest" 2>&1; r=$?; (( r )) && sed "s/^/  proftpd -t: /" "$HW/ptest" | tail -4; echo $r)"
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(proftpd)' 'PROFTPD_MAX_CLIENTS="20"' 'PROFTPD_TIMEOUT_IDLE="300"'
rm -rf /etc/proftpd; cp -r "$HW/stock" /etc/proftpd; printf 'MaxClients 10\nTimeoutIdle 120\n' >$L; svc proftpd
app_run --apply; eq "a lower limit stays" "10 120" "$(app_v MaxClients $L) $(app_v TimeoutIdle $L)"
# The largest README number that fits in one pattern (10000) is used; one above it (100000) is reported, not used.
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(proftpd)' 'PROFTPD_MAX_CLIENTS="10000"' 'PROFTPD_TIMEOUT_IDLE="100000"'
rm -rf /etc/proftpd; cp -r "$HW/stock" /etc/proftpd; printf 'MaxClients 20000
TimeoutIdle 0
' >$L; svc proftpd
app_run --apply; eq "10000 used, 100000 reported (the stock rule still ends TimeoutIdle 0)" "10000 600 1" "$(app_v MaxClients $L) $(app_v TimeoutIdle $L) $(has "'100000' for TimeoutIdle is not a whole number from 1 to 10000")"
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(proftpd)'
rm -rf /etc/proftpd; cp -r "$HW/stock" /etc/proftpd; printf 'MaxClients 100\nAllowOverwrite on\nRequireValidShell off\n' >$L; svc proftpd
app_run --apply; eq "without README values: no limit, overwrite or shell change" "100 on off 1" "$(app_v MaxClients $L) $(app_v AllowOverwrite $L) $(app_v RequireValidShell $L) $(has 'RequireValidShell off')"

apps_conf 'PROFTPD_FIX="no"'; weak $C /etc/proftpd/conf.d/site.conf linux; a=$(_state $C /etc/proftpd/conf.d/site.conf); app_run --apply; eq "PROFTPD_FIX=no only reports" "$a" "$(_state $C /etc/proftpd/conf.d/site.conf)"
apps_env linux files-sync; app_run --audit; eq "not required: not reviewed" 1 "$(has 'ProFTPD is installed but not in REQUIRED_SERVICES')"
apps_end
