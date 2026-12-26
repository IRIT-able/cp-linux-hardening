#!/usr/bin/env bash
# lib/apps/mail.sh, ClamAV with the real clamd: root as its account, a planted command for every virus, scanning switched off and no
# log are repaired on a stand-in Linux and a stand-in FreeBSD; clamd starts, runs as clamav and still finds a file. The
# signature is one of our own, so nothing is downloaded; freshclam's settings are only read by it, it does not run.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30   # seconds; a busy machine starts the real program slowly
apps_need clamd clamav-daemon clamav-freshclam clamdscan clamav
apps_need clamdscan clamdscan; cp /etc/clamav/clamd.conf "$HW/clamd"; cp -p /etc/clamav/freshclam.conf "$HW/freshclam"
echo 'a harmless test text' >/srv/qa-sample; chmod 644 /srv/qa-sample; SIG="$(md5sum </srv/qa-sample | cut -d' ' -f1):$(wc -c </srv/qa-sample):Qa.Sample"
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/qa-event; chmod 755 /usr/local/bin/qa-event; cp /usr/local/bin/qa-event /usr/local/bin/qa-wanted
knows() { clamconf -g clamd.conf 2>/dev/null | grep -q "$1"; }

for sys in linux freebsd; do
  apps_env $sys mail; U=(clamav-daemon clamav-freshclam) C=/etc/clamav/clamd.conf F=/etc/clamav/freshclam.conf DB=/var/lib/clamav SOCK=/var/run/clamav/clamd.ctl
  [[ $sys == freebsd ]] && { U=(clamav_clamd clamav_freshclam) C=/usr/local/etc/clamd.conf F=/usr/local/etc/freshclam.conf DB=/var/db/clamav SOCK=/var/run/clamav/clamd.sock; mkdir -p /usr/local/etc; }
  apps_conf "REQUIRED_SERVICES=(${U[0]})" 'MAIL_KEEP_PROGRAMS=(/usr/local/bin/qa-wanted)'
  mkdir -p $DB /var/run/clamav /var/log/clamav; chown clamav:clamav $DB /var/run/clamav /var/log/clamav; echo "$SIG" >$DB/qa.hdb; rm -f /var/log/clamav/*
  if [[ $sys == linux ]]; then
    sed -E 's/^User .*/User root/; s/^(ScanMail|ScanArchive|ScanPDF|PhishingSignatures) .*/\1 false/; s/^(Debug|LeaveTemporaryFiles) .*/\1 true/; s/^MaxScanSize .*/MaxScanSize 0/; s/^MaxFiles .*/MaxFiles 0/; /^LogFile /d; s/^EnableShutdownCommand .*/EnableShutdownCommand true/' "$HW/clamd" >$C
    sed -E 's/^DatabaseOwner .*/DatabaseOwner root/; s/^Checks .*/Checks 0/; s/^TestDatabases .*/TestDatabases no/; s,^UpdateLogFile .*,UpdateLogFile /dev/null,' "$HW/freshclam" >$F
  else
    # the settings the port's sample files have
    printf 'PidFile /var/run/clamav/clamd.pid\nDatabaseDirectory /var/db/clamav\nLocalSocket /var/run/clamav/clamd.sock\nFixStaleSocket yes\nUser root\nScanMail no\nScanArchive no\nScanPDF no\nPhishingSignatures no\nDebug yes\nLeaveTemporaryFiles yes\nMaxScanSize 0\nMaxFiles 0\n' >$C
    printf 'DatabaseDirectory /var/db/clamav\nUpdateLogFile /var/log/clamav/freshclam.log\nDatabaseOwner root\nDatabaseMirror database.clamav.net\nChecks 0\nTestDatabases no\nNotifyClamd /usr/local/etc/clamd.conf\n' >$F; fi
  printf 'VirusEvent /usr/local/bin/qa-event %%v\nExcludePath ^/home/\nExcludePath ^/proc/\nTCPSocket 3310\n' >>$C
  sed -i '/^Bytecode /d' $F; echo 'Bytecode no' >>$F
  printf 'OnUpdateExecute /usr/local/bin/qa-event\nOnErrorExecute /usr/local/bin/qa-wanted\nHTTPProxyPassword hidden-word-77\nPrivateMirror mirror.example.net\nExcludeDatabase daily\n' >>$F
  chmod 666 $C; chown root:root $C; chmod 644 $F; touch /var/log/clamav/old.log; chown root $DB/qa.hdb
  svc "${U[0]}" 3310; svc "${U[1]}"; svc_hook "${U[0]}" "rm -f $SOCK; setsid clamd --foreground=true -c $C & echo \$! >\$PIDFILE; for i in \$(seq 40); do [[ -S $SOCK ]] && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"; "$FAKE/svc-do" restart "${U[0]}"
  eq "the weak scanner runs as root" root "$(ps -o user= -p "$(cat "$SD/pid/${U[0]}")" | tr -d ' ')"
  sed -i '/^MaxRecursion /d' $C; echo 'MaxRecursion 0' >>$C   # newer versions do not start with that
  app_cycle $C $F $DB/qa.hdb
  eq "own account" "clamav clamav clamav clamav" "$(app_v User $C) $(app_v DatabaseOwner $F) $(/usr/bin/stat -c %U $DB/qa.hdb) $(ps -o user= -p "$(cat "$SD/pid/${U[0]}")" | tr -d ' ')"
  eq "everything is scanned again" "yes yes yes yes" "$(app_v PhishingSignatures $C) $(app_v ScanMail $C) $(app_v ScanArchive $C) $(app_v ScanPDF $C)"
  eq "no debug output, no copies" "no no" "$(app_v Debug $C) $(app_v LeaveTemporaryFiles $C)"
  eq "limits" "400M 10000 17 12 yes" "$(app_v MaxScanSize $C) $(app_v MaxFiles $C) $(app_v MaxRecursion $C) $(app_v Checks $F) $(app_v TestDatabases $F)"
  eq "all signatures are fetched, one left out is reported" "yes 1" "$(app_v Bytecode $F) $(grep -c 'REPORT.*signatures left out: daily' "$OUT")"
  eq "log on" " yes" "$(app_v LogFile $C) $(app_v LogSyslog $C)"; [[ $sys == linux ]] && eq "log of the updates on" " yes" "$(app_v UpdateLogFile $F) $(app_v LogSyslog $F)"
  eq "planted commands off, the README's stays" "||/usr/local/bin/qa-wanted" "$(app_v VirusEvent $C)|$(app_v OnUpdateExecute $F)|$(app_v OnErrorExecute $F)"
  eq "modes" "644 root:root $([[ $sys == linux ]] && echo 640 clamav:adm || echo 640 root:clamav)" "$(mode $C) $(mode $F)"
  knows EnableShutdownCommand && eq "nobody stops it through the socket" no "$(app_v EnableShutdownCommand $C)"
  eq "open port, folders never scanned, other server: reported" "1 1 0 1" "$(grep -c 'REPORT.*TCPSocket 3310 on every address' "$OUT") $(grep -c 'REPORT.*ExcludePath ^/home/' "$OUT") $(grep -c 'ExcludePath ^/proc' "$OUT") $(grep -c 'REPORT.*mirror.example.net' "$OUT")"
  eq "port and exclusions left" "3310 2" "$(app_v TCPSocket $C) $(grep -c '^ExcludePath' $C)"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -c 'hidden-word')"
  eq "it still finds the file" 1 "$(clamdscan --config-file=$C --fdpass --no-summary /srv/qa-sample 2>&1 | grep -c 'Qa.Sample.*FOUND')"
  apps_conf 'CLAMAV_TCP_ADDR="127.0.0.1"'; app_run --apply; eq "CLAMAV_TCP_ADDR" "127.0.0.1 1" "$(app_v TCPAddr $C) $(/usr/bin/ss -H -lnt | grep -c '127.0.0.1:3310 ')"
  app_run --apply; eq "... and then nothing more to report" 0 "$(grep -c 'REPORT.*TCPSocket' "$OUT")"
done

# with Amavis on the machine the scanner must still read what that unpacks; and a socket in Postfix's folder is no reason to take it over
groupadd -r amavis 2>/dev/null; id amavis >/dev/null 2>&1 || useradd -r -g amavis amavis; printf '#!/bin/sh\n' >/usr/sbin/amavisd-new; chmod 755 /usr/sbin/amavisd-new; id postfix >/dev/null 2>&1 || useradd -r postfix
install -d -o amavis -g amavis -m 750 /var/lib/amavis /var/lib/amavis/qa; install -o amavis -g amavis -m 640 /srv/qa-sample /var/lib/amavis/qa/part; mkdir -p /var/spool/postfix/{etc,private}; touch /var/spool/postfix/etc/hosts; chown postfix /var/spool/postfix/private; echo "$SIG" >/var/lib/clamav/qa.hdb
apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(clamav-daemon)'; sed -E 's/^User .*/User root/; s,^PidFile .*,PidFile /var/spool/postfix/clamd.pid,' "$HW/clamd" >/etc/clamav/clamd.conf; grep -q ^PidFile /etc/clamav/clamd.conf || echo 'PidFile /var/spool/postfix/clamd.pid' >>/etc/clamav/clamd.conf; cp -p "$HW/freshclam" /etc/clamav/freshclam.conf
S=/var/run/clamav/clamd.ctl; svc clamav-daemon; svc_hook clamav-daemon "rm -f $S; setsid clamd --foreground=true -c /etc/clamav/clamd.conf & echo \$! >\$PIDFILE; for i in \$(seq 40); do [[ -S $S ]] && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"; "$FAKE/svc-do" restart clamav-daemon
found() { clamdscan --config-file=/etc/clamav/clamd.conf --no-summary /var/lib/amavis/qa/part 2>&1 | grep -c FOUND; }; eq "as root it reads Amavis' files" 1 "$(found)"; app_cycle /etc/clamav/clamd.conf
eq "as clamav too" "clamav 1" "$(ps -o user= -p "$(cat "$SD/pid/clamav-daemon")" | tr -d ' ') $(found)"; eq "Postfix's folder is still its own" "root root" "$(/usr/bin/stat -c %U /var/spool/postfix /var/spool/postfix/etc/hosts | paste -sd' ' -)"; apps_stop
# FreeBSD: the same with its own commands and Amavis' account there
id vscan >/dev/null 2>&1 || useradd -r -U vscan; apps_env freebsd mail; _stand_in pw "echo \"\$*\" >>$HW/pw"; apps_conf 'REQUIRED_SERVICES=(clamav_clamd)'; printf 'LocalSocket /var/run/clamav/clamd.sock\nDatabaseDirectory /var/db/clamav\nLogSyslog yes\nUser root\n' >/usr/local/etc/clamd.conf
gpasswd -d clamav amavis >/dev/null 2>&1; app_run --audit; eq "FreeBSD: an audit adds nobody" "" "$(cat "$HW/pw" 2>/dev/null)"; app_run --apply; eq "FreeBSD: clamav joins the groups" "groupmod amavis -m clamav groupmod vscan -m clamav" "$(sort "$HW/pw" | paste -sd' ' -)"; rm /usr/sbin/amavisd-new

# an updater that is off at boot is reported, one that only stopped is not
apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(clamav)'; cp "$HW/clamd" /etc/clamav/clamd.conf; cp -p "$HW/freshclam" /etc/clamav/freshclam.conf; svc clamav-daemon; svc clamav-freshclam; rm "$SD/active/clamav-freshclam"
app_run --audit; eq "updater stopped" 0 "$(has 'clamav-freshclam is switched off')"; rm "$SD/enabled/clamav-freshclam"; app_run --audit; eq "updater off" 1 "$(has 'clamav-freshclam is switched off')"

# a socket unit that systemd opens to the network
apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(clamav)'; cp "$HW/clamd" /etc/clamav/clamd.conf; cp -p "$HW/freshclam" /etc/clamav/freshclam.conf; svc clamav-daemon; svc clamav-freshclam
mkdir -p /etc/systemd/system/clamav-daemon.socket.d; printf '[Socket]\nListenStream=3310\nListenStream=127.0.0.1:3311\n' >/etc/systemd/system/clamav-daemon.socket.d/net.conf
app_run --audit; eq "ListenStream reported" "1 0" "$(grep -c 'REPORT.*ListenStream=3310 ' "$OUT") $(grep -c '3311' "$OUT")"; rm -r /etc/systemd/system/clamav-daemon.socket.d
# the package's own files
app_run --apply; eq "stock files: nothing changed" "" "$(diff "$HW/clamd" /etc/clamav/clamd.conf; diff "$HW/freshclam" /etc/clamav/freshclam.conf; svc_calls)"
apps_env linux mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'ClamAV is installed but not in REQUIRED_SERVICES')"
apps_end
