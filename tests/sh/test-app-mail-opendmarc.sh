#!/usr/bin/env bash
# lib/apps/mail.sh, OpenDMARC with the real filter: root as its account, no log and "ignore everyone" are repaired on a stand-in Linux
# and a stand-in FreeBSD (Debian's program with FreeBSD's paths and rc.conf variables); it starts and listens as before.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30   # seconds; a busy machine starts the real program slowly
apps_need opendmarc opendmarc; cp /etc/opendmarc.conf "$HW/stock"; id mailnull >/dev/null 2>&1 || useradd -r mailnull
printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/bin/qa-report; chmod 755 /usr/local/bin/qa-report

for sys in linux freebsd; do
  apps_env $sys mail; C=/etc/opendmarc.conf A=opendmarc L=/etc/opendmarc-hosts; [[ $sys == freebsd ]] && { C=/usr/local/etc/mail/opendmarc.conf A=mailnull L=/usr/local/etc/mail/ignore; mkdir -p ${C%/*}; }
  apps_conf 'REQUIRED_SERVICES=(opendmarc)'
  sed -E 's/^(UserID) .*/\1 root/; s/^(Syslog) .*/\1 false/; s/^Socket .*/Socket inet:8893/; s/^UMask .*/UMask 000/; s,/run/opendmarc/opendmarc.pid,/run/opendmarc/qa.pid,' "$HW/stock" >$C
  printf 'IgnoreHosts %s\nReportCommand /usr/local/bin/qa-report -t\nMilterDebug 6\nEnableCoredumps true\nDomainWhitelist example.net\nCopyFailuresTo someone@example.net\nTrustedAuthservIDs mx.example.net\n' $L >>$C; chmod 666 $C
  printf '# ours\n192.0.2.7\n0.0.0.0/0\n' >$L
  mkdir -p /run/opendmarc; touch /run/opendmarc/x; chown -R root /run/opendmarc; chmod 755 /run/opendmarc
  if [[ $sys == linux ]]; then mkdir -p /etc/systemd/system/opendmarc.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/opendmarc.service.d/override.conf; RUN="setsid su -s /bin/sh \$(cat /lib/systemd/system/opendmarc.service /etc/systemd/system/opendmarc.service.d/*.conf | sed -n 's/^User=//p' | tail -1) -c 'exec opendmarc -f -c $C'"
  else printf 'opendmarc_enable="YES"\nopendmarc_runas="root:wheel"\nopendmarc_socketspec="inet:8893"\n' >/etc/rc.conf
    # as the port's rc.d script starts it
    RUN=". /etc/rc.conf; chown \${opendmarc_runas%%:*} /run/opendmarc; setsid opendmarc -f -l -c $C -p \$opendmarc_socketspec -u \${opendmarc_runas%%:*}"; fi
  svc opendmarc 8893; svc_hook opendmarc "for i in \$(seq 80); do /usr/bin/ss -H -lnt | grep -q ':8893 ' || break; sleep 0.25; done; $RUN & echo \$! >\$PIDFILE; for i in \$(seq 120); do /usr/bin/ss -H -lnt | grep -q ':8893 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"; "$FAKE/svc-do" restart opendmarc
  eq "the weak filter runs" 1 "$(/usr/bin/ss -H -lnt | grep -c ':8893 ')"
  app_cycle $C $L /etc/rc.conf /etc/systemd/system/opendmarc.service.d/override.conf
  eq "not root" "$A" "$(app_v UserID $C)"; eq "it runs as its own account" "$A" "$(ps -eo user:20,args | awk '$2 ~ /opendmarc$/ { u = $1 } END { print u }')"
  [[ $sys == freebsd ]] && eq "rc.conf" 'opendmarc_runas="mailnull:mailnull"' "$(grep runas /etc/rc.conf)"
  eq "log on, no debug output" "true 0 false" "$(app_v Syslog $C) $(app_v MilterDebug $C) $(app_v EnableCoredumps $C)"
  eq "nobody skipped but this machine and the named one" "192.0.2.7 127.0.0.1 ::1" "$(grep -v '^#' $L | paste -sd' ' -)"
  eq "foreign report command off" "" "$(app_v ReportCommand $C)"
  eq "reported: socket, white list, copies, trusted ids" "1 1 1 1" "$(grep -c 'REPORT.*every machine reaches the filter' "$OUT") $(grep -c 'REPORT.*DomainWhitelist example.net' "$OUT") $(grep -c 'REPORT.*someone@example.net' "$OUT") $(grep -c 'REPORT.*mx.example.net' "$OUT")"
  eq "... and left" "example.net someone@example.net" "$(app_v DomainWhitelist $C) $(app_v CopyFailuresTo $C)"
  eq "mode" "644 root:root" "$(mode $C)"
  eq "the program accepts it and listens" "0 1" "$(opendmarc -n -c $C >/dev/null 2>&1; echo $?) $(/usr/bin/ss -H -lnt | grep -c ':8893 ')"
  eq "refusing only when asked" "" "$(app_v RejectFailures $C)"; apps_conf 'OPENDMARC_REJECT="yes"'; app_run --apply; eq "OPENDMARC_REJECT" true "$(app_v RejectFailures $C)"
done

# root in the unit and in the settings, with the socket in a folder of root: only all of it together starts
apps_stop; rm -rf /etc/systemd/system/opendmarc.service.d; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(opendmarc)'; Q=/var/spool/postfix/opendmarc; mkdir -p $Q /var/spool/postfix/private /etc/systemd/system/opendmarc.service.d /run/opendmarc; id postfix >/dev/null 2>&1 || useradd -r postfix; chown postfix /var/spool/postfix/private; chown root $Q; chmod 755 $Q; chown opendmarc /run/opendmarc
sed -E "s/^UserID .*/UserID root/; s,^Socket .*,Socket local:$Q/s," "$HW/stock" >/etc/opendmarc.conf; printf '[Service]\nUser=root\n' >/etc/systemd/system/opendmarc.service.d/override.conf
svc opendmarc; svc_hook opendmarc "rm -f $Q/s; setsid su -s /bin/sh \$(cat /lib/systemd/system/opendmarc.service /etc/systemd/system/opendmarc.service.d/*.conf | sed -n 's/^User=//p' | tail -1) -c 'exec opendmarc -f -c /etc/opendmarc.conf' & echo \$! >\$PIDFILE; for i in \$(seq 40); do [[ -S $Q/s ]] && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"; "$FAKE/svc-do" restart opendmarc
app_cycle /etc/opendmarc.conf; eq "socket in a folder of root: own account, and Postfix's folder untouched" "opendmarc opendmarc root" "$(app_v UserID /etc/opendmarc.conf) $(/usr/bin/stat -c %U $Q/s) $(/usr/bin/stat -c %U /var/spool/postfix)"

# an own command line wins over the settings file
apps_stop; apps_env freebsd mail; apps_conf 'REQUIRED_SERVICES=(opendmarc)'; cp "$HW/stock" /usr/local/etc/mail/opendmarc.conf; svc opendmarc
printf 'opendmarc_flags="-l -c /usr/local/etc/mail/opendmarc.conf -p inet:8893 -u root:wheel"\n' >/etc/rc.conf; app_cycle /etc/rc.conf
eq "rc.conf: the account on the command line, the open socket reported" 'opendmarc_flags="-l -c /usr/local/etc/mail/opendmarc.conf -p inet:8893 -u mailnull" 1' "$(grep flags /etc/rc.conf) $(grep -c 'REPORT.*every machine reaches the filter (socket inet:8893)' "$OUT")"
apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(opendmarc)'; cp "$HW/stock" /etc/opendmarc.conf; printf '[Service]\nExecStart=\nExecStart=/usr/sbin/opendmarc -u root -p inet:8893@localhost\n' >/etc/systemd/system/opendmarc.service.d/override.conf; svc opendmarc
app_cycle /etc/systemd/system/opendmarc.service.d/override.conf
eq "unit: the account on the command line" "/usr/sbin/opendmarc -u opendmarc -p inet:8893@localhost" "$(cat /etc/systemd/system/opendmarc.service.d/*.conf | sed -n 's/^ExecStart=//p' | tail -1)"

rm -rf /etc/systemd/system/opendmarc.service.d; apps_env linux mail; apps_conf 'REQUIRED_PACKAGES=(opendmarc)'; cp "$HW/stock" /etc/opendmarc.conf; chmod 644 /etc/opendmarc.conf; svc opendmarc
app_run --apply; eq "stock file: nothing changed" "" "$(diff "$HW/stock" /etc/opendmarc.conf; svc_calls)"
apps_env linux mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'OpenDMARC is installed but not in REQUIRED_SERVICES')"
apps_end
