#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, vnStat on Linux and as FreeBSD's port has it (/usr/local/etc/vnstat.conf, account vnstat, vnstat_* in
# rc.conf), with the real vnstatd: weak settings repaired, it starts with them; the sample stays as it is.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need vnstatd vnstat
DB=/var/lib/vnstat; U=/etc/systemd/system/vnstat.service.d
for sys in linux freebsd; do
  apps_env $sys bsd-dns; apps_conf 'REQUIRED_SERVICES=(vnstat)'; rm -rf $U
  C=/etc/vnstat.conf; [[ $sys == freebsd ]] && C=/usr/local/etc/vnstat.conf; mkdir -p "${C%/*}"
  if [[ $sys == freebsd ]]; then printf 'vnstat_enable="YES"\nvnstat_user="root"\nvnstat_group="wheel"\nvnstat_flags="-d -u root"\n' >/etc/rc.conf
    printf '#!/bin/sh\n: ${vnstat_flags="-d"}\n' >/usr/local/etc/rc.d/vnstat; chmod 755 /usr/local/etc/rc.d/vnstat
  else mkdir -p $U; printf '[Service]\nUser=root\n' >$U/x.conf; fi
  printf '# counts\n;Interface ""\nDatabaseDir "%s"\nDaemonUser "root"\nUseLogging 0\nCheckDiskSpace 0\nDailyDays -1\nHourlyDays 7\n' $DB >$C; chmod 666 $C
  rm -rf ${DB:?}/*; chmod 777 $DB; chown vnstat $DB; vnstatd --initdb --config $C >/dev/null 2>&1; chown root $DB/vnstat.db; chmod 666 $DB/vnstat.db
  svc vnstat
  svc_hook vnstat "u=vnstat; grep -qs '^User=root' $U/*.conf && u=root; grep -qs '^vnstat_user=.root' /etc/rc.conf && [[ $sys == freebsd ]] && u=root; runuser -u \$u -- vnstatd -n --alwaysadd --config $C & sleep 1.5; pgrep -n vnstatd >\$PIDFILE"
  "$FAKE/svc-do" restart vnstat; eq "the weak one runs as root" root "$(ps -o user= -p "$(cat "$SD/pid/vnstat")")"
  app_cycle $C /etc/rc.conf $U/x.conf
  eq "log and disk check" "2 1 7" "$(app_v UseLogging $C) $(app_v CheckDiskSpace $C) $(app_v HourlyDays $C)"
  eq "own account" 1 "$(grep -c '^# disabled by cp scripts: DaemonUser' $C)"
  if [[ $sys == freebsd ]]; then eq "rc.conf" 'vnstat_user="vnstat" vnstat_group="vnstat" vnstat_flags="-d"' "$(grep -E '_(user|group|flags)' /etc/rc.conf | paste -sd' ')"; else eq "unit" 0 "$(cat $U/*.conf | grep -c '^User=root')"; fi
  eq "files" "644 755 vnstat 644 vnstat" "$(/usr/bin/stat -c %a $C) $(/usr/bin/stat -c '%a %U' $DB) $(/usr/bin/stat -c '%a %U' $DB/vnstat.db)"
  eq "a list kept for ever is named, not shortened" "1 -1" "$(has 'DailyDays -1') $(app_v DailyDays $C)"
  eq "it runs as vnstat" vnstat "$(ps -o user= -p "$(cat "$SD/pid/vnstat")")"
done
# the sample: everything commented out
apps_env freebsd bsd-dns; apps_conf 'REQUIRED_SERVICES=(vnstat)'; printf 'vnstat_enable="YES"\n' >/etc/rc.conf; printf ';Interface ""\n;DaemonUser ""\n;UseLogging 2\n;CheckDiskSpace 1\n' >$C; chmod 755 $DB; chmod 644 $C; cp $C "$HW/s"; svc vnstat
app_run --apply; eq "the sample stays" " 1 " "$(diff "$HW/s" $C) $(has 'vnStat: own account') $(svc_calls)"
apps_end
