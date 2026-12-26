#!/usr/bin/env bash
# lib/apps/time-iot.sh, OpenNTPD, with the real program: NTP_SERVERS and the file's mode are set, a listen line is only
# reported, and openntpd accepts the result, runs and answers.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_ERR_OK='conf:[0-9]+: syntax error'   # what openntpd says about the file broken below
apps_need ntpctl openntpd iproute2 procps
STOCK=/etc/openntpd/ntpd.conf; cp $STOCK "$HW/stock"
for sys in linux freebsd; do
  apps_env $sys time-iot; apps_conf 'REQUIRED_SERVICES=(openntpd)'
  C=$STOCK; [[ $sys == freebsd ]] && { C=/usr/local/etc/ntpd-site.conf; mkdir -p /usr/local/etc; printf 'openntpd_enable="YES"\nopenntpd_config="%s"\n' $C >/etc/rc.conf; }
  { cat "$HW/stock"; printf 'listen on *\nserver 192.0.2.66 weight 9\nserver 192.0.2.10\n'; } >$C; chmod 666 $C; mkdir -p /run/openntpd
  svc openntpd; svc_hook openntpd "pkill -x ntpd; sleep 1; /usr/sbin/ntpd -d -f $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart openntpd
  app_cycle $C
  eq "listens for everybody: reported, kept" "1 1" "$(has 'gives the time to every network (listen on *)') $(grep -cx 'listen on \*' $C)"
  eq "unnamed servers reported, the pool not" "1 0" "$(has 'takes the time from 192.0.2.66') $(has 'takes the time from 0.debian')"
  eq "only root writes" "644 root:root" "$(mode $C)"
  apps_conf 'NTP_SERVERS=(192.0.2.10 1.debian.pool.ntp.org ntp.example.org)'; : >"$SD/calls"; app_cycle $C
  eq "only the README's servers" "server 192.0.2.10,server ntp.example.org,servers 1.debian.pool.ntp.org" "$(grep -E '^servers? ' $C | sort | paste -sd, -)"
  eq "openntpd accepts it" 0 "$(/usr/sbin/ntpd -n -f $C >/dev/null 2>&1; echo $?)"
  eq "it runs and listens" 1 "$(ss -H -lnu | grep -c '127.0.0.1:123 ')"
  printf 'no such word\n' >>$C; chmod 666 $C; a=$(md5sum $C); app_run --apply; eq "a broken file is named, not touched" "$a 1 666" "$(md5sum $C) $(has 'already fails with the settings as they are') $(/usr/bin/stat -c %a $C)"
done
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(openntpd)'; cp "$HW/stock" $STOCK; chmod 644 $STOCK; svc openntpd; app_run --apply
eq "stock file: untouched, nothing reported" " 0" "$(diff "$HW/stock" $STOCK) $(grep -c 'REPORT.*OpenNTPD' "$OUT")"
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(openntpd)'; X=/etc/openntpd/site.conf; cp "$HW/stock" $X; chmod 666 $X; cp /etc/default/openntpd "$HW/def"; printf 'DAEMON_OPTS="-f %s"\n' $X >/etc/default/openntpd; svc openntpd; app_run --apply
eq "the file named in DAEMON_OPTS is the one looked at" "644 root:root" "$(mode $X)"; rm -f $X; cp "$HW/def" /etc/default/openntpd
apps_env linux time-iot; app_run --audit; eq "not required: not reviewed" 1 "$(has 'OpenNTPD is installed but not in REQUIRED_SERVICES')"
apps_end
