#!/usr/bin/env bash
# lib/apps/time-iot.sh, Avahi, with the real avahi-daemon on a D-Bus of its own: weak settings are repaired, the daemon
# starts with them, drops root and still announces this machine; the FreeBSD part uses its paths and rc.conf.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need avahi-daemon avahi-daemon avahi-utils dbus iproute2 procps
apps_need avahi-resolve avahi-utils
STOCK=/etc/avahi/avahi-daemon.conf; cp $STOCK "$HW/stock"; mkdir -p /run/dbus; dbus-daemon --system --fork 2>/dev/null
B=$(command -v avahi-daemon)
own() { local i; for i in 1 2 3 4 5; do timeout 5 avahi-resolve -4 -n "$(hostname).local" 2>/dev/null | grep -q "$(hostname)" && { echo 1; return; }; sleep 1; done; echo 0; }   # the name is probed for first
for sys in linux freebsd; do
  apps_env $sys time-iot; apps_conf 'REQUIRED_SERVICES=(avahi-daemon)'
  D=/etc/avahi; [[ $sys == freebsd ]] && { D=/usr/local/etc/avahi; mkdir -p $D/services; printf 'avahi_daemon_enable="YES"\navahi_dnsconfd_enable="YES"\navahi_daemon_flags="-D --no-drop-root --debug"\n' >/etc/rc.conf; }
  C=$D/avahi-daemon.conf; U=/etc/systemd/system/avahi-daemon.service.d/x.conf; rm -f $U
  sed 's/^publish-hinfo=.*/publish-hinfo=yes/; s/^publish-workstation=.*/publish-workstation=yes/; s/^ratelimit-burst=.*/ratelimit-burst=0/; s/^#enable-reflector=.*/enable-reflector=yes/; s/^#allow-point-to-point=.*/allow-point-to-point=yes/; s/^enable-wide-area=.*/enable-wide-area=yes/' "$HW/stock" >$C; chmod 666 $C
  printf '<service-group><name>box</name><service><type>_odd._tcp</type><port>4711</port></service></service-group>\n' >$D/services/odd.service; chmod 666 $D/services/odd.service
  svc avahi-daemon; [[ $sys == linux ]] && { mkdir -p "${U%/*}"; printf '[Service]\nExecStart=\nExecStart=%s -s --no-drop-root --no-chroot\n' "$B" >$U; }
  svc_hook avahi-daemon "$B -k; sleep 0.5; $B -D -f $C || exit 1; sleep 1; cat /run/avahi-daemon/pid >\$PIDFILE"; "$FAKE/svc-do" restart avahi-daemon
  app_cycle $C $D/services/odd.service $U /etc/rc.conf
  eq "announces no hardware, wide-area off, packet limit on" "no no no 1000" "$(app_v publish-hinfo $C) $(app_v publish-workstation $C) $(app_v enable-wide-area $C) $(app_v ratelimit-burst $C)"
  eq "reflector and point-to-point reported, kept" "1 yes 1 yes" "$(has 'passes announcements on between networks') $(app_v enable-reflector $C) $(has 'point-to-point links') $(app_v allow-point-to-point $C)"
  eq "announced service of no package reported, kept" "1 644 root:root" "$(has "announces _odd._tcp from $D/services/odd.service") $(mode $D/services/odd.service)"
  if [[ $sys == linux ]]; then eq "gives up root, in its chroot" "ExecStart=$B -s" "$(grep '^ExecStart=.' $U)"
  else eq "gives up root" 'avahi_daemon_flags="-D"' "$(grep '^avahi_daemon_flags' /etc/rc.conf)"; eq "avahi-dnsconfd reported" 1 "$(has 'avahi-dnsconfd is on')"; fi
  eq "it runs as avahi and listens" "avahi 1" "$(ps -o user= -p "$(cat "$SD/pid/avahi-daemon")") $(ss -H -lnu | grep -c '0\.0\.0\.0:5353 ')"
  apps_conf 'AVAHI_REFLECTOR="no"'; app_run --apply; eq "AVAHI_REFLECTOR=no, and it answers for its own name" "no 1" "$(app_v enable-reflector $C) $(own)"
  sed -i 's/^enable-wide-area=.*/enable-wide-area=yes/; s/^#browse-domains=.*/browse-domains=example.org/' $C; app_run --apply; eq "domains from outside are used: wide-area stays" yes "$(app_v enable-wide-area $C)"
  sed -i '/^ratelimit-/d; /^enable-wide-area/d; s/^browse-domains=/#&/' $C; app_run --apply; a=$(md5sum $C); app_run --apply
  eq "no line for the packet limit is no limit: added once; wide-area is off without its line" "1000000 1000 0 $a" "$(app_v ratelimit-interval-usec $C) $(app_v ratelimit-burst $C) $(grep -c '^enable-wide-area' $C) $(md5sum $C)"
  eq "and it runs and answers" "avahi 1" "$(ps -o user= -p "$(cat "$SD/pid/avahi-daemon")") $(own)"
  apps_stop; $B -k 2>/dev/null; sleep 0.5; rm -f $U $D/services/odd.service
done
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(avahi-daemon)'; cp "$HW/stock" $STOCK; svc avahi-daemon; app_run --apply
eq "stock file: at most the wide-area line" 0 "$(diff "$HW/stock" $STOCK | grep '^>' | grep -vc 'enable-wide-area=no')"; eq "stock file: nothing reported" 0 "$(grep -c 'REPORT.*Avahi' "$OUT")"
apps_env linux time-iot; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Avahi is installed but not in REQUIRED_SERVICES')"
apps_end
