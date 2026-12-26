#!/usr/bin/env bash
# lib/apps/upnp.sh with the real miniupnpd on a stand-in Linux and FreeBSD: a weak settings file and weak start-up options
# are repaired, the program still starts with them; a start-up command from no package goes, the package's own stays.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need miniupnpd miniupnpd
I=$(ip -o -4 route show default | awk '{print $5; exit}'); I=${I:-lo}
weak() { # file
  cat >"$1" <<X
ext_ifname=$I
listening_ip=$I
port=5555
enable_upnp=yes
enable_natpmp=yes
secure_mode=no
max_lifetime=604800
notify_interval=5
clean_ruleset_interval=0
lease_file=/tmp/portmap.db
system_uptime=yes
uuid=00000000-0000-4000-8000-000000000001
allow 1024-65535 10.20.30.0/24 1024-65535
X
  chmod 666 "$1"; }
# Ubuntu 22.04's miniupnpd cannot start its nftables engine in a container; it reads the settings first and stops at
# the first one it does not know, so a file it accepts gets past that.
accepts() { timeout 3 miniupnpd -d -f "$1" -P "$HW/check.pid" >"$HW/check.out" 2>&1; grep -cE 'invalid option|Error reading' "$HW/check.out"; }
mkdir -p /opt/sample/bin; printf '#!/bin/sh\ntouch /tmp/sample-ran\n' >/opt/sample/bin/after-stop; chmod 755 /opt/sample/bin/after-stop
for sys in linux freebsd; do
  apps_env $sys upnp; apps_conf 'REQUIRED_SERVICES=(miniupnpd)'
  if [[ $sys == linux ]]; then C=/etc/miniupnpd/miniupnpd.conf; F=/etc/default/miniupnpd
    printf 'MiniUPnPd_OTHER_OPTIONS="-v -N"\nMiniUPnPd_ip6tables_enable=0\nMiniUPnPd_PRESTART_COMMAND=/etc/miniupnpd/nft_init.sh\nMiniUPnPd_POSTSTOP_COMMAND="/opt/sample/bin/after-stop now"\n' >$F
  else C=/usr/local/etc/miniupnpd.conf; F=/etc/rc.conf; printf 'miniupnpd_enable="YES"\nminiupnpd_flags="-v"\n' >$F; fi
  mkdir -p ${C%/*}; weak $C
  svc miniupnpd; svc_hook miniupnpd "for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -x miniupnpd >/dev/null || break; sleep 0.5; done; miniupnpd -d -f $C -P $SD/mu.\$\$.pid >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart miniupnpd
  pmp=$(ss -H -lnu 2>/dev/null | grep -c ':5351 '); mkdir -p "$HW/state/cp-state"; : >"$HW/state/cp-state/firewall-again"
  app_cycle $C $F
  # Ubuntu's miniupnpd cannot start in a container, so nothing is changed there and nothing is left
  (( pmp )) && eq "$sys: NAT-PMP's port is left for the firewall to look at again, once" 1 "$(grep -c '^miniupnpd 5351$' "$HW/state/cp-state/firewall-again")"
  eq "$sys: own address only, no NAT-PMP" "yes no" "$(app_v secure_mode $C) $(app_v enable_natpmp $C)"
  eq "$sys: short mappings, announcements, cleaning" "86400 60 600" "$(app_v max_lifetime $C) $(app_v notify_interval $C) $(app_v clean_ruleset_interval $C)"
  eq "$sys: lease record out of /tmp" "$([[ $sys == linux ]] && echo /var/lib/misc/miniupnpd.leases || echo /var/db/miniupnpd.leases)" "$(app_v lease_file $C)"
  eq "$sys: UPnP, the interface and the allow rule stay" "yes $I 1" "$(app_v enable_upnp $C) $(app_v ext_ifname $C) $(grep -c '^allow 1024-65535 10.20.30.0/24' $C)"
  eq "$sys: no deny rule is named" 1 "$(has "has no 'deny' rule")"
  eq "$sys: only root changes the settings" 644 "$(mode $C | cut -d' ' -f1)"
  if [[ $sys == linux ]]; then
    eq "linux: -v goes, -N stays" "-N" "$(. $F; echo $MiniUPnPd_OTHER_OPTIONS)"
    eq "linux: the start-up command from no package goes, the package's stays" "0 1" "$(grep -c '^MiniUPnPd_POSTSTOP_COMMAND=' $F) $(grep -c '^MiniUPnPd_PRESTART_COMMAND=/etc/miniupnpd/nft_init.sh' $F)"
  else eq "freebsd: -v goes" "" "$(. $F; echo $miniupnpd_flags)"; fi
  eq "$sys: miniupnpd accepts the settings" 0 "$(accepts $C)"
  apps_stop
done

# NAT-PMP kept when the README needs it; a good file is left alone
apps_env linux upnp; apps_conf 'REQUIRED_SERVICES=(miniupnpd)' 'MINIUPNPD_NATPMP="yes"' 'MINIUPNPD_MAX_LIFETIME="3600"'
C=/etc/miniupnpd/miniupnpd.conf; weak $C; svc miniupnpd; app_run --apply
eq "MINIUPNPD_NATPMP=yes keeps NAT-PMP, the lifetime is the README's" "yes 3600" "$(app_v enable_natpmp $C) $(app_v max_lifetime $C)"
printf 'ext_ifname=%s\nsecure_mode=yes\nclean_ruleset_interval=300\nlease_file=/var/lib/misc/miniupnpd.leases\nallow 1024-65535 10.20.30.0/24 1024-65535\ndeny 0-65535 0.0.0.0/0 0-65535\n' $I >$C; chmod 644 $C; cp $C "$HW/good"
apps_conf 'REQUIRED_SERVICES=(miniupnpd)'; app_run --apply; eq "a good file stays as it is" "" "$(diff "$HW/good" $C)"
apps_env linux upnp; app_run --audit; eq "not required: not reviewed" 1 "$(has 'miniupnpd is installed but not in REQUIRED_SERVICES')"
apps_end
