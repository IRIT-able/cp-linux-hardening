#!/usr/bin/env bash
# lib/apps/media-games.sh, Minetest/Luanti with the real server (Debian's 5.x; on the stand-in FreeBSD with that system's paths).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
really_stops() { # the harness only notes a stop and waits 0.3 s at a restart; a real program must have ended, as with systemd
  sed -i -e 's#^SD=.*#&\nended() { local p; p=$(cat "$SD/real/$1" 2>/dev/null); [[ -n $p ]] || return 0; kill "$p" 2>/dev/null; for i in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; kill -9 "$p" 2>/dev/null; rm -f "$SD/real/$1"; }#' \
    -e 's#\[\[ -s $SD/real/$n \]\] \&\& kill .*sleep 0.3#ended "$n"#' -e 's#stop) rm -f .*;;#stop) rm -f "$SD/active/$n"; ended "$n" ;;#' "$FAKE/svc-do"
  eq "the stand-in waits" 2 "$(grep -c 'ended "\$n"' "$FAKE/svc-do")"; }
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] || continue; p=$(cat "$p"); kill "$p" 2>/dev/null; for _ in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; done; return 0; }
B=/usr/lib/minetest/minetestserver; apps_need $B minetest-server
A=$(getent passwd | cut -d: -f1 | grep -i minetest | head -1); id minetest >/dev/null 2>&1 || useradd -r minetest
cp /etc/minetest/minetest.conf "$HW/stock"; stockmode=$(mode /etc/minetest/minetest.conf)
setup() { # settings from stdin
  apps_env $sys media-games; really_stops
  if [[ $sys == linux ]]; then n=minetest-server; u=$A; C=/etc/minetest/minetest.conf; else n=minetest; u=minetest; C=/usr/local/etc/minetest.conf; printf 'minetest_enable="YES"\n' >/etc/rc.conf; fi
  cat >$C; chown root:root $C; chmod 666 $C; W=/tmp/world-$sys; mkdir -p $W; chown $u $W; apps_conf 'REQUIRED_SERVICES=(minetest)'; svc $n 30000
  svc_hook $n "HOME=$W setpriv --reuid $u --regid $(id -g $u) --clear-groups $B --config $C --world $W/w --gameid \$($B --gameid list 2>&1 | grep -oE '(minetest|minetest_game|devtest)' | head -1) --logfile $W/log >$W/out 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 100); do ss -Hlnu | grep -q ':30000 ' && exit 0; sleep 0.1; done; exit 1"
}
for sys in linux freebsd; do
  setup <<'C'
# our server
name = boss
default_privs = interact, shout, server, privs, fly
basic_privs = interact,shout,ban
secure.enable_security = false
secure.trusted_mods = helper
disable_anticheat = true
debug_log_level =
server_announce = false
default_password = Willkommen-77
max_users = 12
C
  "$FAKE/svc-do" restart $n; eq "the weak server runs" 1 "$(ss -Hlnu | grep -c ':30000 ')"
  app_cycle $C
  eq "new players are no administrators" "interact, shout, fly / interact, shout" "$(app_v default_privs $C) / $(app_v basic_privs $C)"
  eq "mods locked in, cheat check, log" "true false action" "$(app_v secure.enable_security $C) $(app_v disable_anticheat $C) $(app_v debug_log_level $C)"
  eq "the README's values stay" "boss 12 Willkommen-77" "$(app_v name $C) $(app_v max_users $C) $(app_v default_password $C)"
  eq "reported" "1 1" "$(has 'mods with full access to this machine: helper') $(has 'may join without a password')"; eq "password not shown, file private" "0 0" "$(cat "$OUT" "$LOG" | grep -c Willkommen) $(mode $C | cut -c3)"
  eq "it runs again" 1 "$(ss -Hlnu | grep -c ':30000 ')"
  apps_conf 'MINETEST_REQUIRE_PASSWORD="yes"'; app_run --apply; eq "README: only with a password" true "$(app_v disallow_empty_password $C)"
done
sys=linux; setup <"$HW/stock"; chmod "${stockmode%% *}" $C; chown "${stockmode##* }" $C; app_run --apply; eq "stock: settings untouched" "" "$(diff "$HW/stock" $C)"
apps_env linux media-games; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Minetest/Luanti server is installed but not in REQUIRED_SERVICES')"
apps_end
