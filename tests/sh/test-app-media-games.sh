#!/usr/bin/env bash
# lib/apps/media-games.sh, part 1: Transmission with the real daemon. It writes its settings again when it ends, so the
# test makes sure that the old ones do not come back. The other programs: test-app-media-games-*.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
really_stops() { # the harness only notes a stop and waits 0.3 s at a restart; a real program must have ended, as with systemd
  sed -i -e 's#^SD=.*#&\nended() { local p; p=$(cat "$SD/real/$1" 2>/dev/null); [[ -n $p ]] || return 0; kill "$p" 2>/dev/null; for i in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; kill -9 "$p" 2>/dev/null; rm -f "$SD/real/$1"; }#' \
    -e 's#\[\[ -s $SD/real/$n \]\] \&\& kill .*sleep 0.3#ended "$n"#' -e 's#stop) rm -f .*;;#stop) rm -f "$SD/active/$n"; ended "$n" ;;#' "$FAKE/svc-do"
  eq "the stand-in waits" 2 "$(grep -c 'ended "\$n"' "$FAKE/svc-do")"; }
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] || continue; p=$(cat "$p"); kill "$p" 2>/dev/null; for _ in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; done; return 0; }
apps_need transmission-daemon transmission-daemon
command -v curl >/dev/null || apps_need curl curl
A=debian-transmission; id transmission >/dev/null 2>&1 || useradd -r transmission
cp /etc/transmission-daemon/settings.json "$HW/stock"; stockmode=$(mode /etc/transmission-daemon/settings.json)
j() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])).get(sys.argv[2],"-"); print(str(v).lower() if isinstance(v,(bool,int)) else v)' "$C" "$1"; }
code() { local c; for _ in $(seq 20); do c=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$@" http://127.0.0.1:9091/transmission/web/); [[ $c != 000 ]] && break; sleep 0.5; done; echo "$c"; }
setup() { # settings file text from stdin
  apps_env $sys media-games; really_stops
  if [[ $sys == linux ]]; then n=transmission-daemon; u=$A; D=/var/lib/transmission-daemon/info; C=/etc/transmission-daemon/settings.json; rm -rf /etc/systemd/system/transmission-daemon.service.d
  else n=transmission; u=transmission; D=/usr/local/etc/transmission/home; C=$D/settings.json; mkdir -p $D; chown -R $u: $D; printf 'transmission_enable="YES"\n' >/etc/rc.conf; fi
  cat >"$C"; chown $u: "$C"; chmod 644 "$C"; svc $n 9091
  svc_hook $n "HOME=/tmp setpriv --reuid $u --regid $u --clear-groups transmission-daemon -f -g $D \$(cat $HW/flags 2>/dev/null) >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 200); do ss -Hlnt | grep -q ':9091 ' && exit 0; sleep 0.1; done; exit 1"
}
printf '#!/bin/sh\ntrue\n' >/usr/local/bin/after-download; chmod 755 /usr/local/bin/after-download

for sys in linux freebsd; do
  # ---- no login, everyone, a foreign script, no log, downloads others may change; the daemon runs with it ----
  setup <<'J'
{
    "download-dir": "/tmp",
    "encryption": 0,
    "message-level": 0,
    "rpc-authentication-required": false,
    "rpc-enabled": true,
    "rpc-host-whitelist-enabled": false,
    "rpc-password": "",
    "rpc-port": 9091,
    "rpc-username": "",
    "rpc-whitelist": "*.*.*.*",
    "rpc-whitelist-enabled": false,
    "script-torrent-done-enabled": true,
    "script-torrent-done-filename": "/usr/local/bin/after-download",
    "speed-limit-up": 77,
    "umask": 0
}
J
  apps_conf "REQUIRED_SERVICES=($n)"
  [[ $sys == linux ]] && { mkdir -p /etc/systemd/system/$n.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/$n.service.d/o.conf; }
  "$FAKE/svc-do" restart $n; eq "the weak page needs no login" 200 "$(code)"
  app_cycle "$C" /etc/systemd/system/transmission-daemon.service.d/o.conf
  eq "login asked for, after the restart too" "true 401" "$(j rpc-authentication-required) $(code)"
  pw=$(sed -n 's/.*transmission web page, user transmission://p' "$HW/state/cp-state/generated-passwords.txt" | tail -1)
  eq "the new password works" 200 "$(code -u "transmission:$pw")"
  eq "it is stored as a hash" 1 "$(j rpc-password | grep -c '^{')"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cF "$pw")"
  eq "script, host names, umask, encryption, log" "false true 2 1 2" "$(j script-torrent-done-enabled) $(j rpc-host-whitelist-enabled) $(j umask) $(j encryption) $(j message-level)"
  eq "what the README may need stays" "77 9091 false" "$(j speed-limit-up) $(j rpc-port) $(j rpc-whitelist-enabled)"
  eq "open network reported" 1 "$(has 'the web page answers every address')"
  eq "settings private and the daemon's own" "600 $u:$u" "$(mode "$C")"
  [[ $sys == linux ]] && eq "not root" 1 "$(grep -c '^# disabled by cp scripts: User=root' /etc/systemd/system/$n.service.d/o.conf)"
  eq "it was stopped before it was started" "stop $n restart $n" "$(svc_calls | grep -E 'stop|restart' | sed 's/one//' | paste -sd' ' -)"
  # ---- a restart must not bring anything back ----
  "$FAKE/svc-do" restart $n; eq "still asks after another restart" 401 "$(code)"

  # ---- the README's values ----
  apps_conf 'TRANSMISSION_PASSWORD="Lang & \"sicher\" 77"' 'TRANSMISSION_ALLOW=("192.0.2.*")'; app_run --apply
  eq "README password works" 200 "$(code -u 'transmission:Lang & "sicher" 77')"; eq "README password not shown" 0 "$(cat "$OUT" "$LOG" | grep -c sicher)"
  eq "README network" "127.0.0.1,::1,192.0.2.* true" "$(j rpc-whitelist) $(j rpc-whitelist-enabled)"
  a=$(_state "$C"); app_run --apply; eq "the same password again changes nothing" "$a" "$(_state "$C")"

  # ---- it does not come up: the old settings are back, not what the daemon had in memory ----
  setup <<<'{ "rpc-authentication-required": false, "rpc-port": 9091, "download-dir": "/tmp" }'; apps_conf "REQUIRED_SERVICES=($n)"
  "$FAKE/svc-do" restart $n; code >/dev/null; b=$(j rpc-authentication-required); cp "$SD/hook/$n" "$HW/hook"
  { echo "grep -q 'rpc-authentication-required\": true' $C && exit 1"; cat "$HW/hook"; } >"$SD/hook/$n"
  app_run --apply; eq "refused: old setting back, it runs" "$b 200 0" "$(j rpc-authentication-required) $(code) $(grep -c 'look at it now' "$OUT")"
done

# ---- a login that is there stays; a README without a login; command line; local page; 4.1's names ----
sys=linux; setup <<<'{ "rpc-authentication-required": false, "rpc-username": "anna", "rpc-password": "j4-Truhe-Wolke-88", "rpc-whitelist": "192.0.2.*", "rpc-whitelist-enabled": true }'
apps_conf 'REQUIRED_PACKAGES=(transmission-daemon)'; rm "$SD/active/$n" "$SD/enabled/$n"; app_run --apply
eq "login on, with the account that is there" "true anna j4-Truhe-Wolke-88 0" "$(j rpc-authentication-required) $(j rpc-username) $(j rpc-password) $(cat "$OUT" "$LOG" | grep -c Truhe)"
setup <<<'{ "rpc-authentication-required": false }'; apps_conf 'REQUIRED_SERVICES=(transmission)' 'TRANSMISSION_AUTH="no"' 'TRANSMISSION_SCRIPT="/usr/local/bin/after-download"'
printf '{ "rpc-authentication-required": false, "script-torrent-done-enabled": true, "script-torrent-done-filename": "\\/usr\\/local\\/bin\\/after-download" }\n' >$C
app_run --apply; eq "README without a login, README's script" "false true" "$(j rpc-authentication-required) $(j script-torrent-done-enabled)"
setup <<<'{ "rpc-bind-address": "127.0.0.1" }'; apps_conf 'REQUIRED_SERVICES=(transmission)'; app_run --apply; eq "local page: only reported" "no 1" "$([[ $(j rpc-authentication-required) == true ]] && echo yes || echo no) $(has 'only programs on this machine reach it')"
setup <<<'{ "rpc_authentication_required": false, "rpc_password": "", "encryption": "allowed", "umask": "000", "script_torrent_added_enabled": true, "script_torrent_added_filename": "/usr/local/bin/after-download" }'
apps_conf 'REQUIRED_SERVICES=(transmission)'; rm "$SD/active/$n" "$SD/enabled/$n"; app_run --apply
eq "4.1: its own names" "true transmission preferred 002 false 0" "$(j rpc_authentication_required) $(j rpc_username) $(j encryption) $(j umask) $(j script_torrent_added_enabled) $(grep -c 'rpc-' $C)"
setup <"$HW/stock"; echo '--no-auth' >"$HW/flags"; mkdir -p /etc/systemd/system/$n.service.d; printf '[Service]\nExecStart=\nExecStart=/usr/bin/transmission-daemon -f --no-auth --log-error\n' >/etc/systemd/system/$n.service.d/o.conf
apps_conf 'REQUIRED_SERVICES=(transmission)'; app_run --apply; eq "no --no-auth" "ExecStart=/usr/bin/transmission-daemon -f --log-error" "$(grep '^ExecStart=/' /etc/systemd/system/$n.service.d/o.conf)"; rm -f "$HW/flags"

# ---- the package's own file ----
setup <"$HW/stock"; chmod "${stockmode%% *}" $C; apps_conf 'REQUIRED_SERVICES=(transmission-daemon)'; "$FAKE/svc-do" restart $n; code >/dev/null; sleep 1; b=$(cat $C)
app_run --apply; eq "stock: starts, settings as the daemon wrote them" " 401" "$(diff <(echo "$b") $C) $(code)"; eq "stock: known password reported, not changed" "1 200" "$(has 'has a well-known password') $(code -u transmission:transmission)"
apps_conf 'TRANSMISSION_PASSWORD="new"'; app_run --apply; eq "\"new\": the known one is gone" "401 0" "$(code -u transmission:transmission) $(has 'has a well-known password')"
apps_env linux media-games; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Transmission daemon is installed but not in REQUIRED_SERVICES')"
apps_end
