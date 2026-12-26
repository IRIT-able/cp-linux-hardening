#!/usr/bin/env bash
# lib/apps/media-games.sh, Deluge with the real daemon and web page: both write their settings when they end, so the test
# makes sure that the old ones do not come back.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
really_stops() { # the harness only notes a stop and waits 0.3 s at a restart; a real program must have ended, as with systemd
  sed -i -e 's#^SD=.*#&\nended() { local p; p=$(cat "$SD/real/$1" 2>/dev/null); [[ -n $p ]] || return 0; kill "$p" 2>/dev/null; for i in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; kill -9 "$p" 2>/dev/null; rm -f "$SD/real/$1"; }#' \
    -e 's#\[\[ -s $SD/real/$n \]\] \&\& kill .*sleep 0.3#ended "$n"#' -e 's#stop) rm -f .*;;#stop) rm -f "$SD/active/$n"; ended "$n" ;;#' "$FAKE/svc-do"
  eq "the stand-in waits" 2 "$(grep -c 'ended "\$n"' "$FAKE/svc-do")"; }
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] || continue; p=$(cat "$p"); kill "$p" 2>/dev/null; for _ in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; done; return 0; }
apps_need deluged deluged; apps_need deluge-web deluge-web
command -v curl >/dev/null || apps_need curl curl
A=debian-deluged; id qadeluge >/dev/null 2>&1 || useradd -m qadeluge
j() { python3 -I -c 'import json,sys
t=open(sys.argv[1]).read().strip(); d=json.JSONDecoder(); v={}
while t: v,i=d.raw_decode(t); t=t[i:].strip()
print(json.dumps(v.get(sys.argv[2])))' "$1" "$2"; }
login() { curl -s -m 5 --compressed -H 'Content-Type: application/json' -d "{\"method\":\"auth.login\",\"params\":[\"$1\"],\"id\":1}" http://127.0.0.1:8112/json | grep -o '"result": *[a-z]*' | tr -d ' '; }
printf '#!/bin/sh\ntrue\n' >/usr/local/bin/after-download; chmod 755 /usr/local/bin/after-download
setup() {
  apps_env $sys media-games; really_stops
  if [[ $sys == linux ]]; then u=$A; w=deluge-web; D=/var/lib/deluged/config; L=/lib/systemd/system/deluged.service; grep -q -- "$D" $L 2>/dev/null || printf '[Service]\nUser=%s\nExecStart=/usr/bin/deluged -d -c %s\n' $A $D >/etc/systemd/system/deluged.service
  else u=qadeluge; w=deluge_web; D=/home/qadeluge/.config/deluge; printf 'deluged_enable="YES"\ndeluged_user="qadeluge"\ndeluge_web_user="qadeluge"\ndeluged_loglevel="none"\n' >/etc/rc.conf; fi
  rm -rf $D; mkdir -p $D
  printf '{\n    "file": 1,\n    "format": 1\n}{\n    "allow_remote": true,\n    "daemon_port": 58846,\n    "enabled_plugins": [\n        "Execute",\n        "Label"\n    ],\n    "max_upload_speed": 77.0\n}' >$D/core.conf
  printf '{"file": 1, "format": 1}{"commands": [["a1", "complete", "/usr/local/bin/after-download"]]}' >$D/execute.conf
  printf 'localclient:0123456789abcdef0123456789abcdef01234567:10\nanna:deluge1:10\nbert:j4-Truhe-Wolke-88:5\n' >$D/auth
  printf '{\n    "file": 2,\n    "format": 1\n}{\n    "first_login": false,\n    "port": 8112,\n    "pwd_salt": "c26ab3bbd8b137f99cd83c2c1c0963bcc1a35cad",\n    "pwd_sha1": "2ce1a410bcdcc53064129b6d950f2e9fee4edc1e",\n    "sessions": {}\n}' >$D/web.conf
  chown -R $u: ${D%/*}; chmod 644 $D/*; svc deluged 58846; svc $w 8112
  svc_hook deluged "HOME=/tmp setpriv --reuid $u --regid $(id -g $u) --clear-groups deluged -d -c $D >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 100); do ss -Hlnt | grep -q ':58846 ' && exit 0; sleep 0.1; done; exit 1"
  svc_hook $w "HOME=/tmp setpriv --reuid $u --regid $(id -g $u) --clear-groups deluge-web -d -c $D >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 100); do ss -Hlnt | grep -q ':8112 ' && exit 0; sleep 0.1; done; exit 1"
}
for sys in linux freebsd; do
  setup; apps_conf 'REQUIRED_SERVICES=(deluged)'; "$FAKE/svc-do" restart deluged; "$FAKE/svc-do" restart $w
  eq "both run" 2 "$(ss -Hlnt | grep -cE ':(58846|8112) ')"
  APP_WAIT=15 app_cycle $D/core.conf $D/auth $D/web.conf
  eq "foreign command: the plugin is off, the other stays" '["Label"]' "$(j $D/core.conf enabled_plugins)"
  eq "other settings stay" "77.0 true 2" "$(j $D/core.conf max_upload_speed) $(j $D/core.conf allow_remote) $(grep -c '"format": 1' $D/core.conf $D/web.conf | grep -c ':1')"
  eq "accounts private, the daemon's own" "600 600" "$(( $(mode $D/auth | cut -c3 ) == 0 ? 600 : 0 )) $(( $(mode $D/core.conf | cut -c3) == 0 ? 600 : 0 ))"
  eq "weak account reported, the good one not" "1 0" "$(has "account 'anna'") $(has "account 'bert'")"; eq "remote access and web password reported" "1 1" "$(has 'allow_remote') $(has 'its password is a well-known one')"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'deluge1|Truhe|0123456789abcdef')"
  "$FAKE/svc-do" restart deluged; eq "still off after another restart" '["Label"]' "$(j $D/core.conf enabled_plugins)"
  [[ $sys == freebsd ]] && eq "log level" 'deluged_loglevel="error"' "$(grep loglevel /etc/rc.conf)"
  # the README's password for the web page
  eq "shipped web password works before" '"result":true' "$(login deluge)"; apps_conf 'DELUGE_WEB_PASSWORD="Lang und gut 77"'; app_run --apply
  eq "README's web password" '"result":true "result":false' "$(login 'Lang und gut 77') $(login deluge)"; eq "not shown" 0 "$(cat "$OUT" "$LOG" | grep -c 'Lang und')"
  a=$(_state $D/web.conf); app_run --apply; eq "again: no change" "$a" "$(_state $D/web.conf)"
done
sys=linux; setup; apps_conf 'REQUIRED_SERVICES=(deluged)' 'DELUGE_EXECUTE="yes"'; app_run --apply; eq "DELUGE_EXECUTE keeps it" '["Execute", "Label"]' "$(j $D/core.conf enabled_plugins)"
apps_env linux media-games; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Deluge daemon is installed but not in REQUIRED_SERVICES')"
apps_end
