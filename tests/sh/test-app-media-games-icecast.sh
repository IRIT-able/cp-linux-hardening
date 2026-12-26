#!/usr/bin/env bash
# lib/apps/media-games.sh, Icecast with the real program: shipped passwords, programs started for a stream, files served
# to everyone, no log. On the stand-in FreeBSD the Debian program runs with FreeBSD's paths.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
really_stops() { # the harness only notes a stop and waits 0.3 s at a restart; a real program must have ended, as with systemd
  sed -i -e 's#^SD=.*#&\nended() { local p; p=$(cat "$SD/real/$1" 2>/dev/null); [[ -n $p ]] || return 0; kill "$p" 2>/dev/null; for i in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; kill -9 "$p" 2>/dev/null; rm -f "$SD/real/$1"; }#' \
    -e 's#\[\[ -s $SD/real/$n \]\] \&\& kill .*sleep 0.3#ended "$n"#' -e 's#stop) rm -f .*;;#stop) rm -f "$SD/active/$n"; ended "$n" ;;#' "$FAKE/svc-do"
  eq "the stand-in waits" 2 "$(grep -c 'ended "\$n"' "$FAKE/svc-do")"; }
apps_stop() { local p; for p in "$SD"/real/*; do [[ -f $p ]] || continue; p=$(cat "$p"); kill "$p" 2>/dev/null; for _ in $(seq 400); do grep -qs "^State:.[^Z]" /proc/$p/status || break; sleep 0.1; done; done; return 0; }
apps_need icecast2 icecast2
command -v curl >/dev/null || apps_need curl curl
cp /etc/icecast2/icecast.xml "$HW/stock"; cp /etc/default/icecast2 "$HW/default"
printf '#!/bin/sh\ntrue\n' >/usr/local/bin/on-air; chmod 755 /usr/local/bin/on-air
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' "$@"; }
x() { python3 -I -c 'import sys,xml.etree.ElementTree as e; print("|".join((i.text or "").strip() for i in e.parse(sys.argv[1]).findall(sys.argv[2])))' "$C" "$1" 2>/dev/null || sed 's/<!--.*-->//' "$C" | grep -oE "<${1##*/}>[^<]*" | sed 's/^[^>]*>//' | paste -sd'|' -; }
setup() { # settings file from stdin
  apps_env $sys media-games
  if [[ $sys == linux ]]; then n=icecast2; C=/etc/icecast2/icecast.xml; cp "$HW/default" /etc/default/icecast2; else n=icecast; C=/usr/local/etc/icecast.xml; printf 'icecast_enable="YES"\nicecast_user="icecast2"\n' >/etc/rc.conf; mkdir -p /usr/local/share/icecast; ln -sfn /usr/share/icecast2/web /usr/local/share/icecast/web; fi
  mkdir -p "${C%/*}"; cat >"$C"; chown root:root "$C"; chmod 644 "$C"; really_stops; svc $n 8000; mkdir -p /var/log/icecast2; chown icecast2: /var/log/icecast2
  svc_hook $n "setpriv --reuid icecast2 --regid icecast --clear-groups icecast2 -c $C >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 50); do ss -Hlnt | grep -q ':8000 ' && exit 0; sleep 0.1; done; exit 1"
  apps_conf "REQUIRED_SERVICES=(icecast)"
}
weak() { sed -e 's#<webroot>[^<]*#<webroot>/etc#' -e 's#<loglevel>3#<loglevel>0#' -e 's#<header-timeout>15#<header-timeout>86400#' -e 's#<accesslog>access.log#<accesslog>-#' \
  -e 's#<paths>#<mount type="normal"><mount-name>/live.ogg</mount-name><password>hackmemore</password><on-connect>/usr/local/bin/on-air</on-connect><on-disconnect>/bin/true</on-disconnect></mount>\n<paths><ssl-allowed-ciphers>ALL:RC4</ssl-allowed-ciphers>#' "$HW/stock"; }

for sys in linux freebsd; do
  weak >"$HW/weak"; setup <"$HW/weak"; [[ $sys == linux ]] && sed -i 's/^USERID=.*/USERID=root/' /etc/default/icecast2
  "$FAKE/svc-do" restart $n; eq "weak: anyone is administrator and reads /etc" "200 200" "$(code -u admin:hackme http://127.0.0.1:8000/admin/stats) $(code http://127.0.0.1:8000/passwd)"
  app_cycle "$C" /etc/default/icecast2
  pw=$(sed -n 's/.*icecast admin://p' "$HW/state/cp-state/generated-passwords.txt" | tail -1)
  eq "shipped admin password gone, the new one works" "401 200" "$(code -u admin:hackme http://127.0.0.1:8000/admin/stats) $(code -u "admin:$pw" http://127.0.0.1:8000/admin/stats)"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cF "$pw")"
  eq "/etc is not served, the program's page is" "404 200" "$(code http://127.0.0.1:8000/passwd) $(code http://127.0.0.1:8000/status.xsl)"
  eq "those who send streams: reported only" "hackme hackme 1 1 1" "$(x authentication/source-password) $(x authentication/relay-password) $(has 'set ICECAST_SOURCE_PASSWORD') $(has 'set ICECAST_RELAY_PASSWORD') $(has '1 mount point(s) or relay(s)')"
  eq "foreign program off, a packaged one stays" "/bin/true" "$(x mount/on-connect)$(x mount/on-disconnect)"
  eq "log, timeout, ciphers" "3 access.log 15 " "$(x logging/loglevel) $(x logging/accesslog) $(x limits/header-timeout) $(x paths/ssl-allowed-ciphers)"
  eq "settings private" "640 root:icecast" "$(mode "$C")"
  [[ $sys == linux ]] && eq "own account" icecast2 "$(app_v USERID /etc/default/icecast2 | tr -d '"')"
  eq "port kept, runs as its account" "8000 icecast2" "$(x listen-socket/port) $(ps -o user= -p "$(cat "$SD/pid/$n")")"
  # the README's values
  apps_conf 'ICECAST_ADMIN_PASSWORD="Mast & <Kabel> 1"' 'ICECAST_SOURCE_PASSWORD="new"' 'ICECAST_RELAY_PASSWORD="Weitergabe-99-x"'; app_run --apply
  eq "README's admin password" 200 "$(code -u 'admin:Mast & <Kabel> 1' http://127.0.0.1:8000/admin/stats)"; eq "\"new\" and a given one" "24 Weitergabe-99-x" "$(x authentication/source-password | tr -d '\n' | wc -c) $(x authentication/relay-password)"
  eq "not shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Kabel|Weitergabe-99')"; a=$(_state "$C"); app_run --apply; eq "again: no change" "$a" "$(_state "$C")"
done

# the package's own file: only the shipped administrator password (when it has one)
sys=linux; setup <"$HW/stock"; chown root:icecast $C; chmod 640 $C; app_run --apply; eq "stock: one line changed at most" "" "$(diff "$HW/stock" $C | grep '^[<>]' | grep -v admin-password)"
setup <"$HW/stock"; apps_conf 'ICECAST2_FIX="no"'; app_run --apply; eq "ICECAST2_FIX=no: only reported" "" "$(diff "$HW/stock" $C)"
weak >"$HW/weak"; setup <"$HW/weak"; apps_conf 'ICECAST_SCRIPTS="yes"'; app_run --apply; eq "ICECAST_SCRIPTS keeps the program" /usr/local/bin/on-air "$(x mount/on-connect)"
setup <<<'<icecast><broken>'; chown root:icecast $C; a=$(cat $C); app_run --apply; eq "a broken file is not touched" "$a" "$(cat $C)"
apps_env linux media-games; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Icecast is installed but not in REQUIRED_SERVICES')"
apps_end
