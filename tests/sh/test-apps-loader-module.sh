#!/usr/bin/env bash
# The whole module 110 of both systems with lib/apps at its end: three real server programs, weak and required, in an audit
# and two applies; a config.conf without any of the programs' options; and what the loader costs when nothing is to be done.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need ngircd ngircd; apps_need haproxy haproxy; apps_need privoxy privoxy
W=$HW/r; mkdir -p "$W"; cp -r "$REPO/." "$W/"
module() { # audit|apply run [NAME=VALUE]: module 110, output in $OUT, seconds in TOOK
  local d=""; [[ $OS == freebsd ]] && d=freebsd/
  { echo 'FORENSICS_DONE="yes"'; cat "$CONF"; } >"$W/${d}config.conf"; chmod 600 "$W/${d}config.conf"; mkdir -p "$HW/state"; N_RUN=$2; LOG=$HW/state/cp-log-$2.txt
  local t0; t0=$(date +%s%N)
  ( cd "$W" && env -u APPS_DIR PATH="$FAKE:$PATH" CP_ALLOW_NON_FREEBSD=1 CP_STATE_DIR="$HW/state" CP_TS="$2" CP_ASSUME_YES=1 APP_SETTLE=0 APP_WAIT=3 "${@:3}" timeout 300 bash "./${d}110-apps-desktop.sh" "--$1" </dev/null >"$OUT" 2>&1 )
  eq "$2: the module reaches its end" "0 1" "$? $(grep -c '== summary for 110' "$OUT")"; TOOK=$(( ($(date +%s%N) - t0) / 1000000 ))
  eq "$2: no shell error" "" "$(grep -hE 'line [0-9]+: |awk: |syntax error|\[ERROR\]' "$OUT" "$LOG" | head -3)"
}
for sys in linux freebsd; do
  apps_env $sys ""; E=/etc; H=/etc/haproxy/haproxy.cfg
  if [[ $sys == freebsd ]]; then
    cp "$FAKE"/* /sbin/   # the FreeBSD library puts /sbin first in PATH; this is the last part, nothing else runs behind it
    E=/usr/local/etc; H=$E/haproxy.conf; mkdir -p $E; cp -r "$HW/ngircd" "$HW/privoxy" $E/; cp "$HW/haproxy.cfg" $H
    printf '%s_enable="YES"\n' ngircd haproxy privoxy >/etc/rc.conf
  else cp -r /etc/ngircd /etc/privoxy "$HW/"; cp $H "$HW/haproxy.cfg"; fi
  I=$E/ngircd/ngircd.conf; V=$E/privoxy/config
  svc ngircd 6667; svc haproxy 8404; svc privoxy 8118

  module audit off$sys APPS_DIR=/nonexistent; without=$TOOK
  module audit none$sys; eq "nothing required: $((TOOK - without)) ms for the loader" 1 "$(( TOOK - without < 6000 ))"
  eq "nothing required: each one is named" 3 "$(grep -cE '(ngIRCd|HAProxy|Privoxy) is installed but not in REQUIRED_SERVICES' "$OUT")"

  apps_conf 'REQUIRED_SERVICES=(NGIRCD haproxy.service)' 'REQUIRED_PACKAGES=(privoxy)'
  sed -i '0,/^\[Limits\]/s//&\n\tMaxConnections = 0/; 0,/^\[Options\]/s//&\n\tAllowRemoteOper = yes/' $I; chmod 644 $I
  printf '\nlisten stats\n  bind *:8404\n  mode http\n  stats enable\n  stats uri /\n' >>$H; chmod 644 $H
  sed -i 's/^enable-remote-toggle.*/enable-remote-toggle 1/' $V
  a=$(_state $I $H $V); module audit audit$sys
  eq "audit changes nothing and restarts nothing" "$a 0" "$(_state $I $H $V) $(svc_calls | grep -c .)"
  eq "audit names three programs" 3 "$(grep -cE 'WOULD CHANGE\] (ngIRCd|HAProxy|Privoxy)' "$OUT")"
  module apply one$sys
  eq "three programs repaired" 3 "$(grep -cE 'CHANGED\] (ngIRCd|HAProxy|Privoxy)' "$OUT")"
  eq "their settings" "no 0 1" "$(app_v AllowRemoteOper $I) $(app_v enable-remote-toggle $V) $(grep -cE '^[[:space:]]*stats (http-request )?auth ' $H)"
  eq "each restarted once" "haproxy ngircd privoxy" "$(svc_calls | grep restart | sed 's/^.* //' | sort | paste -sd' ')"
  eq "the old files are in the backup" 3 "$(find "$HW/state/cp-backup/one$sys" -type f \( -name ngircd.conf -o -name 'haproxy.c*' -o -path '*/privoxy/config' \) | wc -l)"
  a=$(_state $I $H $V); : >"$SD/calls"; module apply two$sys
  eq "a second apply changes nothing and restarts nothing" "$a 0 0" "$(_state $I $H $V) $(grep -cE 'CHANGED\] (ngIRCd|HAProxy|Privoxy)' "$OUT") $(svc_calls | grep -c restart)"
done
apps_end
