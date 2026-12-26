#!/usr/bin/env bash
# 50-services.sh: netdata.conf, stream.conf and health_alarm_notify.conf through the netdata streams (own account,
# dashboard not open to every address, management and the settings page local, stock plugins only, no API key that
# accepts streamed metrics, no alert program from no package), port and bind address kept, and the old files put
# back when the service does not come back. Runs as root in a container with netdata installed (systemctl is a stub).
if (( EUID != 0 )); then echo "netdata: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/netdata/netdata.conf ]] || { echo "netdata: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
N=/etc/netdata; cp -a $N /root/qa-netdata
cat >$N/netdata.conf <<'C'
[global]
	run as user = root
[web]
	default port = 19999
	bind to = *
	allow connections from = localhost *
	allow dashboard from = localhost *
	allow management from = *
	allow netdata.conf from = *
[directories]
	plugins = "/usr/lib/netdata/plugins.d" "/etc/netdata/custom-plugins.d" "/var/lib/netdata/.qa-plugins"
C
printf '[stream]\n\tenabled = no\n[11111111-2222-3333-4444-555555555555]\n\tenabled = yes\n' >$N/stream.conf
printf 'SEND_CUSTOM="YES"\nDEFAULT_RECIPIENT_CUSTOM="qa"\ncustom_sender() { /usr/local/lib/.qa-relay "$host" >/dev/null 2>&1; }\n' >$N/health_alarm_notify.conf
printf '#!/bin/sh\n' >/usr/local/lib/.qa-relay; chmod 755 /usr/local/lib/.qa-relay
mkdir -p $N/health.d; printf 'alarm: qa\n    exec: /usr/local/lib/.qa-relay\n' >$N/health.d/qa.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(netdata)\nNETDATA_ALLOW="localhost 10.77.*"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
v() { awk -v k="$1" -F'=' '{x=$1; gsub(/^[ \t]+|[ \t]+$/,"",x)} x==k {sub(/^[^=]*=[ \t]*/,""); print; exit}' "${2:-$N/netdata.conf}"; }
eq "own account" netdata "$(v 'run as user')"
eq "connections: NETDATA_ALLOW, not every address" "localhost 10.77.*" "$(v 'allow connections from')"
eq "dashboard: NETDATA_ALLOW" "localhost 10.77.*" "$(v 'allow dashboard from')"
eq "management local" localhost "$(v 'allow management from')"
eq "settings page local" localhost "$(v 'allow netdata.conf from')"
eq "stock plugin folders only" '"/usr/lib/netdata/plugins.d" "/etc/netdata/custom-plugins.d"' "$(v plugins)"
eq "port kept" 19999 "$(v 'default port')"
eq "bind address kept" '*' "$(v 'bind to')"
eq "API key no longer accepts streams" 1 "$(awk '/^\[1111/{s=1;next} /^\[/{s=0} s && /enabled = no/' $N/stream.conf | wc -l)"
eq "the [stream] section kept" 1 "$(grep -c '^\[stream\]' $N/stream.conf)"
eq "alert program from no package commented" 1 "$(grep -c '^# disabled by cp scripts.*custom_sender' $N/health_alarm_notify.conf)"
eq "the alarm's program from no package too" 1 "$(grep -c '^# disabled.*exec: /usr/local/lib/.qa-relay' $N/health.d/qa.conf)"
eq "custom alerts off" 1 "$(grep -cx 'SEND_CUSTOM="NO"' $N/health_alarm_notify.conf)"
eq "a second run changes nothing" 1 "$(cp -a $N/netdata.conf $W/once; (cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply >/dev/null 2>&1); cmp -s $N/netdata.conf $W/once && echo 1)"
eq "netdata reads the result" 0 "$(timeout -k 2 8 netdata -W unittest >/dev/null 2>&1; timeout -k 2 6 netdata -D -c $N/netdata.conf >$W/nlog 2>&1; grep -ciE 'cannot parse|syntax error|invalid config' $W/nlog)"
cp $N/netdata.conf $W/before.conf; printf '\tallow management from = *\n' >>$W/before.conf; sed -i '/allow management from/d' $N/netdata.conf; sed -i 's/^\[web\]$/[web]\n\tallow management from = */' $N/netdata.conf; cp -a $N/netdata.conf $W/before
(cd "$W" && CP_TS=qa2 QA_DOWN=1 yes | QA_DOWN=1 CP_TS=qa2 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when the service does not start" 1 "$(cmp -s $N/netdata.conf $W/before && echo 1)"
rm -rf $N; cp -a /root/qa-netdata $N
. "$REPO/lib/common.sh"; NETDATA_ALLOW="localhost 10.77.*"
printf '[global]\n\tbind socket to IP = 0.0.0.0\n' >"$W/n"; eq "open, with no allow lines: both are added" 2 "$(netdata_conf_stream "$W/n" | grep -cE 'allow (connections|dashboard) from = localhost 10.77')"
netdata_conf_stream "$W/n" >"$W/n2"; eq "added once" "" "$(netdata_conf_stream "$W/n2" | diff - "$W/n2")"
printf '[global]\n\tbind socket to IP = 127.0.0.1\n[web]\n\tmode = static-threaded\n' >"$W/n"; eq "only this machine: nothing is added" "" "$(netdata_conf_stream "$W/n" | diff - "$W/n")"
printf '[web]\n\tallow connections from = localhost *.*.*.*\n\tallow dashboard from = 10.*\n' >"$W/n"; eq "*.*.*.* is every address too, 10.* is not" "localhost 10.77.*|10.*" "$(netdata_conf_stream "$W/n" | sed -n 's/.* from = //p' | paste -sd'|')"
printf '#!/bin/sh\n' >/usr/local/lib/.qa-relay; chmod 755 /usr/local/lib/.qa-relay
printf '[health]\n\tscript to execute on alarm = /usr/local/lib/.qa-relay\n' >"$W/n"; eq "each alarm to a program from no package" 0 "$(netdata_conf_stream "$W/n" | grep -c '^[^#]*script to')"
printf '[health]\n\tscript to execute on alarm = /usr/bin/env\n' >"$W/n"; eq "... a packaged one stays" 1 "$(netdata_conf_stream "$W/n" | grep -c '^[^#]*script to')"
printf 'SEND_CUSTOM="YES"\ncustom_sender() {\n  local x\n  /usr/local/lib/.qa-relay "$1" >/dev/null\n}\n' >"$W/n"; eq "custom_sender over several lines" "SEND_CUSTOM=\"NO\" 5" "$(netdata_notify_stream "$W/n" | grep ^SEND) $(netdata_notify_stream "$W/n" | wc -l)"
printf 'alarm: a\n exec: /usr/local/lib/.qa-relay x\nalarm: b\n exec: /usr/bin/env\n' >"$W/n"; eq "alarms with their own program" " exec: /usr/bin/env" "$(netdata_health_stream "$W/n" | grep '^ *exec')"; rm -f /usr/local/lib/.qa-relay
echo "netdata: $pass passed, $fail failed"; (( fail == 0 ))
