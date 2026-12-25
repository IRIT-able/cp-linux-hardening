#!/usr/bin/env bash
# 50-services.sh: Cockpit through cockpit_conf_stream and cockpit_socket_stream - AllowUnencrypted and LoginTo false,
# Origins/ProtocolHeader/ForwardedForHeader commented out unless COCKPIT_PROXY, IdleTimeout 0 back to 15, a drop-in
# port other than 9090 commented out with its reset line. Runs as root in a container (systemctl is a stub).
if (( EUID != 0 )); then echo "cockpit: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /etc/cockpit /etc/systemd/system/cockpit.socket.d
printf '[WebService]\nAllowUnencrypted = true\nOrigins = https://far.example:9090 https://*.example\nProtocolHeader = X-Forwarded-Proto\nLoginTo = true\nMaxStartups = 10\n\n[Session]\nIdleTimeout = 0\n' >/etc/cockpit/cockpit.conf
printf '[Socket]\nListenStream=\nListenStream=9091\n' >/etc/systemd/system/cockpit.socket.d/listen.conf
printf '[Socket]\nListenStream=\nListenStream=127.0.0.1:9090\n' >/etc/systemd/system/cockpit.socket.d/local.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
C=/etc/cockpit/cockpit.conf
eq "AllowUnencrypted false" 1 "$(act $C | grep -c '^AllowUnencrypted = false')"
eq "LoginTo false" 1 "$(act $C | grep -c '^LoginTo = false')"
eq "Origins: the wildcard goes, a named address stays and is reported" "1 1" "$(act $C | grep -cx 'Origins = https://far.example:9090') $(grep -c 'these web addresses: Origins = https://far.example:9090' "$W/out")"
eq "ProtocolHeader commented" 0 "$(act $C | grep -c '^ProtocolHeader')"
eq "IdleTimeout 15" 1 "$(act $C | grep -c '^IdleTimeout = 15')"
eq "other setting kept" 1 "$(act $C | grep -c '^MaxStartups = 10')"
eq "port 9091 and its reset commented" 0 "$(act /etc/systemd/system/cockpit.socket.d/listen.conf | grep -c ListenStream)"
eq "a 9090 drop-in stays" "$(printf '[Socket]\nListenStream=\nListenStream=127.0.0.1:9090')" "$(cat /etc/systemd/system/cockpit.socket.d/local.conf)"
eq "second run: nothing left" 0 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'CHANGED.*Cockpit')"
printf '[WebService]\nOrigins = https://proxy.example\nProtocolHeader = X-Forwarded-Proto\n[Session]\nIdleTimeout = 10\n' >$C
eval "$(sed -n '/^cockpit_conf_stream() {/,/^}/p' "$REPO/lib/common.sh")"
eq "COCKPIT_PROXY=yes keeps the proxy lines and a shorter idle limit" "$(cat $C)" "$(COCKPIT_PROXY=yes cockpit_conf_stream $C)"
printf '[webservice]\nallowunencrypted = yes\nLoginTo = 1\n' >$C
eq "yes, 1 and lower-case names count" 2 "$(cockpit_conf_stream $C | grep -c '= false')"
# A required Cockpit on another port: only reported. With COCKPIT_PORT it moves, and comes back to the old port when
# that one is taken. A web server here that hands requests on to it: ProtocolHeader stays.
for u in cockpit.socket cockpit.service; do [[ -e /lib/systemd/system/$u ]] || printf '[Unit]\nDescription=qa\n' >/lib/systemd/system/$u; done
D=/etc/systemd/system/cockpit.socket.d; rm -f $D/*; printf '[Socket]\nListenStream=\nListenStream=9443\n' >$D/listen.conf; cp $D/listen.conf "$W/listen.old"
printf '[WebService]\nAllowUnencrypted = true\nOrigins = https://admin.example\nProtocolHeader = X-Forwarded-Proto\n' >$C
mkdir -p /etc/nginx/conf.d; echo 'server { location / { proxy_pass http://127.0.0.1:9443; } }' >/etc/nginx/conf.d/qa.conf
export QA_SYS="$W/sys"; mkdir -p "$QA_SYS"/{on,enabled,masked}; cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; : >"$QA_SYS/on/cockpit.socket"
printf '#!/bin/sh\ngrep -q "^ListenStream=9443" %s/listen.conf\n' $D >"$QA_SYS/start-cockpit.socket"; chmod +x "$QA_SYS/start-cockpit.socket"
echo 'REQUIRED_SERVICES=(cockpit.socket)' >>"$W/config.conf"
(cd "$W" && CP_TS=qa3 CP_ASSUME_YES=1 bash ./50-services.sh --apply >"$W/out3" 2>&1 </dev/null)
eq "required on another port: left and reported" "0 1" "$(cmp -s $D/listen.conf "$W/listen.old"; echo $?) $(grep -c 'answers on port 9443, not 9090' "$W/out3")"
eq "behind a web server here: ProtocolHeader and Origins stay" 2 "$(act $C | grep -cE '^(ProtocolHeader|Origins)')"
eq "... and plain HTTP goes" 1 "$(act $C | grep -c '^AllowUnencrypted = false')"
echo 'COCKPIT_PORT="9090"' >>"$W/config.conf"
(cd "$W" && CP_TS=qa4 CP_ASSUME_YES=1 bash ./50-services.sh --apply >"$W/out4" 2>&1 </dev/null)
eq "the socket does not come back: drop-in put back, socket on" "0 on" "$(cmp -s $D/listen.conf "$W/listen.old"; echo $?) $([[ -e $QA_SYS/on/cockpit.socket ]] && echo on)"
rm -f /etc/nginx/conf.d/qa.conf
rm -rf /etc/cockpit /etc/systemd/system/cockpit.socket.d
echo "cockpit: $pass passed, $fail failed"; (( fail == 0 ))
