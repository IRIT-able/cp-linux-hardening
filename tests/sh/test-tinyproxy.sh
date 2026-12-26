#!/usr/bin/env bash
# 50-services.sh: tinyproxy settings through tinyproxy_stream, tried on a spare port before they are written.
# Runs as root in a container with tinyproxy installed (systemctl is a stub).
if (( EUID != 0 )); then echo "tinyproxy: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v tinyproxy >/dev/null && [[ -f /etc/tinyproxy/tinyproxy.conf ]] || { echo "tinyproxy: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=/etc/tinyproxy/tinyproxy.conf; B=/root/qa-tinyproxy.conf; cp -a $T $B
sed -i -e 's/^User .*/User root/' -e 's/^LogLevel .*/LogLevel Error/' $T
printf '%s\n' 'Allow 0.0.0.0/0' 'Allow 192.0.2.0/24' 'Upstream http relay.qa-proxy.example:3128' 'XTinyproxy Yes' 'DisableViaHeader No' 'ConnectPort 25' 'ConnectPort 443' >>$T
chmod 666 $T
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(tinyproxy)\nTINYPROXY_ALLOW=("198.51.100.0/22")\nTINYPROXY_MAX_CLIENTS="50"\nTINYPROXY_TIMEOUT="300"\n' >>"$W/config.conf"
LF=$(awk 'tolower($1) == "logfile" { v = $2; gsub(/"/, "", v); f = v } END { print f }' $T); mkdir -p "$(dirname "$LF")"; touch "$LF"; chmod 666 "$LF"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' $T; }
eq "no Upstream" 0 "$(act | grep -c '^Upstream')"
eq "XTinyproxy No" 1 "$(act | grep -cx 'XTinyproxy No')"
eq "DisableViaHeader Yes" 1 "$(act | grep -cx 'DisableViaHeader Yes')"
eq "User tinyproxy" 1 "$(act | grep -cx 'User tinyproxy')"
eq "LogLevel Connect" 1 "$(act | grep -cx 'LogLevel Connect')"
eq "ConnectPort only 443 and 563" "443 563" "$(act | awk '$1=="ConnectPort"{print $2}' | sort | tr '\n' ' ' | sed 's/ $//')"
eq "Allow lines" "127.0.0.1 198.51.100.0/22 ::1" "$(act | awk '$1=="Allow"{print $2}' | sort | tr '\n' ' ' | sed 's/ $//')"
eq "Port kept" 1 "$(act | grep -cx 'Port 8888')"
eq "the README's limits" "MaxClients 50|Timeout 300" "$(act | grep -E '^(MaxClients|Timeout) ' | sort | paste -sd'|')"
eq "the log closed to others" 0 "$(( 8#$(stat -c %a "$LF") & 8#022 ))"
eq "not writable by others" 0 "$(( 8#$(stat -c %a $T) & 8#022 ))"
eq "tinyproxy starts with the result" 0 "$(timeout 2 tinyproxy -d -c $T >/dev/null 2>&1; r=$?; [[ $r == 124 ]] && echo 0 || echo $r)"
# A file tinyproxy cannot start with is left as it was.
cp -a $B $T; printf 'Upstream http relay.qa-proxy.example:3128\nNoSuchDirective 1\n' >>$T; cp -a $T $W/bad
CP_TS=qa2; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "file left when tinyproxy would not start" 1 "$(cmp -s $T $W/bad && echo 1)"
# A file that already went through the scripts and then got the same unsafe lines again: still one of each.
cp -a $B $T; (cd "$W" && CP_TS=qa3 yes | bash ./50-services.sh --apply >"$W/out3" 2>&1)
printf '%s\n' 'DisableViaHeader No' 'ConnectPort 443' >>$T
CP_TS=qa4; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out4" 2>&1)
eq "second pass: one DisableViaHeader" 1 "$(act | grep -c '^DisableViaHeader')"
eq "second pass: ConnectPort once each" "443 563" "$(act | awk '$1=="ConnectPort"{print $2}' | sort | tr '\n' ' ' | sed 's/ $//')"
eq "second pass: tinyproxy starts" 0 "$(timeout 2 tinyproxy -d -c $T >/dev/null 2>&1; r=$?; [[ $r == 124 ]] && echo 0 || echo $r)"
# No list in the config: a wide Allow, or no Allow line at all, leaves this machine and, for a required proxy, the
# private networks; an Upstream for one domain and an account of its own stay.
. "$REPO/lib/common.sh"; TINYPROXY_ALLOW=(); al() { tinyproxy_stream "$W/t" "${1:-no}" | awk '$1 == "Allow" { print $2 }' | paste -sd' ' -; }
echo 'Allow 0.0.0.0/0' >"$W/t"; eq "only a wide Allow: this machine" "127.0.0.1 ::1" "$(al)"
eq "required: the private networks too" "127.0.0.1 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16" "$(al yes)"
echo 'Port 8888' >"$W/t"; eq "no Allow line is every address" "127.0.0.1 ::1" "$(al)"
printf 'Allow 127.0.0.1\nAllow ::0/0\nAllow 10.47.0.0/16\n' >"$W/t"; eq "::0/0 is every address, a network stays" "127.0.0.1 10.47.0.0/16 ::1" "$(al)"
printf 'Upstream http 127.0.0.1:8000 ".intranet"\nUpstream http 203.0.113.8:3128\nUpstream http 203.0.113.8:3128 "*"\nUser nobody\nGroup nogroup\n' >"$W/t"
eq "an Upstream for one domain stays, an outside one goes; the account stays" "1 0 1" "$(tinyproxy_stream "$W/t" | grep -c '^Upstream http 127') $(tinyproxy_stream "$W/t" | grep -c '^Upstream http 203') $(tinyproxy_stream "$W/t" | grep -cx 'User nobody')"
# The README's own list of CONNECT ports: only 443 stays, 563 and 25 go; tinyproxy still starts with it.
printf 'ConnectPort 443\nConnectPort 563\nConnectPort 25\n' >"$W/t"
eq "TINYPROXY_CONNECT_PORTS=443: only 443" "443" "$(TINYPROXY_CONNECT_PORTS="443" tinyproxy_stream "$W/t" | awk '$1=="ConnectPort"{print $2}' | paste -sd' ')"
cp -a $B $T; echo 'TINYPROXY_CONNECT_PORTS="443"' >>"$W/config.conf"
(cd "$W" && CP_TS=qa6 bash -c 'yes | bash ./50-services.sh --apply' >"$W/out6" 2>&1)
eq "with the README's port list: ConnectPort 443 alone, tinyproxy starts" "443|0" "$(act | awk '$1=="ConnectPort"{print $2}' | paste -sd' ')|$(timeout 2 tinyproxy -d -c $T >/dev/null 2>&1; r=$?; [[ $r == 124 ]] && echo 0 || echo $r)"
sed -i '/^TINYPROXY_CONNECT_PORTS=/d' "$W/config.conf"
cp -a $B $T; mkdir -p /var/log/qa-proxy; touch /var/log/qa-proxy/t.log; chmod 750 /var/log/qa-proxy
sed -i -E -e 's/^(User|Group) .*/\1 root/' -e 's|^LogFile .*|LogFile "/var/log/qa-proxy/t.log"|' -e '/^Allow/d' $T; echo 'Allow 0.0.0.0/0' >>$T; sed -i '/^TINYPROXY_ALLOW/d' "$W/config.conf"
(cd "$W" && CP_TS=qa5 bash -c 'yes | bash ./50-services.sh --apply' >"$W/out5" 2>&1)
eq "root's log goes to the new account" 0 "$(runuser -u tinyproxy -- sh -c 'echo x >>/var/log/qa-proxy/t.log'; echo $?)"
eq "the end summary names TINYPROXY_ALLOW" 1 "$(grep -c 'set TINYPROXY_ALLOW' "$CP_STATE_DIR/cp-warn-qa5.txt")"
rm -rf /var/log/qa-proxy
mv $B $T
echo "tinyproxy: $pass passed, $fail failed"; (( fail == 0 ))
