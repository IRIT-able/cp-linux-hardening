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
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(tinyproxy)\nTINYPROXY_ALLOW=("198.51.100.0/22")\n' >>"$W/config.conf"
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
mv $B $T
echo "tinyproxy: $pass passed, $fail failed"; (( fail == 0 ))
