#!/usr/bin/env bash
# 50-services.sh: mumble-server.ini through murmur_stream (no ping answers, user and message limits, Ice on loopback
# with a write secret, not on the public server list, autoban on), port and server password kept, mode 640, and the
# old file put back when the service does not come back. Runs as root in a container with mumble-server installed
# (systemctl is a stub).
if (( EUID != 0 )); then echo "murmur: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/mumble-server.ini ]] || { echo "murmur: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
M=/etc/mumble-server.ini; cp -a $M /root/qa-murmur.ini
# Planted values go in the server block (before the first [section]), as an image would edit them.
python3 - "$M" <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
s = re.sub(r'(?m)^[;#]?[ \t]*serverpassword=.*$', 'serverpassword=Qa-Pass-1234', s, 1)
s = re.sub(r'(?m)^[;#]?[ \t]*users=.*$', 'users=900', s, 1)
s = re.sub(r'(?m)^[;#]?[ \t]*messageburst=.*$', 'messageburst=400', s, 1)
s = re.sub(r'(?m)^[;#]?[ \t]*ice=.*$', 'ice="tcp -h 0.0.0.0 -p 6502"', s, 1)
s = re.sub(r'(?m)^[;#]?[ \t]*allowping=.*$', 'allowping=true', s, 1)
i = s.find('\n[')
s = s[:i] + '\nregisterName=QA Public Room\nautobanAttempts=0\n' + s[i:]
open(p, 'w').write(s)
PY
chmod 644 $M
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(mumble-server)\nMURMUR_USERS="40"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
top() { awk '/^[ \t]*\[/ && tolower($0) !~ /general/ {exit} {print}' $M | grep -Ev '^[[:space:]]*([#;]|$)'; }
eq "no ping answers" "allowping=false" "$(top | grep -i '^allowping=')"
eq "users at most MURMUR_USERS" "users=40" "$(top | grep -i '^users=')"
eq "messageburst at most 5" "messageburst=5" "$(top | grep -i '^messageburst=')"
eq "Ice on loopback" 'ice="tcp -h 127.0.0.1 -p 6502"' "$(top | grep -i '^ice=')"
eq "Ice asks for a write secret" 1 "$(top | grep -ciE '^icesecretwrite=[A-Za-z0-9]{16,}$')"
eq "not on the public server list" 0 "$(top | grep -ci '^registerName=')"
eq "autoban on again" "autobanAttempts=10" "$(top | grep -i '^autobanAttempts=')"
eq "server password kept" 1 "$(grep -cx 'serverpassword=Qa-Pass-1234' $M)"
eq "port kept as it was" "$(grep -Ei '^[[:space:]]*port=' /root/qa-murmur.ini | head -1)" "$(grep -Ei '^[[:space:]]*port=' $M | head -1)"
eq "the [Ice] section is still there, after the server block" 1 "$(grep -c '^\[Ice\]' $M)"
eq "nothing added after [Ice]" 0 "$(awk '/^\[Ice\]/{s=1;next} s' $M | grep -ciE '^(allowping|icesecretwrite)=')"
eq "mode 640" 640 "$(stat -c %a $M)"
eq "the secret is not printed" 0 "$(grep -ciE 'icesecretwrite=[A-Za-z0-9]{8}' "$W/out")"
eq "a second run changes nothing" 1 "$(cp -a $M $W/once; (cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply >/dev/null 2>&1); cmp -s $M $W/once && echo 1)"
# murmurd in the foreground for a few seconds: it prints the settings it rejects before it starts serving.
eq "murmurd starts with the result and rejects nothing" 0 "$(timeout -k 2 6 murmurd -fg -ini $M >$W/mlog 2>&1; grep -ciE 'invalid|error|failed to parse|unknown' $W/mlog)"
# The service does not come back: the old file is put back.
cp -a /root/qa-murmur.ini $M; printf 'allowping=true\n' | cat - $M >$W/t && cat $W/t >$M; cp -a $M $W/before
(cd "$W" && CP_TS=qa2 QA_DOWN=1 yes | QA_DOWN=1 CP_TS=qa2 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "file put back when the service does not start" 1 "$(cmp -s $M $W/before && echo 1)"
cp -a /root/qa-murmur.ini $M
echo "murmur: $pass passed, $fail failed"; (( fail == 0 ))
