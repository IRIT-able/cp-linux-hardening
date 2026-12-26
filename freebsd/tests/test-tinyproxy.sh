#!/usr/bin/env bash
# tinyproxy_stream (lib/common.sh) as freebsd/110-apps-desktop.sh uses it: the account nobody in place of root, the
# README's MaxClients and Timeout, the Allow lines of TINYPROXY_ALLOW; and tinyproxy_logmode. Offline.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^TINYPROXY_AWK=/,/^tinyproxy_upstreams()/p' "$REPO/lib/common.sh" | sed '$d')"
eval "$(sed -n '/^tinyproxy_stream() {/,/^}/p; /^tinyproxy_logfile() /p; /^tinyproxy_logmode() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# The port's sample file, made weak.
printf '%s\n' 'User root' 'Group wheel' 'Port 8888' 'Timeout 600' 'LogFile "'"$T"'/tinyproxy.log"' 'LogLevel Warning' \
  'MaxClients 100' 'Allow 127.0.0.1' 'Allow 0.0.0.0/0' 'ConnectPort 443' 'ConnectPort 25' 'ViaProxyName "tinyproxy"' >"$T/c"
act() { grep -Ev '^[[:space:]]*(#|$)' "$T/out"; }
TINYPROXY_ALLOW=(10.20.30.0/24)
TINYPROXY_MAX_CLIENTS=50 TINYPROXY_TIMEOUT=300 TP_ACCOUNT=nobody tinyproxy_stream "$T/c" yes >"$T/out"
eq "not root: nobody" "User nobody|Group nobody" "$(act | grep -E '^(User|Group) ' | paste -sd'|')"
eq "the README's limits" "MaxClients 50|Timeout 300" "$(act | grep -E '^(MaxClients|Timeout) ' | sort | paste -sd'|')"
eq "Allow lines: the README's network and this machine" "10.20.30.0/24 127.0.0.1" "$(act | awk '$1=="Allow"{print $2}' | sort | paste -sd' ')"
eq "CONNECT only to 443 and 563" "443 563" "$(act | awk '$1=="ConnectPort"{print $2}' | sort | paste -sd' ')"
# The README's own list: only its ports stay (563 goes too), and a bad value in it leaves the usual two.
TINYPROXY_CONNECT_PORTS="443" TP_ACCOUNT=nobody tinyproxy_stream "$T/c" yes >"$T/cp1"
eq "TINYPROXY_CONNECT_PORTS=443: only 443, 25 commented out" "443|1" "$(awk '$1=="ConnectPort"{print $2}' "$T/cp1" | paste -sd' ')|$(grep -c '^# disabled by cp scripts: ConnectPort 25' "$T/cp1")"
TINYPROXY_CONNECT_PORTS="https" TP_ACCOUNT=nobody tinyproxy_stream "$T/c" yes >"$T/cp2"
eq "a value that is no port number: the usual 443 and 563" "443 563" "$(awk '$1=="ConnectPort"{print $2}' "$T/cp2" | sort | paste -sd' ')"
cp "$T/cp1" "$T/cp3"; TINYPROXY_CONNECT_PORTS="443" TP_ACCOUNT=nobody tinyproxy_stream "$T/cp3" yes >"$T/cp4"
eq "TINYPROXY_CONNECT_PORTS: a second pass changes nothing" "" "$(diff "$T/cp3" "$T/cp4")"
eq "LogLevel Connect, Via header off" "LogLevel Connect|DisableViaHeader Yes" "$(act | grep -E '^(LogLevel|DisableViaHeader) ' | paste -sd'|')"
eq "Port kept" 1 "$(act | grep -cx 'Port 8888')"
cp "$T/out" "$T/h"; TINYPROXY_MAX_CLIENTS=50 TINYPROXY_TIMEOUT=300 TP_ACCOUNT=nobody tinyproxy_stream "$T/h" yes >"$T/h2"
eq "a hardened file stays as it is" 1 "$(cmp -s "$T/h" "$T/h2" && echo 1)"
TINYPROXY_ALLOW=()
# A lower value stays; none of them set: the file's own values stay.
printf '%s\n' 'User nobody' 'Group nobody' 'MaxClients 10' 'Timeout 60' 'Allow 127.0.0.1' >"$T/c2"
eq "lower limits stay" "MaxClients 10|Timeout 60" "$(TINYPROXY_MAX_CLIENTS=50 TINYPROXY_TIMEOUT=300 TP_ACCOUNT=nobody tinyproxy_stream "$T/c2" | grep -E '^(MaxClients|Timeout) ' | paste -sd'|')"
eq "no README limits: the file's values stay" "MaxClients 100|Timeout 600" "$(TP_ACCOUNT=nobody tinyproxy_stream "$T/c" | grep -E '^(MaxClients|Timeout) ' | sort | paste -sd'|')"
eq "missing limits are added" "MaxClients 50|Timeout 300" "$(printf 'User nobody\n' >"$T/c3"; TINYPROXY_MAX_CLIENTS=50 TINYPROXY_TIMEOUT=300 tinyproxy_stream "$T/c3" | grep -E '^(MaxClients|Timeout) ' | paste -sd'|')"
eq "Linux keeps its own account" "User tinyproxy" "$(tinyproxy_stream "$T/c" | grep '^User ')"
# The log: a mode others write to is closed (fix stands in for the real one).
fix() { shift; "$@"; }
touch "$T/tinyproxy.log"; chmod 666 "$T/tinyproxy.log"; tinyproxy_logmode "$T/c"
eq "log closed to others" 644 "$(stat -c %a "$T/tinyproxy.log" 2>/dev/null || stat -f %Lp "$T/tinyproxy.log")"
eq "the section is in the FreeBSD module" 1 "$(grep -c '^section "tinyproxy (TINYPROXY_FIX)"' "$REPO/freebsd/110-apps-desktop.sh")"
echo "tinyproxy (FreeBSD): $pass passed, $fail failed"; (( fail == 0 ))
