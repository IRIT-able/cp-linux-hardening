#!/usr/bin/env bash
# bitlbee_stream (lib/common.sh) on bitlbee.conf(5); with bitlbee installed, the stock file must not change and the
# daemon must start with the result.
# Run: bash tests/sh/test-bitlbee.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^bitlbee_stream() {/,/^}$/p' "$REPO/lib/common.sh")"
cat >"$T/b.conf" <<'C'
[settings]
# User = bitlbee
User = root
DaemonInterface = 0.0.0.0
DaemonPort = 6667
AuthMode = Open
OperPassword = Plain-Secret-1
Proxy = socks5://relay.qa-elsewhere.example:1080
[defaults]
Proxy = nothing-here
C
out=$(bitlbee_stream "$T/b.conf" bitlbee "" no)
eq "User root -> bitlbee" 1 "$(grep -c '^User = bitlbee$' <<<"$out")"
eq "plain OperPassword commented out" 1 "$(grep -c '^# OperPassword = Plain' <<<"$out")"
eq "Proxy in [settings] commented out" 1 "$(grep -c '^# Proxy = socks5' <<<"$out")"
eq "AuthMode Open left without the README's mode" 1 "$(grep -c '^AuthMode = Open$' <<<"$out")"
eq "interface, port and other sections kept" "DaemonInterface = 0.0.0.0|DaemonPort = 6667|Proxy = nothing-here" "$(grep -E '^(DaemonI|DaemonP|Proxy = n)' <<<"$out" | paste -sd'|')"
out=$(bitlbee_stream "$T/b.conf" bitlbee Registered no)
eq "AuthMode Open -> Registered" 1 "$(grep -c '^AuthMode = Registered$' <<<"$out")"
out=$(bitlbee_stream "$T/b.conf" bitlbee "" yes)
eq "BITLBEE_PROXY=yes keeps the Proxy" 1 "$(grep -c '^Proxy = socks5' <<<"$out")"
printf '[settings]\nUser = bitlbee\nAuthMode = Registered\nOperPassword = md5:abcdefabcdefabcdef\n' >"$T/ok.conf"
eq "a hardened file is left as it is" "" "$(diff <(bitlbee_stream "$T/ok.conf" bitlbee Registered no) "$T/ok.conf")"
if command -v bitlbee >/dev/null && [[ -f /etc/bitlbee/bitlbee.conf ]]; then
  eq "stock bitlbee.conf is left as it is" "" "$(diff <(bitlbee_stream /etc/bitlbee/bitlbee.conf bitlbee Registered no) /etc/bitlbee/bitlbee.conf)"
  sed 's/^DaemonPort = 6667/DaemonPort = 16667/' "$T/b.conf" >"$T/live.conf"; bitlbee_stream "$T/live.conf" bitlbee Registered no >"$T/live.new"
  bitlbee -D -c "$T/live.new" -P "$T/bb.pid" >"$T/bb.out" 2>&1; sleep 2
  eq "real bitlbee starts with the result" 1 "$( [[ -s $T/bb.pid ]] && kill -0 "$(cat "$T/bb.pid")" 2>/dev/null && echo 1 || { cat "$T/bb.out"; echo 0; })"
  [[ -s $T/bb.pid ]] && kill "$(cat "$T/bb.pid")" 2>/dev/null
else echo "SKIP real bitlbee (not installed)"; fi
echo "bitlbee: $pass passed, $fail failed"; (( fail == 0 ))
