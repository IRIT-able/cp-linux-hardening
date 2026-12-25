#!/usr/bin/env bash
# Offline: the snmpd.conf helpers of lib/common.sh. Run: bash tests/sh/test-snmp.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^snmp_rw_to_ro_stream\(\)/,/^}/' "$REPO/lib/common.sh" | head -1)"
eval "$(awk '/^snmp_prog_lines\(\)/ {on=1} on {print} on && /^}/ {exit}' "$REPO/lib/common.sh")"
eval "$(awk '/^lines_comment_stream\(\)/ {on=1} on {print} on && /^}/ {exit}' "$REPO/lib/common.sh")"
cat >"$T/snmpd.conf" <<'C'
agentaddress udp:161
sysLocation  tower room
rocommunity  harbourview  10.0.0.0/8
 rwcommunity  quayside  default
rwcommunity6 quayside6 default
rwuser  pilot
# rwcommunity  old  default
extend  battery  /usr/local/lib/quay/battery-check --short
extend  uptime  /usr/bin/uptime
pass .1.3.6.1.4.1.99 /opt/quay/oid-pass
#extend  nope  /usr/local/lib/quay/nope
RWUser  relief
Extend  tide  /opt/quay/tide
C
out=$(snmp_rw_to_ro_stream "$T/snmpd.conf")
eq "rwcommunity read-only" 1 "$(grep -c '^ rocommunity  quayside  default$' <<<"$out")"
eq "rwcommunity6 read-only" 1 "$(grep -cx 'rocommunity6 quayside6 default' <<<"$out")"
eq "rwuser read-only" 1 "$(grep -cx 'rouser  pilot' <<<"$out")"
eq "capitals, as snmpd reads them" 1 "$(grep -cx 'roUser  relief' <<<"$out")"
eq "commented rw line untouched" 1 "$(grep -cx '# rwcommunity  old  default' <<<"$out")"
eq "agentaddress untouched" 1 "$(grep -cx 'agentaddress udp:161' <<<"$out")"
eq "program lines" "8 /usr/local/lib/quay/battery-check|9 /usr/bin/uptime|10 /opt/quay/oid-pass|13 /opt/quay/tide" "$(snmp_prog_lines "$T/snmpd.conf" | tr '\t' ' ' | paste -sd'|')"
out=$(lines_comment_stream "$T/snmpd.conf" 8 10)
eq "lines 8 and 10 commented" 2 "$(grep -c '^# disabled by cp scripts: \(extend  battery\|pass \)' <<<"$out")"
eq "line 9 kept" 1 "$(grep -cx 'extend  uptime  /usr/bin/uptime' <<<"$out")"
eq "line count kept" "$(wc -l <"$T/snmpd.conf")" "$(wc -l <<<"$out")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
