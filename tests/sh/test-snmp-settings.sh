#!/usr/bin/env bash
# snmpd.conf settings (lib/common.sh snmp_conf_plan / snmp_plan_stream, used by 110-apps-desktop.sh on Linux and FreeBSD):
# a read community open to every address gets SNMP_SOURCE, trap sinks on outside addresses and an AgentX socket on the
# network are commented out, authtrapenable 2 becomes 1; host names, "public" and a missing SNMP_SOURCE are only reported.
# Offline part: the helpers. Root part (a container with net-snmp): a whole Linux run that snmpd still takes.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/s.conf" <<'C'
agentaddress udp:161,tcp:161
rocommunity  ro-sample
rocommunity  harbourview  10.0.0.0/8
rocommunity6 quay6 default
rocommunity  public  default  .1.3.6.1.2.1.1
trap2sink 10.20.30.9 ro-sample
trap2sink 203.0.113.77 ro-sample
informsink udp:198.51.100.4:162 ro-sample
trapsink monitor.quay.example ro-sample
agentXSocket tcp:0.0.0.0:705
agentXSocket tcp:127.0.0.1:705
authtrapenable 2
# trap2sink 192.0.2.1 old
C
( . "$REPO/lib/common.sh" 2>/dev/null; set +eu
  SNMP_SOURCE="" SNMP_SOURCE6="" SNMP_TRAP_KEEP=()
  snmp_conf_plan "$T/s.conf" >"$T/p0"
  SNMP_SOURCE=10.20.30.0/24 SNMP_SOURCE6=fd00:50::/64 SNMP_TRAP_KEEP=(203.0.113.77)
  snmp_conf_plan "$T/s.conf" >"$T/p1"
  snmp_plan_stream "$T/s.conf" "$T/p1" >"$T/out"
) 2>&1 | head -3
k() { awk -F'\t' -v w="$2" '$1 == w { print $2 }' "$1" | paste -sd,; }
eq "no SNMP_SOURCE: open communities only reported, one with its own source not" "2,4,5" "$(k "$T/p0" note | tr ',' '\n' | sort -nu | grep -E '^[2-5]$' | paste -sd,)"
eq "no SNMP_SOURCE: nothing set for them" "" "$(k "$T/p0" src)"
eq "outside trap sinks off, the private one stays, a host name is only reported" "7,8,10" "$(k "$T/p0" off)"
eq "a trap sink by name reported" 1 "$(awk -F'\t' '$1 == "note" && $2 == 9' "$T/p0" | wc -l)"
eq "authtrapenable 2 becomes 1" "authtrapenable 1" "$(awk -F'\t' '$1 == "set" { print $3 }' "$T/p0")"
eq "\"public\" reported" 1 "$(awk -F'\t' '$1 == "note" && $2 == 5 && /tries first/' "$T/p0" | wc -l)"
eq "with SNMP_SOURCE: the open communities get it (v6 gets SNMP_SOURCE6, an OID kept)" "rocommunity ro-sample 10.20.30.0/24|rocommunity6 quay6 fd00:50::/64|rocommunity public 10.20.30.0/24 .1.3.6.1.2.1.1" "$(awk -F'\t' '$1 == "src" { print $3 }' "$T/p1" | paste -sd'|')"
eq "a community with its own source is left" "" "$(awk -F'\t' '$2 == 3 && $1 != "note"' "$T/p1")"
eq "SNMP_TRAP_KEEP keeps that sink" "8,10" "$(k "$T/p1" off)"
eq "the network AgentX socket goes, the local one stays" "10" "$(k "$T/p1" off | tr ',' '\n' | grep -E '^1[01]$' | paste -sd,)"
eq "every line stays on its own line" "$(wc -l <"$T/s.conf")" "$(wc -l <"$T/out")"
eq "the edited lines" "rocommunity ro-sample 10.20.30.0/24   # cp-linux-hardening (was: rocommunity  ro-sample)|# disabled by cp scripts: informsink udp:198.51.100.4:162 ro-sample|# disabled by cp scripts: agentXSocket tcp:0.0.0.0:705|authtrapenable 1   # cp-linux-hardening (was: authtrapenable 2)" "$(sed -n '2p;8p;10p;12p' "$T/out" | paste -sd'|')"
eq "comments untouched" "# trap2sink 192.0.2.1 old" "$(tail -1 "$T/out")"
if (( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] && command -v snmpd >/dev/null; then
  snmpd -C -c "$T/out" -Lo -H >/dev/null 2>&1; eq "snmpd reads the result" 0 $?
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
  printf '#!/bin/sh\ncase "$1" in is-active|is-enabled) exit 0 ;; esac\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"
  export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"; S=/etc/snmp/snmpd.conf; cp "$T/s.conf" $S; chmod 644 $S
  { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(snmpd)\nSNMP_SOURCE="10.20.30.0/24"\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
  (cd "$W" && bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1)
  c=$(grep -v '^#' $S)
  eq "run: no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
  eq "run: the open community has the network" 1 "$(grep -c '^rocommunity ro-sample 10.20.30.0/24 ' <<<"$c")"
  eq "run: outside trap sinks gone" 0 "$(grep -cE '^(trap2sink 203|informsink)' <<<"$c")"
  eq "run: network AgentX gone, local kept" "0 1" "$(grep -c '^agentXSocket tcp:0' <<<"$c") $(grep -c '^agentXSocket tcp:127' <<<"$c")"
  eq "run: authtrapenable 1" 1 "$(grep -c '^authtrapenable 1 ' <<<"$c")"
  eq "run: mode 600" 600 "$(stat -c %a $S)"
  snmpd -C -c $S -Lo -H >/dev/null 2>&1; eq "run: snmpd reads the edited file" 0 $?
  s=$(cat $S); (cd "$W" && bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); eq "run: a second run changes nothing" "$s" "$(cat $S)"
  rm -rf "$W"
fi
rm -rf "$T"
echo "snmp-settings: $pass passed, $fail failed"; (( fail == 0 ))
