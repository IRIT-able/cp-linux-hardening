#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh, net-snmp snmpd: an open read community gets SNMP_SOURCE, outside trap sinks and a network
# AgentX socket are commented out, authtrapenable 2 becomes 1, mode 600; snmpd is restarted and must run, or all is put back.
# Runs on Linux with the FreeBSD stand-in (root, in a container: tests/run-tests.sh).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "freebsd-snmp-settings: needs root - tests/run-tests.sh runs it in a container"; exit 0; }
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh"
mkdir -p /usr/local/etc/snmp; SN=/usr/local/etc/snmp/snmpd.conf
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/snmpd; chmod 755 /usr/local/etc/rc.d/snmpd
plant() { cat >$SN <<'C'
agentaddress udp:161,tcp:161
rocommunity  ro-sample
trap2sink 10.20.30.9 ro-sample
trap2sink 203.0.113.77 ro-sample
agentXSocket tcp:0.0.0.0:705
authtrapenable 2
C
chmod 644 $SN; touch "$W/svc/snmpd"; }
conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd snmpd)' "$@"; }
plant; conf 'SNMP_SOURCE="10.20.30.0/24"'; bsd_run 110-apps-desktop apply; c=$(grep -v '^#' $SN)
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "the open community has the network" 1 "$(grep -c '^rocommunity ro-sample 10.20.30.0/24 ' <<<"$c")"
eq "the outside trap sink is gone, the station's stays" "0 1" "$(grep -c '^trap2sink 203' <<<"$c") $(grep -c '^trap2sink 10.20.30.9' <<<"$c")"
eq "the network AgentX socket is gone" 0 "$(grep -c '^agentXSocket' <<<"$c")"
eq "authtrapenable 1" 1 "$(grep -c '^authtrapenable 1 ' <<<"$c")"
eq "the file keeps its line count" 6 "$(wc -l <$SN)"
eq "mode 600" 600 "$(stat -c %a $SN)"
eq "restarted, still running" "yes yes" "$(grep -q 'service snmpd restart' "$W/calls" && echo yes) $([[ -e $W/svc/snmpd ]] && echo yes)"
s=$(cat $SN); bsd_run 110-apps-desktop apply; eq "a second run changes nothing" "$s" "$(cat $SN)"
# no SNMP_SOURCE: the open community is reported and left
plant; conf; bsd_run 110-apps-desktop apply
eq "no SNMP_SOURCE: the community is left" 1 "$(grep -cx 'rocommunity  ro-sample' $SN)"
eq "and the report says which option" 1 "$(grep -c 'set SNMP_SOURCE' "$W/out" | sed 's/^[1-9][0-9]*$/1/')"
# snmpd does not come back: everything is put back
plant; conf 'SNMP_SOURCE="10.20.30.0/24"'; s=$(cat $SN); touch "$W/norestart"; bsd_run 110-apps-desktop apply; rm -f "$W/norestart"
eq "snmpd down after the edit: the old file is back" "$s" "$(cat $SN)"
rm -rf "$W" /usr/local/etc/snmp
echo "freebsd-snmp-settings: $pass passed, $fail failed"; (( fail == 0 ))
