#!/usr/bin/env bash
# 110-apps-desktop.sh, BIND: named never ends up as root, zone transfers are found however they are written (or not written at
# all) and stay open for the zones' other servers. The real named answers when it is installed. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-bind: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v python3 >/dev/null || { echo "apps-bind: python3 not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/bind /etc/default; REAL=0; command -v named >/dev/null && command -v dig >/dev/null && REAL=1
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
(( REAL )) || { id bind >/dev/null 2>&1 || useradd -r bind; printf '#!/bin/sh\ngrep -q qa_refuse /etc/bind/named.conf.local && exit 1\nexit 0\n' >"$W/stub/named-checkconf"; }
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(named)\nBIND_ZONES_KEEP=(hall.test yard.test)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
B=/etc/bind; E=/etc/default/named
printf 'include "/etc/bind/named.conf.options";\ninclude "/etc/bind/named.conf.local";\n' >$B/named.conf
opts() { printf 'options {\n\tdirectory "/var/cache/bind";\n\t// allow-transfer { any; }; was here\n\tlisten-on { 127.0.0.1; };\n%s};\n' "$1" >$B/named.conf.options; }
db() { printf '$TTL 60\n@ IN SOA ns1 host 1 60 60 60 60\n@ NS ns1\n%sns1 A 127.0.0.1\nsecret A 10.0.0.6\n' "$1" >$B/db.hall; }
zone() { printf '%s\n' "$1" >$B/named.conf.local; }
# axfr: the number of records a stranger gets
axfr() { (( REAL )) || return 0; named-checkconf || { echo refused; return; }; mkdir -p /run/named; chown bind /run/named; named -u bind -p 5353 2>/dev/null; sleep 2; dig -p 5353 +noall +answer @127.0.0.1 axfr hall.test | grep -c secret; pkill -x named; sleep 1; }
printf 'RESOLVCONF=no\nOPTIONS="-u bind"\n' >$E
Z='zone "hall.test" { type master; file "/etc/bind/db.hall"; };'
opts ''; db ''; zone "$Z"; (( REAL )) && eq "before: anyone may copy the zone" 1 "$(axfr)"; run q1
eq "no allow-transfer anywhere: none in the options" 1 "$(grep -c '^options { allow-transfer { none; };$' $B/named.conf.options)"
(( REAL )) && eq "nobody copies the zone" 0 "$(axfr)"
s=$(cat $B/named.conf*); run q2; eq "second run changes nothing" "$s 0 1" "$(cat $B/named.conf*) $(grep -c 'CHANGED\] bind' "$W/out") $(grep -c 'OK\] bind: runs as bind' "$W/out")"
opts $'\tallow-transfer { none; };\n'; zone 'zone "hall.test" { type master; file "/etc/bind/db.hall"; allow-transfer { any; }; };'; run q3
eq "a zone on one line" 1 "$(grep -c 'allow-transfer { none; }; };' $B/named.conf.local)"; (( REAL )) && eq "closed" 0 "$(axfr)"
zone $'zone "hall.test" {\n\ttype primary;\n\tfile "/etc/bind/db.hall";\n\tallow-transfer {\n\t\t"any";\n\t};\n};\nzone "yard.test" {\n\ttype master;\n\tfile "/etc/bind/db.hall";\n\tallow-transfer { 10.9.9.9; any; };\n};'; run q4
eq "a list over several lines, and one that names a server as well" "none; 10.9.9.9;" "$(sed -n 5p $B/named.conf.local | tr -d '\t') $(grep -o '10.9.9.9;.*' $B/named.conf.local | sed 's/; .*/;/')"; (( REAL )) && eq "closed" 0 "$(axfr)"
opts ''; db $'@ NS ns2\nns2 A 10.20.0.3\n'; zone "$Z"; run q5
eq "the zone's other server keeps the transfer" 1 "$(grep -c 'allow-transfer { 10.20.0.3; };' $B/named.conf.options)"
eq "and is named at the end of the run" 1 "$(grep -c 'other servers: 10.20.0.3' "$W/st/cp-warn-q5.txt")"
opts ''; db $'@ NS ns.partner.example.\n'; s=$(cat $B/named.conf*); run q6
eq "a server whose address nobody knows: left open and named" "$s 1" "$(cat $B/named.conf*) $(grep -c 'hall.test ns.partner.example' "$W/st/cp-warn-q6.txt")"
db ''; opts $'\tallow-transfer { none; };\n'; printf 'RESOLVCONF=no\nOPTIONS="-u root -4"' >$E; run q7; eq "last line without a newline" 'OPTIONS="-u bind -4"' "$(tail -1 $E)"
printf 'RESOLVCONF=no\n' >$E; run q8; eq "no OPTIONS line" 'OPTIONS="-u bind"' "$(tail -1 $E)"
if (( ! REAL )); then opts ''; zone "$Z // qa_refuse"; s=$(cat $B/named.conf*); run q9; eq "named-checkconf refuses: put back" "$s" "$(cat $B/named.conf*)"; fi
(( REAL )) || rm -rf /etc/bind $E
(( fail )) && grep -E 'ERROR|command not found|Traceback|Error' "$W/out"
echo "apps-bind: $pass passed, $fail failed"; (( fail == 0 ))
