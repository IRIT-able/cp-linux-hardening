#!/usr/bin/env bash
# 50-services.sh (RADIUS_FIX): a clients.conf client for every address (ipaddr 0.0.0.0/0, ::/0 or *; also a block written
# on one line with its settings split by commas) is commented out,
# localhost and a client for the README's network stay, RADIUS_CLIENTS_KEEP keeps a named one. With RADIUS_USERS set, a
# users-file account with a password that the list does not name is commented out with its reply lines (empty: only
# reported). allow_core_dumps=yes without spaces becomes no. freeradius -XC checks the result; the files come back when
# it refuses. No secret or password is printed. Runs as root in a container with freeradius installed.
if (( EUID != 0 )); then echo "radius-open: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v freeradius >/dev/null || { echo "radius-open: freeradius not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
RD=/etc/freeradius/3.0; W=$(mktemp -d); cp -a $RD "$W/stock"
trap 'rm -rf $RD; cp -a "$W/stock" $RD; rm -rf "$W"' EXIT
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/state"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
U=$(readlink -f $RD/mods-config/files/authorize)
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$1 CP_ASSUME_YES=1 bash ./50-services.sh "${2:---apply}" </dev/null >"$W/out" 2>&1); }
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
plant() {
  rm -rf $RD; cp -a "$W/stock" $RD
  sed -i -E 's/^([[:space:]]*)allow_core_dumps = no/\1allow_core_dumps=yes/' $RD/radiusd.conf
  cat >>$RD/clients.conf <<'C'
client office_ap {
	ipaddr = 192.0.2.0/24
	secret = Office-Ap-Secret-31
}
client everyone {
	ipaddr = 0.0.0.0/0
	secret = Every-Secret-42
}
client every6 {
	ipv6addr = ::/0
	secret = Every-Six-43
}
client shoplan { secret = Shop-Lan-45, ipaddr = 198.51.100.0/24 }
C
  printf 'office1\tCleartext-Password := "Office-Pw-51"\n\tReply-Message = "hello office1"\n\nshop2\tCleartext-Password := "Shop-Pw-52"\n' >>"$U"
}
plant; conf
eq "freeradius -XC accepts the planted set-up" 0 "$(freeradius -XC >/dev/null 2>&1; echo $?)"
s=$(cat $RD/clients.conf "$U" $RD/radiusd.conf); run a1 --audit
eq "audit names the open clients" 2 "$(grep -cE 'REPORT.*FreeRADIUS .*clients.conf:[[:space:]]+(ipaddr = 0.0.0.0/0|ipv6addr = ::/0)' "$W/out")"
eq "audit names allow_core_dumps" 1 "$(grep -cE 'REPORT.*FreeRADIUS .*radiusd.conf:[[:space:]]+allow_core_dumps=yes' "$W/out")"
eq "audit changes nothing" "$s" "$(cat $RD/clients.conf "$U" $RD/radiusd.conf)"
run p1
eq "the clients for every address are off" 0 "$(act $RD/clients.conf | grep -cE 'client every|0\.0\.0\.0/0|::/0')"
eq "localhost and the network client stay" "1 1" "$(act $RD/clients.conf | grep -c '^client localhost ') $(act $RD/clients.conf | grep -c '^client office_ap')"
eq "... and one on one line for a network stays" 1 "$(act $RD/clients.conf | grep -c '^client shoplan')"
eq "allow_core_dumps no" 1 "$(act $RD/radiusd.conf | grep -c '^[[:space:]]*allow_core_dumps = no')"
eq "RADIUS_USERS empty: the accounts stay and are reported" "2 2" "$(act "$U" | grep -cE '^(office1|shop2)') $(grep -cE 'REPORT.*account with a password.*(office1|shop2).*\(hidden\)' "$W/out")"
eq "no secret or password in the output" 0 "$(grep -cE 'Secret-4|Pw-5' "$W/out")"
eq "freeradius -XC accepts the result" 0 "$(freeradius -XC >/dev/null 2>&1; echo $?)"
run p2
eq "second run: nothing left" 1 "$(grep -c 'OK.*FreeRADIUS: no passwords logged' "$W/out")"
# The client for every address written on one line, its settings split by commas (FreeRADIUS reads that too).
plant; sed -i '/^client everyone {/,/^}/d' $RD/clients.conf; echo 'client shopwide { ipaddr = 0.0.0.0/0, secret = Every-Shop-44 }' >>$RD/clients.conf; conf
eq "freeradius -XC accepts the one-line client" 0 "$(freeradius -XC >/dev/null 2>&1; echo $?)"
run o1
eq "a client written on one line, for every address, is off too" 0 "$(act $RD/clients.conf | grep -c '^client shopwide')"
eq "... the one-line client for a network stays" 1 "$(act $RD/clients.conf | grep -c '^client shoplan')"
eq "... and no secret is shown" 0 "$(grep -cE 'Every-Shop|Shop-Lan' "$W/out")"
# The README names its accounts, and lets one client in from everywhere.
plant; conf 'RADIUS_USERS=(office1)' 'RADIUS_CLIENTS_KEEP=(every6)'; run k1
eq "RADIUS_USERS: an account it does not name goes with its lines, the named one stays" "1 0 1" "$(act "$U" | grep -c '^office1') $(act "$U" | grep -c '^shop2') $(act "$U" | grep -c 'hello office1')"
eq "RADIUS_CLIENTS_KEEP: the named client stays, the other goes" "1 0" "$(act $RD/clients.conf | grep -c '^client every6') $(act $RD/clients.conf | grep -c '^client everyone')"
eq "no password in the output" 0 "$(grep -cE 'Secret-4|Pw-5' "$W/out")"
# freeradius -XC refuses the result: everything is put back.
plant; conf; printf '\tbogus_office {\n' >>$RD/radiusd.conf; s=$(cat $RD/clients.conf "$U" $RD/radiusd.conf); run f1
eq "freeradius -XC refuses: the files are put back" "$s" "$(cat $RD/clients.conf "$U" $RD/radiusd.conf)"
eq "... and the log says so" 1 "$(grep -c 'freeradius -XC did not accept the new settings - old files put back' "$W/state/cp-log-f1.txt")"
(( fail )) && grep -A12 'FreeRADIUS settings' "$W/out" | head -30
echo "radius-open: $pass passed, $fail failed"; (( fail == 0 ))
