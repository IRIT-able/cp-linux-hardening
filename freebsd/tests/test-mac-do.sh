#!/usr/bin/env bash
# freebsd/100-persistence.sh and 90-sysctl.sh: mac_do is in the default KLD_REMOVE (mdo is a second way to root beside
# sudo), a security.mac.do.rules line in sysctl.kld.d or sysctl.conf is commented out (KLD_FIX=no only reports), other
# lines of the file stay, a second run changes nothing; kern.geom.debugflags is set to 0. The block runs in a container
# as root with stand-ins for the module's report and fix.
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd); pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eq "mac_do in the default KLD_REMOVE" 1 "$(grep -c '^KLD_REMOVE=(.* mac_do)' "$REPO/freebsd/lib/common.sh")"
eq "mac_do in the example config" 1 "$(grep -c '^KLD_REMOVE=(.* mac_do)' "$REPO/freebsd/config.conf.example")"
eq "kern.geom.debugflags wanted at 0" 1 "$(grep -c '^  want kern.geom.debugflags 0 ' "$REPO/freebsd/90-sysctl.sh")"
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "mac-do: $pass passed, $fail failed (the rest needs root in a container)"; (( fail == 0 )); exit; }
blk=$(sed -n '/^# mac_do(4) rules/,/^# linux_enable=YES/p' "$REPO/freebsd/100-persistence.sh" | sed '$d')
run() { (
  # shellcheck source=../lib/common.sh
  . "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1
  report() { echo "REPORT $*"; }; fix() { echo "FIX $1"; shift; "$@"; }
  KLD_REMOVE=(if_tap mac_do); KLD_FIX=$1
  eval "$blk"
) 2>&1; }
mkdir -p /etc/sysctl.kld.d; K=/etc/sysctl.kld.d/mac_do.conf
printf '# rules of the yard\nsecurity.mac.do.rules="uid=8>uid=0"\nsecurity.mac.do.enabled=1\n' >"$K"
o=$(run no); eq "KLD_FIX=no only reports" "1|1" "$(grep -c 'REPORT.*mdo' <<<"$o")|$(grep -c '^security.mac.do.rules=' "$K")"
o=$(run yes); eq "the rule line is commented out" 1 "$(grep -c '^# disabled by cp scripts (mac_do rule): security.mac.do.rules="uid=8>uid=0"' "$K")"
eq "the other lines stay" "1 1" "$(grep -c '^# rules of the yard' "$K") $(grep -c '^security.mac.do.enabled=1' "$K")"
eq "... and it is named" 1 "$(grep -c 'FIX .*comment out the mac_do rule' <<<"$o")"
cp -p "$K" "$K.1"; o=$(run yes); eq "a second run changes nothing" "|0" "$(diff "$K.1" "$K")|$(grep -c '^FIX' <<<"$o")"
printf 'security.mac.do.rules="gid=0>uid=0"\n' >"$K"; o=$(run yes); eq "any rule line goes, whatever it gives" 1 "$(grep -c '^# disabled' "$K")"
rm -f "$K" "$K.1"
( . "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1; KLD_REMOVE=(if_tap); report() { echo R; }; fix() { echo F; }; eval "$blk" ) >"/tmp/qa-md.$$" 2>&1
eq "mac_do kept out of KLD_REMOVE: nothing is done" 0 "$(grep -c . "/tmp/qa-md.$$")"; rm -f "/tmp/qa-md.$$"
echo "mac-do: $pass passed, $fail failed"; (( fail == 0 ))
