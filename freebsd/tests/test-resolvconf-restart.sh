#!/usr/bin/env bash
# freebsd/100-persistence.sh: a *_restart command in resolvconf.conf that runs a program from no package (resolvconf runs
# it as root whenever the name servers change) is commented out; a stock restart command and the other lines stay;
# HOOK_FIX=no only reports; a second run changes nothing. Stand-ins for the package check, report and fix; as root in
# a container.
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd); pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
blk=$(sed -n '/^# resolvconf(8) reads \/etc\/resolvconf.conf/,/^(( nhk )) || ok/p' "$REPO/freebsd/100-persistence.sh" | sed '$d')
eq "the block is there" 1 "$(grep -c 'resolvconf.conf /usr/local/etc/resolvconf.conf' <<<"$blk")"
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "resolvconf-restart: $pass passed, $fail failed (the rest needs root in a container)"; (( fail == 0 )); exit; }
run() { (
  # shellcheck source=../lib/common.sh
  . "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1; . "$REPO/freebsd/lib/persist.sh" >/dev/null 2>&1
  report() { echo "REPORT $*"; }; would() { echo "WOULD $*"; }; fix() { echo "FIX $1"; shift; "$@"; }
  is_protected_path() { return 1; }; is_apply() { true; }; backup_file() { :; }
  unowned_prog() { case $1 in /usr/local/libexec/*) echo "${1%% *}" ;; *) return 1 ;; esac; }
  HOOK_FIX=$1; nhk=0
  eval "$blk"
) 2>&1; }
F=/etc/resolvconf.conf; [[ -f $F ]] && cp -p "$F" "$F.orig"
printf '# resolvconf settings\nname_servers=127.0.0.1\nlibc_restart="/usr/local/libexec/yard/dns-ping --quiet"\nunbound_restart="service local_unbound reload"\n' >"$F"
o=$(run no); eq "HOOK_FIX=no only reports" "1|1" "$(grep -c '^REPORT .*restart command' <<<"$o")|$(grep -c '^libc_restart=' "$F")"
o=$(run yes); eq "the planted restart command is commented out" 1 "$(grep -c '^# disabled by cp scripts: libc_restart="/usr/local/libexec/yard/dns-ping --quiet"' "$F")"
eq "the stock one and the other lines stay" "1 1 1" "$(grep -c '^unbound_restart="service local_unbound reload"' "$F") $(grep -c '^name_servers=127.0.0.1' "$F") $(grep -c '^# resolvconf settings' "$F")"
eq "... and it is named" 1 "$(grep -c '^FIX .*dns-ping' <<<"$o")"
cp -p "$F" "$F.1"; o=$(run yes); eq "a second run changes nothing" "|0" "$(diff "$F.1" "$F")|$(grep -c '^FIX' <<<"$o")"
rm -f "$F.1"; if [[ -f $F.orig ]]; then mv "$F.orig" "$F"; else rm -f "$F"; fi
echo "resolvconf-restart: $pass passed, $fail failed"; (( fail == 0 ))
