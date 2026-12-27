#!/usr/bin/env bash
# freebsd/100-persistence.sh: a PATH= line in a system cron table that names folders outside the system's own loses them
# (a folder HOOK_KEEP names stays, quotes stay, the jobs and other lines stay); HOOK_FIX=no only reports; a stock PATH
# and a second run change nothing. Stand-ins for report and fix; the loop runs as root in a container.
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd); pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
blk=$(sed -n '/^# A PATH= line in a system cron table/,/^for f in \/var\/cron\/allow/p' "$REPO/freebsd/100-persistence.sh" | sed '$d')
eq "the block is there" 1 "$(grep -c '^cron_path_stream()' <<<"$blk")"
run() { (
  # shellcheck source=../lib/common.sh
  . "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1
  report() { echo "REPORT $*"; }; would() { echo "WOULD $*"; }; fix() { echo "FIX $1"; shift; "$@"; }
  is_protected_path() { return 1; }; is_apply() { true; }
  HOOK_FIX=$1; HOOK_KEEP=("${@:2}")
  eval "$blk"
) 2>&1; }
T=$(mktemp -d)
st() { ( . "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1; HOOK_KEEP=("${@:2}"); eval "$(sed -n '/^cron_path_stream()/,/^}/p' <<<"$blk")"; cron_path_stream "$1" ); }
printf 'SHELL=/bin/sh\nPATH=/var/spool/yard/bin:/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\n15 3 * * * root /usr/local/libexec/yard/sweep\n' >"$T/a"
eq "an outside folder ahead of the system's is dropped" "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin" "$(st "$T/a" | grep '^PATH')"
eq "the other lines stay" "SHELL=/bin/sh|15 3 * * * root /usr/local/libexec/yard/sweep" "$(st "$T/a" | grep -v '^PATH' | paste -sd'|')"
printf 'PATH="/home/dora/bin:/usr/bin:/bin:/tmp"\n' >"$T/b"
eq "quotes stay, a folder at the end goes too" 'PATH="/usr/bin:/bin"' "$(st "$T/b")"
printf 'PATH=/sbin:/bin:/usr/sbin:/usr/bin:/srv/shop/bin\n' >"$T/c"
eq "a folder HOOK_KEEP names stays" "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/srv/shop/bin" "$(st "$T/c" /srv/shop/bin)"
eq "... also when HOOK_KEEP names a program in it" "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/srv/shop/bin" "$(st "$T/c" /srv/shop/bin/nightly)"
printf 'PATH=/etc:/bin:/sbin:/usr/bin:/usr/sbin\n' >"$T/d"; cp "$T/d" "$T/d0"
eq "FreeBSD's stock crontab PATH stays as it is" "PATH=/etc:/bin:/sbin:/usr/bin:/usr/sbin" "$(st "$T/d")"
printf 'PATH=/opt/x/bin\n' >"$T/e"; eq "nothing left: the line stays as it was" "PATH=/opt/x/bin" "$(st "$T/e")"
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { rm -rf "$T"; echo "cron-path: $pass passed, $fail failed (the rest needs root in a container)"; (( fail == 0 )); exit; }
mkdir -p /usr/local/etc/cron.d; F=/usr/local/etc/cron.d/yard; cp "$T/a" "$F"
o=$(run no); eq "HOOK_FIX=no only reports" "1|1" "$(grep -c '^REPORT .*PATH names folders outside' <<<"$o")|$(grep -c '/var/spool/yard/bin' "$F")"
o=$(run yes); eq "the folder is dropped in the file" "0|1" "$(grep -c '/var/spool/yard/bin' "$F")|$(grep -c '^FIX .*drop the folders outside' <<<"$o")"
cp -p "$F" "$F.1"; o=$(run yes); eq "a second run changes nothing" "|0" "$(diff "$F.1" "$F")|$(grep -c '^FIX' <<<"$o")"
rm -f "$F" "$F.1"; rm -rf "$T"
echo "cron-path: $pass passed, $fail failed"; (( fail == 0 ))
