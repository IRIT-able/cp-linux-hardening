#!/usr/bin/env bash
# 100-persistence.sh: an ld.so.conf.d file from no package that adds a folder no package installed (the dynamic linker
# searches it for every program) goes to the backup folder, ldconfig runs and the end of the run names it; in a file
# that also names a packaged folder only that line is commented out. A packaged folder, the stock /usr/local/lib and a
# folder of HOOK_KEEP stay. Runs as root in a container (systemctl and ldconfig are stand-ins).
if (( EUID != 0 )); then echo "ldso-folder: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); L=/etc/ld.so.conf.d
PK=$(dpkg -L libc6 2>/dev/null | grep -m1 -E '^/(usr/)?lib/[a-z0-9_]+-linux-gnu$'); [[ -n $PK ]] || { echo "ldso-folder: no libc6 folder found - skipped"; exit 0; }
H=${PK%/*}/.office-cache
trap 'rm -rf "$W" "$H" /usr/local/share/office; rm -f "$L"/office-*.conf' EXIT
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/state" "$H" /usr/local/share/office/lib
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; printf '#!/bin/sh\necho ldconfig >>%s/calls\n' "$W" >"$W/stub/ldconfig"; chmod 755 "$W/stub/"*
export PATH="$W/stub:$PATH"
cp /bin/true "$H/libc.so.6"; cp /bin/true /usr/local/share/office/lib/libshop.so.1
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$1 CP_ASSUME_YES=1 bash ./100-persistence.sh "${2:---apply}" </dev/null >"$W/out" 2>&1); }
plant() {
  printf '# office cache\n%s\n' "$H" >"$L/office-cache.conf"
  printf '%s\n/usr/local/share/office/lib\n' "$PK" >"$L/office-mix.conf"
  printf '%s\n' "$PK" >"$L/office-pkg.conf"; printf '/usr/local/lib\n' >"$L/office-local.conf"
}
plant; conf; : >"$W/calls"; s=$(cat "$L"/office-*.conf); run a1 --audit
eq "audit names the folders from no package" 2 "$(grep -c 'REPORT.*office-\(cache\|mix\).conf adds a library search path that no package installed' "$W/out")"
eq "audit changes nothing" "$s 0" "$(cat "$L"/office-*.conf) $(wc -l <"$W/calls")"
run p1
eq "a file that names only such a folder goes, a copy kept" "gone 1" "$([[ -e $L/office-cache.conf ]] && echo there || echo gone) $(ls "$W"/state/cp-backup/*/etc/ld.so.conf.d/office-cache.conf 2>/dev/null | wc -l)"
eq "in a file with a packaged folder only that line is off" "$PK" "$(grep -v '^#' "$L/office-mix.conf")"
eq "a packaged folder and the stock /usr/local/lib stay" "$PK /usr/local/lib" "$(cat "$L/office-pkg.conf") $(cat "$L/office-local.conf")"
eq "ldconfig ran after each" 2 "$(grep -c ldconfig "$W/calls")"
eq "the end of the run names them" 2 "$(grep -cE "is gone \(it made every program search $H|office-mix.conf: the library folder /usr/local/share/office/lib is no longer searched" "$W/state/cp-warn-p1.txt" 2>/dev/null)"
: >"$W/calls"; run p2
eq "second run: nothing to do" "0 0" "$(grep -c 'CHANGED.*ld.so.conf' "$W/out") $(wc -l <"$W/calls")"
# The README names the business's library folder.
rm -f "$L"/office-*.conf; plant; conf 'HOOK_KEEP=("/usr/local/share/office")'; run k1
eq "HOOK_KEEP: its folder stays" "$PK /usr/local/share/office/lib" "$(grep -v '^#' "$L/office-mix.conf" | paste -sd' ' -)"
eq "... the other folder from no package still goes" gone "$([[ -e $L/office-cache.conf ]] && echo there || echo gone)"
(( fail )) && grep -i 'ld.so\|library' "$W/out" | head
echo "ldso-folder: $pass passed, $fail failed"; (( fail == 0 ))
