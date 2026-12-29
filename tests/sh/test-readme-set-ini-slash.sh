#!/usr/bin/env bash
# README_SETTINGS in an ini file written with the block/key spelling of other shapes ("settings/User"): read as the
# section's key ([settings]User) when the file has that section. Written as it was, the key was not found, a new line
# went in that the program did not take, and every line of the entry was put back. Offline. Run: bash tests/sh/test-readme-set-ini-slash.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat >"$T/gw.conf" <<'E'
## gateway settings
[settings]
# User = nobody
User = nobody
DaemonPort = 6667
DaemonInterface = 0.0.0.0
PingInterval = 0
[defaults]
private = 1
E
cp "$T/gw.conf" "$T/orig"
out=$(CP_LOG=/dev/null bash -c '. "$1/lib/common.sh"; . "$1/lib/apps.sh" >/dev/null 2>&1; set +u; APP_OS=linux; f=$2
  for e in "gw | $f | settings/User | gwuser" "gw | $f | SETTINGS/PingInterval | 180" "gw | $f | [settings]DaemonPort | 6667" \
           "gw | $f | defaults/private | 0" "gw | $f | nosuch/Key | 1" "gw | $f | - settings/DaemonInterface"; do
    rset_clear; rset_parse 1 "$e" >/dev/null 2>&1; echo "$? ${RSET_KEY[1]} ${RSET_ACT[1]}"; done
  rset_clear; rset_parse 1 "gw | $f | settings/User | gwuser" 2>&1 | grep -c "is read as \[settings\]User"' _ "$REPO" "$T/gw.conf" 2>/dev/null)
mapfile -t L <<<"$out"
eq "settings/User is the key of [settings]" "0 [settings]User set" "${L[0]}"
eq "the section is found in any case, and written as the file has it" "0 [settings]PingInterval set" "${L[1]}"
eq "a key already in brackets stays" "0 [settings]DaemonPort set" "${L[2]}"
eq "another section of the file" "0 [defaults]private set" "${L[3]}"
eq "a name that is no section stays as it was, and in none of several sections it is a question for the author" "1 nosuch/Key " "${L[4]}"
eq "a removal is read the same way" "0 [settings]DaemonInterface drop" "${L[5]}"
eq "and the run says how it read the key" 1 "${L[6]}"
eq "the file itself is not changed by reading" "" "$(diff "$T/orig" "$T/gw.conf")"
# the editor then changes the line that is there, in its section, and adds no other
. "$REPO/lib/apps-edit.sh"; . "$REPO/lib/readme-set.sh" 2>/dev/null
_app_x ini set "$T/gw.conf" "[settings]User" gwuser >"$T/new" 2>/dev/null
eq "the editor changes the [settings] line" "< User = nobody
> User = gwuser" "$(diff "$T/gw.conf" "$T/new" | grep '^[<>]')"
echo "$pass passed, $fail failed"; (( fail == 0 ))
