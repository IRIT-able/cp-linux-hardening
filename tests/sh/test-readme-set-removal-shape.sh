#!/usr/bin/env bash
# README_SETTINGS "- KEY | sp": a removal with four fields whose last one is a shape name. Meant is the key's line in
# that shape (as "- KEY | | sp"); read as a VALUE, only a line whose value is "sp" went, none was found and the run
# said ok while the line stayed. Offline. Run: bash tests/sh/test-readme-set-removal-shape.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat >"$T/relay.conf" <<'E'
listenAddr udp:162
hookScript "/opt/relay/hook.pl";
mirror default udp:198.51.100.7:162
E
cp "$T/relay.conf" "$T/orig"
out=$(CP_LOG=/dev/null bash -c '. "$1/lib/common.sh"; . "$1/lib/apps.sh" >/dev/null 2>&1; set +u; APP_OS=linux; f=$2
  for e in "relay | $f | - hookScript | sp" "relay | $f | - mirror | | sp" "relay | $f | - mirror | default udp:198.51.100.7:162 | sp" \
           "relay | $f | - listenAddr | udp:162" "relay | $f | listenAddr | sp" "relay | $f | - mirror | sh"; do
    rset_clear; rset_parse 1 "$e" >/dev/null 2>&1; echo "$? ${RSET_KEY[1]} ${RSET_ACT[1]} [${RSET_VAL[1]}] ${RSET_SHAPE[1]}"; done
  rset_clear; rset_parse 1 "relay | $f | - hookScript | sp" 2>&1 | grep -c "sp is read as the shape of the file"' _ "$REPO" "$T/relay.conf" 2>/dev/null)
mapfile -t L <<<"$out"
eq "four fields, the last a shape name: the line goes whatever its value" "0 hookScript drop [] sp" "${L[0]}"
eq "the five-field spelling reads the same" "0 mirror drop [] sp" "${L[1]}"
eq "a real VALUE with its shape stays a VALUE" "0 mirror drop [default udp:198.51.100.7:162] sp" "${L[2]}"
eq "a removal with a VALUE that is no shape name stays as it was" "0 listenAddr drop [udp:162] sp" "${L[3]}"
eq "a setting (not a removal) whose VALUE is a shape name is not touched" "0 listenAddr set [sp] sp" "${L[4]}"
eq "another shape name is read the same way" "0 mirror drop [] sh" "${L[5]}"
eq "and the run says how it read the entry" 1 "${L[6]}"
eq "the file itself is not changed by reading" "" "$(diff "$T/orig" "$T/relay.conf")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
