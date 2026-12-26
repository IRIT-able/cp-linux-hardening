#!/usr/bin/env bash
# Every list of the config templates has a default in lib/common.sh (freebsd/lib/common.sh): with a config written before a
# list was added, "${#LIST[@]}" ended the module (set -u) and the rest of its steps did not run.
# A list that only lib/apps reads may have it there instead (app_opt_list); test-option-defaults.sh looks at the modules.
# Run: bash tests/sh/test-config-defaults.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for d in . freebsd; do
  for k in $(sed -nE 's/^([A-Z][A-Z0-9_]*)=\(.*/\1/p' "$REPO/$d/config.conf.example"); do
    eq "$d: $k has a default" yes "$(CP_STATE_DIR=$T bash -c '. "$1/lib/common.sh"; declare -p "$2" >/dev/null 2>&1 && echo yes' _ "$REPO/$d" "$k" || { grep -qE "(^|; )app_opt_list $k( |;|\$)" "$REPO"/lib/apps/*.sh && echo yes; })"
  done
done
echo "config-defaults: $pass passed, $fail failed"; (( fail == 0 ))
