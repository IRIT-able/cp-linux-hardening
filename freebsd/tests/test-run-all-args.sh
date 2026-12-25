#!/usr/bin/env bash
# freebsd/tests/test-run-all-args.sh - the command line of freebsd/run-all.sh with modules that only say their names.
# Usage: bash freebsd/tests/test-run-all-args.sh (as root)
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if (( EUID != 0 )); then echo "run-all-args: needs root"; exit 0; fi
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cp "$HERE/../run-all.sh" "$T/"
for m in 10-users 30-ssh 100-persistence; do echo 'echo "RAN $(basename "$0" .sh) $1 ${CP_CONFIG:-default}"' >"$T/$m.sh"; done
echo 'echo "RAN last $1"' >"$T/required-last.sh"
printf 'FORENSICS_DONE="yes"\n' >"$T/other.conf"
run() { (cd "$T" && env -u CP_CONFIG CP_ALLOW_NON_FREEBSD=1 CP_STATE_DIR="$T" bash ./run-all.sh "$@" <<<APPLY) >"$T/out" 2>&1; RC=$?; grep '^RAN' "$T/out" | cut -c5- | paste -sd'|' -; }
eq "all, in order, then the last start" "10-users --audit default|30-ssh --audit default|100-persistence --audit default|last --audit" "$(run --audit)"
eq "two modules" "10-users --audit default|100-persistence --audit default" "$(run --audit 10 100)"
eq "with a comma" "10-users --audit default|30-ssh --audit default" "$(run --audit 10,30)"
eq "by file name" "30-ssh --audit default" "$(run --audit 30-ssh.sh)"
eq "a number that is no module: nothing runs" "" "$(run --audit 10 35)"; run --audit 35 >/dev/null; eq "... with an error status" 2 "$RC"; eq "... and it is named" 1 "$(grep -c "no module '35'" "$T/out")"
eq "another config file" "30-ssh --apply $(realpath "$T")/other.conf" "$(run --config other.conf --apply 30)"
eq "the option may come last, with =" "30-ssh --audit $(realpath "$T")/other.conf" "$(run --audit 30 --config=other.conf)"
eq "the forensics note reads that config" 1 "$(run --apply 30 --config other.conf >/dev/null; grep -c 'FORENSICS_DONE is "yes"' "$T/out")"
eq "a config file that is not there: nothing runs" "" "$(run --audit --config missing.conf)"
run --audit --config >/dev/null; eq "--config without a file" 2 "$RC"; run --apply --audit >/dev/null; eq "both modes" 2 "$RC"
run --nonsense >/dev/null; eq "an unknown option shows the usage" "2 1" "$RC $(grep -c 'run-all.sh --audit 10 30' "$T/out")"
echo "run-all-args: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
