#!/usr/bin/env bash
# run-all.sh with stand-in modules: --config, "10,30", a number that is no module, and the forensics note before --apply.
# Runs as root in a container (run-all.sh asks for root).
if (( EUID != 0 )); then echo "run-all: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p "$T/r/lib" "$T/other place"; cp "$REPO/run-all.sh" "$T/r/"; cd "$T/other place" || exit 1
for m in 10-users 30-ssh 100-persistence; do printf 'echo "RAN %s $* ${CP_CONFIG:-default}"\n' "${m%%-*}" >"$T/r/$m.sh"; done
printf 'echo "RAN last $*"\n' >"$T/r/lib/required-last.sh"
echo 'FORENSICS_DONE="no"' >"$T/r/config.conf"; echo 'FORENSICS_DONE="yes"' >my.conf
run() { bash "$T/r/run-all.sh" "$@" </dev/null >"$T/out" 2>&1; rc=$?; echo "$rc $(grep '^RAN' "$T/out" | sed 's/^RAN //' | paste -sd'|')"; }
P="$T/other place/my.conf"
eq "everything" "0 10 --audit default|30 --audit default|100 --audit default|last --audit" "$(run --audit)"
mkdir -p "$T/st/cp-state"; echo x >"$T/st/cp-state/generated-passwords.txt"; CP_STATE_DIR="$T/st" run --audit >/dev/null; eq "the list of generated passwords is named" 1 "$(grep -c "$T/st/cp-state/generated-passwords.txt" "$T/out")"
eq "chosen numbers" "0 10 --audit default|100 --audit default" "$(run --audit 10 100)"
eq "with a comma" "0 10 --audit default|30 --audit default" "$(run --audit 10,30)"
eq "--config behind the mode" "0 10 --audit $P|30 --audit $P|100 --audit $P|last --audit" "$(run --audit --config my.conf)"
eq "--config first, one module" "0 30 --audit $P" "$(run --config my.conf --audit 30)"
eq "a config that is not there" "2 " "$(run --audit --config none.conf)"
eq "no such module: nothing runs" "2 " "$(run --audit 030 10)"; eq "... and the numbers are listed" 1 "$(grep -c "no module '030'.*10 30 100" "$T/out")"
eq "an unknown option" "2 " "$(run --audit --force)"; eq "both modes" "2 " "$(run --audit --apply)"
note() { printf "$1" >c.conf; echo no | bash "$T/r/run-all.sh" --apply --config c.conf 2>&1 | grep -c 'will NOT be removed'; }
for v in 'yes' '"yes"' "'yes'" 'YES' '"Yes"   # done' '"no"\nFORENSICS_DONE="yes"' '"yes"\r'; do eq "note with $v" 0 "$(note "FORENSICS_DONE=$v\n")"; done
for v in '"no"' '' '"yes"\nFORENSICS_DONE="no"' '"not yes"'; do eq "note with $v" 1 "$(note "FORENSICS_DONE=$v\n")"; done
eq "note with a commented line" 1 "$(note '#FORENSICS_DONE="yes"\n')"
echo "run-all: $pass passed, $fail failed"; (( fail == 0 ))
