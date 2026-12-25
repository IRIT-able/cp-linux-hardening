#!/usr/bin/env bash
# 30-ssh.sh (Linux and FreeBSD) want_loglevel: when sshd -T prints nothing (it fails), LogLevel QUIET in the main file
# still goes back to INFO, and a file with INFO or no LogLevel is left alone. The function is taken out of each script
# and run with effective() failing.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for s in 30-ssh.sh freebsd/30-ssh.sh; do
  fn=$(awk '/^want_loglevel\(\) \{/ {on=1} on {print} on && /^\}/ {exit}' "$REPO/$s")
  fv=$(grep -m1 '^AWK_LINE=' "$REPO/$s"; grep -m1 '^file_value()' "$REPO/$s")
  eq "$s: want_loglevel found" 1 "$(grep -c '^want_loglevel() {' <<<"$fn")"
  T=$(mktemp)
  run() { bash -c "effective() { :; }; want() { echo \"WANT \$1 \$2\"; }; ok() { echo \"OK \$*\"; }; CFG='$T'; $fv
$fn
want_loglevel src"; }
  printf 'Port 22\nLogLevel QUIET\n' >"$T"; eq "$s: QUIET in the file -> INFO" "WANT LogLevel INFO" "$(run)"
  printf 'Port 22\nLogLevel VERBOSE\n' >"$T"; eq "$s: VERBOSE kept" "OK LogLevel verbose" "$(run)"
  printf 'Port 22\n' >"$T"; eq "$s: no LogLevel line" "OK LogLevel default" "$(run)"
  rm -f "$T"
done
echo "ssh-loglevel-fallback: $pass passed, $fail failed"; (( fail == 0 ))
