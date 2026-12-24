#!/usr/bin/env bash
# 20-passwords-pam.sh: minclass in pwquality.conf is raised to PASS_MIN_CLASS (default 3; "all four kinds" = 4),
# never lowered. Runs as root in a container with libpam-pwquality.
if (( EUID != 0 )); then echo "pwq-minclass: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
P=/etc/security/pwquality.conf; [[ -f $P ]] || { echo "pwq-minclass: no $P - skipped"; exit 0; }
cp -a $P /root/qa-pwq.conf
run() { # extra config lines
  local W; W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\n%s\n' "$1" >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  (cd "$W" && yes | timeout 900 bash ./20-passwords-pam.sh --apply >"$W/out" 2>&1)
}
mc() { awk -F' *= *' '$1 ~ /^[ \t]*minclass/ {print $2}' $P | tail -1; }
sed -i '/minclass/d' $P; run ''; eq "default minclass 3" 3 "$(mc)"
run 'PASS_MIN_CLASS=4'; eq "PASS_MIN_CLASS=4 raises it" 4 "$(mc)"
run 'PASS_MIN_CLASS=2'; eq "never lowered" 4 "$(mc)"
cp -a /root/qa-pwq.conf $P
echo "pwq-minclass: $pass passed, $fail failed"; (( fail == 0 ))
