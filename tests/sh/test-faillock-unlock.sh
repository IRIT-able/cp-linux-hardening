#!/usr/bin/env bash
# 20-passwords-pam.sh: faillock unlock_time from LOCKOUT_UNLOCK (raised only, 0 kept), in faillock.conf and on a
# pam_faillock.so line (which wins over the file). Runs as root in a container (systemctl is a stub).
if (( EUID != 0 )); then echo "faillock-unlock: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/security/faillock.conf && -f /etc/pam.d/common-auth ]] || { echo "faillock-unlock: no faillock.conf - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
F=/etc/security/faillock.conf; P=/etc/pam.d/common-auth; cp -a $F /root/qa-flc; cp -a $P /root/qa-ca
printf 'deny = 3\nunlock_time = 600\n' >>$F
sed -i '0,/pam_unix.so/s//&\nauth\trequired\t\t\tpam_faillock.so authfail deny=3 unlock_time=300/' $P
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nLOCKOUT_DENY=4\nLOCKOUT_UNLOCK=1800\nENABLE_LOCKOUT="no"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./20-passwords-pam.sh --apply >"$W/out" 2>&1)
flc() { awk -F= -v k="$1" '{ sub(/#.*/,"") } { gsub(/[[:space:]]/,"",$1); gsub(/[[:space:]]/,"",$2) } $1==k {v=$2} END{print v}' $F; }
eq "faillock.conf unlock_time raised" 1800 "$(flc unlock_time)"
eq "faillock.conf deny lowered" 3 "$(flc deny)"
eq "pam line unlock_time raised" 1 "$(grep -c 'pam_faillock.so.*unlock_time=1800' $P)"
# A longer lock, and 0 (until an admin unlocks), are kept.
cp -a /root/qa-flc $F; printf 'unlock_time = 0\n' >>$F
CP_TS=qa2; (cd "$W" && yes | bash ./20-passwords-pam.sh --apply >"$W/out2" 2>&1)
eq "unlock_time 0 kept" 0 "$(flc unlock_time)"
cp -a /root/qa-flc $F; cp -a /root/qa-ca $P
echo "faillock-unlock: $pass passed, $fail failed"; (( fail == 0 ))
