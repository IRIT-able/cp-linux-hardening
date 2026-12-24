#!/usr/bin/env bash
# 20-passwords-pam.sh as root in a container: PASS_WARN_AGE raised to the README's value, HOME_MODE in login.defs and
# DIR_MODE in adduser.conf made no wider than HOME_DIR_MODE (never wider than they were), and a new adduser home
# really gets the mode.
if (( EUID != 0 )); then echo "home-mode: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cp -a /etc/login.defs /root/qa-login.defs; cp -a /etc/adduser.conf /root/qa-adduser.conf 2>/dev/null
sed -i -E '/^#?[[:space:]]*HOME_MODE/d; s/^PASS_WARN_AGE.*/PASS_WARN_AGE\t7/; /^#?[[:space:]]*PASS_MIN_LEN/d' /etc/login.defs; printf 'PASS_MIN_LEN\t5\n' >>/etc/login.defs; printf 'HOME_MODE\t0755\n' >>/etc/login.defs
sed -i -E 's/^#?[[:space:]]*DIR_MODE=.*/DIR_MODE=0755/' /etc/adduser.conf; grep -q '^DIR_MODE=' /etc/adduser.conf || echo 'DIR_MODE=0755' >>/etc/adduser.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nPASS_WARN_AGE=14\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
(cd "$W" && yes | timeout 900 bash ./20-passwords-pam.sh --apply >"$W/out" 2>&1)
eq "PASS_WARN_AGE raised to the README's 14" 14 "$(awk '$1=="PASS_WARN_AGE"{print $2}' /etc/login.defs)"
eq "PASS_MIN_LEN raised to PASS_MINLEN" 12 "$(awk '$1=="PASS_MIN_LEN"{print $2}' /etc/login.defs)"
eq "HOME_MODE 0750" 0750 "$(awk '$1=="HOME_MODE"{print $2}' /etc/login.defs)"
eq "DIR_MODE 0750" 0750 "$(sed -n 's/^DIR_MODE=//p' /etc/adduser.conf)"
adduser --disabled-password --gecos '' qahome >/dev/null 2>&1
eq "a new adduser home is 750" 750 "$(stat -c %a /home/qahome 2>/dev/null)"
sed -i -E 's/^DIR_MODE=.*/DIR_MODE=0700/' /etc/adduser.conf; sed -i -E 's/^HOME_MODE.*/HOME_MODE\t0700/' /etc/login.defs
(cd "$W" && CP_TS=qa1 yes | timeout 900 bash ./20-passwords-pam.sh --apply >"$W/out2" 2>&1)
eq "a tighter DIR_MODE stays" 0700 "$(sed -n 's/^DIR_MODE=//p' /etc/adduser.conf)"
eq "a tighter HOME_MODE stays" 0700 "$(awk '$1=="HOME_MODE"{print $2}' /etc/login.defs)"
userdel -r qahome >/dev/null 2>&1; cp -a /root/qa-login.defs /etc/login.defs; cp -a /root/qa-adduser.conf /etc/adduser.conf 2>/dev/null
echo "home-mode: $pass passed, $fail failed"; (( fail == 0 ))
