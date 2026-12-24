#!/usr/bin/env bash
# 50-services.sh as root in a container: Storage=none in journald.conf and a journald.conf.d drop-in goes to
# persistent; another Storage value, other settings and a comment stay (systemctl is a stub).
if (( EUID != 0 )); then echo "journald: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /etc/systemd/journald.conf.d; J=/etc/systemd/journald.conf; [[ -f $J ]] && cp -a $J /root/qa-jd.conf
printf '[Journal]\n#Storage=auto\nStorage=none\nCompress=yes\n' >$J
printf '[Journal]\nstorage = None\nSystemMaxUse=200M\n' >/etc/systemd/journald.conf.d/60-qa.conf
printf '[Journal]\nStorage=volatile\n' >/etc/systemd/journald.conf.d/70-qa.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
eq "journald.conf Storage=persistent" 1 "$(grep -cx 'Storage=persistent' $J)"
eq "its comment and Compress kept" 2 "$(grep -cE '^#Storage=auto$|^Compress=yes$' $J)"
eq "drop-in 'storage = None' too" 1 "$(grep -cx 'Storage=persistent' /etc/systemd/journald.conf.d/60-qa.conf)"
eq "drop-in's other setting kept" 1 "$(grep -cx 'SystemMaxUse=200M' /etc/systemd/journald.conf.d/60-qa.conf)"
eq "Storage=volatile stays" 1 "$(grep -cx 'Storage=volatile' /etc/systemd/journald.conf.d/70-qa.conf)"
eq "a second run: nothing left to fix" 1 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'journald keeps its logs (no Storage=none)')"
rm -f /etc/systemd/journald.conf.d/60-qa.conf /etc/systemd/journald.conf.d/70-qa.conf; [[ -f /root/qa-jd.conf ]] && cp -a /root/qa-jd.conf $J
echo "journald: $pass passed, $fail failed"; (( fail == 0 ))
