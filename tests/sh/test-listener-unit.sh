#!/usr/bin/env bash
# 100-persistence.sh: a service from no package in /etc/systemd/system whose ExecStart starts a netcat listener is
# removed with its timer even when nothing listens now; an ordinary unit from no package is only reported.
# Runs as root in a container (systemctl is a stub).
if (( EUID != 0 )); then echo "listener-unit: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
U=/etc/systemd/system; mkdir -p $U
printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c %s\n' "'nc -lk -s 127.0.0.1 -p 6319'" >$U/qa-sync.service
printf '[Timer]\nOnBootSec=1min\n[Install]\nWantedBy=timers.target\n' >$U/qa-sync.timer
printf '[Service]\nExecStart=/usr/local/bin/qa-report --daily\n' >$U/qa-report.service
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./100-persistence.sh --apply >"$W/out" 2>&1)
eq "listener service removed" 0 "$( [[ -e $U/qa-sync.service ]] && echo 1 || echo 0)"
eq "its timer removed" 0 "$( [[ -e $U/qa-sync.timer ]] && echo 1 || echo 0)"
eq "an ordinary unit stays" 1 "$( [[ -e $U/qa-report.service ]] && echo 1 || echo 0)"
eq "the ordinary unit is reported" 1 "$(grep -c 'qa-report.service : ExecStart' "$W/out")"
eq "the removal is in the log" 1 "$(grep -c 'CHANGED.*remove unit qa-sync.service and its timer' "$W/out")"
rm -f $U/qa-report.service
echo "listener-unit: $pass passed, $fail failed"; (( fail == 0 ))
