#!/usr/bin/env bash
# 50-services.sh, the CUPS section: a stopped CUPS keeps its new settings and stays stopped; a running one that does not
# come back gets the old files. Runs as root in a container; without CUPS the files are written here.
if (( EUID != 0 )); then echo "cups-section: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /etc/cups; C=/etc/cups/cupsd.conf; [[ -e /lib/systemd/system/cups.service ]] || printf '[Unit]\nDescription=qa\n' >/lib/systemd/system/cups.service
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nAUDITD_INSTALL="no"\nREQUIRED_SERVICES=(sshd)\n' >>"$W/config.conf"
export QA_SYS="$W/sys" CP_STATE_DIR="$W/state" CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR" "$W/stub" "$QA_SYS"/{on,enabled,masked}
cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
go() { printf 'LogLevel none\nDefaultEncryption Never\nWebInterface Yes\n' >$C; cp $C "$W/old"; (cd "$W" && CP_TS=$1 bash ./50-services.sh --apply >"$W/out-$1" 2>&1 </dev/null); }
: >"$QA_SYS/enabled/cups"
go c1; eq "stopped: the settings stay" "1 1" "$(grep -cx 'LogLevel warn' $C) $(grep -cx 'DefaultEncryption IfRequested' $C)"
eq "stopped: not started, no error" "off 0" "$([[ -e $QA_SYS/on/cups ]] && echo on || echo off) $(grep -c 'FAILED.*CUPS' "$W/out-c1")"
printf '#!/bin/sh\ngrep -q "LogLevel none" %s\n' $C >"$QA_SYS/start-cups"; chmod +x "$QA_SYS/start-cups"; : >"$QA_SYS/on/cups"
go c2; eq "does not come back: old file, running again" "on" "$(diff $C "$W/old")$([[ -e $QA_SYS/on/cups ]] && echo on || echo off)"
eq "... and an error" 1 "$(grep -c 'FAILED: check the CUPS settings' "$W/out-c2")"
rm -f $C "$QA_SYS/start-cups"
echo "cups-section: $pass passed, $fail failed"; (( fail == 0 ))
