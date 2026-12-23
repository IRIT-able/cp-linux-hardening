#!/usr/bin/env bash
# 110-apps-desktop.sh: an rsync module that offers a system folder is commented out and named in the end summary
# (end_warn -> cp-warn file, which run-all.sh prints) with RSYNC_MODULES_KEEP. Runs as root in a container.
if (( EUID != 0 )); then echo "rsync-warn: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v rsync >/dev/null || { echo "rsync-warn: rsync not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /srv/qa-data; cp -a /etc/rsyncd.conf /etc/rsyncd.conf.qa-orig 2>/dev/null
printf '[keep]\n    path = /srv/qa-data\n[sysroot]\n    path = /\n' >/etc/rsyncd.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(rsync)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
# No systemd in a container: a stub systemctl, so the daemon restart the module checks succeeds.
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out" 2>&1)
eq "module commented out" 1 "$(grep -c '^# disabled by cp scripts (module offers a system folder): \[sysroot\]' /etc/rsyncd.conf)"
eq "end summary names the module and the key" 1 "$(grep -c 'module \[sysroot\].*RSYNC_MODULES_KEEP' "$CP_STATE_DIR/cp-warn-qa.txt" 2>/dev/null)"
eq "kept module not named" 0 "$(grep -c '\[keep\]' "$CP_STATE_DIR/cp-warn-qa.txt" 2>/dev/null)"
if [[ -f /etc/rsyncd.conf.qa-orig ]]; then mv /etc/rsyncd.conf.qa-orig /etc/rsyncd.conf; else rm -f /etc/rsyncd.conf; fi
echo "rsync-warn: $pass passed, $fail failed"; (( fail == 0 ))
