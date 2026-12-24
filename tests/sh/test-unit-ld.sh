#!/usr/bin/env bash
# 100-persistence.sh: an unpackaged unit or drop-in under /etc/systemd/system whose Environment= sets LD_PRELOAD,
# LD_LIBRARY_PATH or LD_AUDIT has that line commented out; other Environment lines and packaged files stay.
# Runs as root in a container (it writes /etc/systemd/system).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) || { echo "unit-ld: needs root (container), skipped"; exit 0; }
D=/etc/systemd/system; mkdir -p $D/qa-web.service.d
printf '[Service]\nEnvironment="LD_PRELOAD=/usr/local/lib/libqa.so"\nEnvironment=QA_MODE=live\n' >$D/qa-web.service.d/override.conf
printf '[Unit]\nDescription=qa\n[Service]\nExecStart=/bin/true\nEnvironment=LD_LIBRARY_PATH=/opt/qa/lib PORT=8080\n' >$D/qa-job.service
W=$(mktemp -d); cp -r "$REPO"/. "$W"/; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
mkdir -p "$W/fake"; for c in systemctl; do printf '#!/bin/sh\nexit 0\n' >"$W/fake/$c"; chmod 755 "$W/fake/$c"; done
(cd "$W" && PATH="$W/fake:$PATH" CP_ASSUME_YES=1 FORENSICS_DONE=yes bash ./100-persistence.sh --apply >"$W/out" 2>&1)
eq "drop-in LD_PRELOAD commented" 1 "$(grep -c '^# disabled by cp scripts (loads a library into the service): Environment="LD_PRELOAD' $D/qa-web.service.d/override.conf)"
eq "other Environment line kept" 1 "$(grep -cx 'Environment=QA_MODE=live' $D/qa-web.service.d/override.conf)"
eq "unit LD_LIBRARY_PATH commented" 1 "$(grep -c '^# disabled by cp scripts (loads a library into the service): Environment=LD_LIBRARY_PATH' $D/qa-job.service)"
eq "reported" 2 "$(grep -c 'load a library first' "$W/out")"
rm -rf "$W" $D/qa-web.service.d $D/qa-job.service
echo "unit-ld: $pass passed, $fail failed"; (( fail == 0 ))
