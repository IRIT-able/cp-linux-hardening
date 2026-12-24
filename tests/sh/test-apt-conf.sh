#!/usr/bin/env bash
# 120-updates.sh: apt.conf settings that switch signature checks off (AllowUnauthenticated, AllowInsecureRepositories,
# AllowDowngradeToInsecureRepositories, AllowWeakRepositories) are commented out; other lines and "false" values stay.
# Runs as root in a container (systemctl is a stub; UPGRADE_MODE=none so nothing is upgraded).
if (( EUID != 0 )); then echo "apt-conf: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -d /etc/apt/apt.conf.d ]] || { echo "apt-conf: no apt - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
C=/etc/apt/apt.conf.d/97qa-fast
printf '%s\n' 'APT::Get::AllowUnauthenticated "true";' 'Acquire::AllowInsecureRepositories "1";' \
  'Acquire::AllowDowngradeToInsecureRepositories true;' 'Acquire::AllowWeakRepositories "false";' 'Acquire::Retries "3";' >$C
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nUPGRADE_MODE="none"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | timeout 600 bash ./120-updates.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(//|#|$)' $C; }
eq "AllowUnauthenticated off" 0 "$(act | grep -c AllowUnauthenticated)"
eq "AllowInsecureRepositories off" 0 "$(act | grep -c 'AllowInsecureRepositories')"
eq "AllowDowngradeToInsecureRepositories off" 0 "$(act | grep -c AllowDowngradeToInsecure)"
eq "a false value kept" 1 "$(act | grep -c 'AllowWeakRepositories "false"')"
eq "other settings kept" 1 "$(act | grep -c 'Acquire::Retries')"
eq "apt still reads the file" 0 "$(apt-config dump >/dev/null 2>&1; echo $?)"
eq "apt sees AllowUnauthenticated off" "" "$(apt-config dump | grep -i 'AllowUnauthenticated "true"')"
rm -f $C
echo "apt-conf: $pass passed, $fail failed"; (( fail == 0 ))
