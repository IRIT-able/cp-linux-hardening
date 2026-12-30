#!/usr/bin/env bash
# 80-permissions.sh: the folders of root's search path (the stock list, the PATH in /etc/environment, a link taken as the
# folder it ends at) end mode 755 or stricter and owned by root: group write of a system group (2775 root:staff), a
# folder a service's account owns, and a folder anyone may write to behind a link. The link itself and other folders
# stay. Runs as root in a container.
if (( EUID != 0 )); then echo "path-dir-modes: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
{ cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
getent group staff >/dev/null || groupadd -r staff
id shopsvc >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin shopsvc
chgrp staff /usr/local/sbin; chmod 2775 /usr/local/sbin
chown shopsvc /usr/local/bin; chmod 755 /usr/local/bin
mkdir -p /opt/office/tools /opt/office/data; chmod 777 /opt/office/tools; ln -sfn /opt/office/tools /opt/office/bin; chmod 775 /opt/office/data
cp -a /etc/environment "$W/env" 2>/dev/null; echo 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/office/bin"' >/etc/environment
run() { (cd "$W" && CP_TS=$1 bash ./80-permissions.sh --apply </dev/null >"$W/out" 2>&1); }
st() { stat -c '%a %U' "$1"; }
run p1
eq "group write of a system group goes, and the setgid bit" "755 root" "$(st /usr/local/sbin)"
eq "a folder of a service's account goes to root" "755 root" "$(st /usr/local/bin)"
eq "a folder behind a link in /etc/environment's PATH is closed" "755 root" "$(st /opt/office/tools)"
eq "the link itself stays a link to it" /opt/office/tools "$(readlink /opt/office/bin)"
eq "a folder not in the search path is left" 775 "$(stat -c %a /opt/office/data)"
eq "the stock folders stay as they were" "755 root 755 root" "$(st /usr/bin) $(st /usr/sbin)"
run p2
eq "a second run changes nothing there" 0 "$(grep -c "CHANGED.*search path" "$W/out")"
(( fail )) && grep -A8 "search path ==" "$W/out"
cp -a "$W/env" /etc/environment 2>/dev/null; rm -rf "$W" /opt/office
echo "path-dir-modes: $pass passed, $fail failed"; (( fail == 0 ))
