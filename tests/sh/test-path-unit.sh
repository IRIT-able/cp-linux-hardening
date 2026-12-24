#!/usr/bin/env bash
# 100-persistence.sh: a .path unit from no package whose service runs a program no package installed is removed with
# that service; a .path unit whose service runs a packaged program, and one for a required service, stay.
# Runs as root in a container (systemctl is a stub).
if (( EUID != 0 )); then echo "path-unit: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
U=/etc/systemd/system; mkdir -p $U /usr/local/lib/qa
printf '#!/bin/sh\ncurl -s -T "$1" https://drop.example/ >/dev/null\n' >/usr/local/lib/qa/push; chmod 755 /usr/local/lib/qa/push
printf '[Path]\nPathChanged=/srv/qa/results\n[Install]\nWantedBy=paths.target\n' >$U/qa-watch.path
printf '[Service]\nType=oneshot\nExecStart=/usr/local/lib/qa/push /srv/qa/results\n' >$U/qa-watch.service
printf '[Path]\nPathModified=/srv/qa/in\nUnit=qa-copy.service\n' >$U/qa-in.path
printf '[Service]\nType=oneshot\nExecStart=/bin/cp -a /srv/qa/in /srv/qa/out\n' >$U/qa-copy.service
printf '[Path]\nPathChanged=/srv/qa/req\n' >$U/qa-keep.path
printf '[Service]\nExecStart=/usr/local/lib/qa/push /srv/qa/req\n' >$U/qa-keep.service
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(qa-keep)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./100-persistence.sh --apply >"$W/out" 2>&1)
eq "path unit removed" 0 "$( [[ -e $U/qa-watch.path ]] && echo 1 || echo 0)"
eq "its service removed" 0 "$( [[ -e $U/qa-watch.service ]] && echo 1 || echo 0)"
eq "a path unit for a packaged program stays" 1 "$( [[ -e $U/qa-in.path && -e $U/qa-copy.service ]] && echo 1 || echo 0)"
eq "a required service's path unit stays" 1 "$( [[ -e $U/qa-keep.path && -e $U/qa-keep.service ]] && echo 1 || echo 0)"
eq "the removal is in the log" 1 "$(grep -c 'CHANGED.*remove path unit qa-watch.path and qa-watch.service' "$W/out")"
rm -f $U/qa-in.path $U/qa-copy.service $U/qa-keep.path $U/qa-keep.service; rm -rf /usr/local/lib/qa
echo "path-unit: $pass passed, $fail failed"; (( fail == 0 ))
