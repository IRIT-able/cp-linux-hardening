#!/usr/bin/env bash
# World-writable data folders (80-permissions.sh, WW_DIR_FIX / WW_DIR_KEEP). Runs as root in a container
# (tests/run-tests.sh): it makes folders under /srv and /opt.
if (( EUID != 0 )); then echo "ww-dirs: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /srv/wwt/parts /srv/wwt/drop/in /opt/wwt /srv/wwt/sticky /var/lib/wwt
chmod 777 /srv/wwt/parts /srv/wwt/drop /srv/wwt/drop/in /opt/wwt /var/lib/wwt; chmod 1777 /srv/wwt/sticky
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
sed -i 's|^WW_DIR_KEEP=.*|WW_DIR_KEEP=("/srv/wwt/drop")|' "$W/config.conf"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "share folder loses others-write" 775 "$(stat -c %a /srv/wwt/parts)"
eq "/opt folder too" 775 "$(stat -c %a /opt/wwt)"
eq "WW_DIR_KEEP folder kept" 777 "$(stat -c %a /srv/wwt/drop)"
eq "folder inside WW_DIR_KEEP kept" 777 "$(stat -c %a /srv/wwt/drop/in)"
eq "sticky folder not touched" 1777 "$(stat -c %a /srv/wwt/sticky)"
eq "outside data trees only reported" 777 "$(stat -c %a /var/lib/wwt)"
chmod 777 /srv/wwt/parts; sed -i 's|^WW_DIR_FIX=.*|WW_DIR_FIX="no"|' "$W/config.conf"
(cd "$W" && bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "WW_DIR_FIX=no only reports" 777 "$(stat -c %a /srv/wwt/parts)"
rm -rf /srv/wwt /opt/wwt /var/lib/wwt "$W"
echo "ww-dirs: $pass passed, $fail failed"; (( fail == 0 ))
