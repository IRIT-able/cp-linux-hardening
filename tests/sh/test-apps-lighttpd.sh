#!/usr/bin/env bash
# 110-apps-desktop.sh, lighttpd: a site that is reached through a link stays served, and nothing says that it is not.
# Runs as root in a container.
if (( EUID != 0 )); then echo "apps-lighttpd: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/lighttpd /srv/qa-lt/www /srv/qa-lt/shop; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; cp "$W/stub/systemctl" "$W/stub/lighttpd"
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"; C=/etc/lighttpd/lighttpd.conf; [[ -f $C ]] && cp -a $C "$W/orig"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(lighttpd)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
ln -sfn /srv/qa-lt/shop /srv/qa-lt/www/shop; printf 'server.document-root = "/srv/qa-lt/www"\nserver.follow-symlink = "enable"\n' >$C; run q1
eq "links stay on and are named" "1 1" "$(grep -c 'follow-symlink = "enable"' $C) $(grep -c 'lighttpd: server.follow-symlink stays on.*/srv/qa-lt/www/shop' "$W/out")"
eq "no word that the site is gone" 0 "$(grep -c 'no longer served' "$W/out")"
rm -f /srv/qa-lt/www/shop; run q2; eq "without links it goes off" 1 "$(grep -c 'follow-symlink = "disable"' $C)"
rm -rf /srv/qa-lt $C; [[ -f $W/orig ]] && mv "$W/orig" $C
echo "apps-lighttpd: $pass passed, $fail failed"; (( fail == 0 ))
