#!/usr/bin/env bash
# 110-apps-desktop.sh: the locked desktop settings win over other files in the system dconf database, and an ordinary user
# can read them even when root's umask is 027. dconf itself reads the result. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-dconf: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v dconf >/dev/null || { echo "apps-dconf: dconf not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
{ cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
run() { (cd "$W" && umask 027 && CP_TS=$2 bash ./110-apps-desktop.sh "$1" </dev/null >"$W/out" 2>&1); }
id quill >/dev/null 2>&1 || useradd -m quill
rd() { runuser -u quill -- env HOME=/home/quill DCONF_PROFILE=/etc/dconf/profile/user dconf read "$1" 2>&1; }
D=/etc/dconf/db/local.d; rm -rf /etc/dconf /etc/firefox; mkdir -p $D /usr/lib/firefox
printf '# hall desktops\n[org/gnome/desktop/screensaver]\nlock-enabled=false\npicture-uri='"'file:///srv/hall.png'"'\n[org/gnome/desktop/media-handling]\nautorun-never=false\n' >$D/10-desktop
printf '[org/gnome/desktop/screensaver]\nlock-enabled=false\n' >$D/00-aaa
run --apply q1
eq "screen lock on for a user" true "$(rd /org/gnome/desktop/screensaver/lock-enabled)"
eq "no autorun for a user" true "$(rd /org/gnome/desktop/media-handling/autorun-never)"
eq "the site's own setting still applies" "'file:///srv/hall.png'" "$(rd /org/gnome/desktop/screensaver/picture-uri)"
eq "a file that is read first is left alone" "lock-enabled=false" "$(tail -1 $D/00-aaa)"
eq "a user can read the Firefox policy" 0 "$(runuser -u quill -- cat /etc/firefox/policies/policies.json >/dev/null 2>&1; echo $?)"
s=$(cat $D/* 2>/dev/null); run --apply q2
eq "second run changes nothing" "$s 0" "$(cat $D/* 2>/dev/null) $(grep -cE 'CHANGED\] .*(dconf|desktop)' "$W/out")"
chmod 640 /etc/dconf/db/local; run --apply q3
eq "a closed database is opened again" true "$(rd /org/gnome/desktop/screensaver/lock-enabled)"
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-dconf: $pass passed, $fail failed"; (( fail == 0 ))
