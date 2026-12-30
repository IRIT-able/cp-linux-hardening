#!/usr/bin/env bash
# 110-apps-desktop.sh: DESKTOP_REMOVE_OLD_TRASH="yes", DESKTOP_REMOVE_OLD_TEMP="yes" and DESKTOP_USER_SWITCH="no" (the
# README asks) set remove-old-trash-files and remove-old-temp-files true and the screensaver's user-switch-enabled false,
# for GNOME and Cinnamon, locked in the system dconf database, so a user's own value does not count; dconf itself reads
# the result. Empty options write nothing; a second run changes nothing. Runs as root in a container.
if (( EUID != 0 )); then echo "desktop-privacy-keys: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v dconf >/dev/null || { echo "desktop-privacy-keys: dconf not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); [[ -d /etc/dconf ]] && cp -a /etc/dconf "$W/dconf.orig"
trap 'rm -rf /etc/dconf; [[ -d $W/dconf.orig ]] && cp -a "$W/dconf.orig" /etc/dconf; rm -rf "$W"' EXIT
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; chmod 600 "$W/r/config.conf"; }
run() { (cd "$W/r" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
id office3 >/dev/null 2>&1 || useradd -m office3
rd() { runuser -u office3 -- env -u DCONF_PROFILE HOME=/home/office3 XDG_RUNTIME_DIR=/tmp XDG_CACHE_HOME=/tmp dconf read "$1" 2>&1; }
wr() { runuser -u office3 -- env -u DCONF_PROFILE HOME=/home/office3 XDG_RUNTIME_DIR=/tmp XDG_CACHE_HOME=/tmp dbus-run-session dconf write "$1" "$2" >/dev/null 2>&1; }
L=/etc/dconf/db/local.d/locks
# Clean: the options are empty, nothing is written for them.
rm -rf /etc/dconf; mkdir -p /etc/dconf/db/local.d; conf; run c1
eq "empty options: no keyfile, no lock for these keys" "0 0" "$(ls /etc/dconf/db/local.d/*privacy-extra* 2>/dev/null | wc -l) $(cat $L/* 2>/dev/null | grep -cE 'remove-old-(trash|temp)-files|user-switch-enabled')"
eq "... and the run says it leaves them" 1 "$(grep -c 'old trash and temporary files, user switching: left as they are' "$W/out")"
# The README asks for all three.
conf 'DESKTOP_REMOVE_OLD_TRASH="yes"' 'DESKTOP_REMOVE_OLD_TEMP="yes"' 'DESKTOP_USER_SWITCH="no"'; run p1
for d in gnome cinnamon; do
  eq "$d: old trash files are deleted" true "$(rd /org/$d/desktop/privacy/remove-old-trash-files)"
  eq "$d: old temporary files are deleted" true "$(rd /org/$d/desktop/privacy/remove-old-temp-files)"
  eq "$d: no user switching from the lock screen" false "$(rd /org/$d/desktop/screensaver/user-switch-enabled)"
done
eq "the six keys are locked" 6 "$(cat $L/00-cp-privacy-extra | grep -cxE '/org/(gnome|cinnamon)/desktop/(privacy/remove-old-(trash|temp)-files|screensaver/user-switch-enabled)')"
eq "the user profile names the local database" 1 "$(grep -cx 'system-db:local' /etc/dconf/profile/user)"
if command -v dbus-run-session >/dev/null; then wr /org/gnome/desktop/screensaver/user-switch-enabled true
  eq "a user's own value does not count" false "$(rd /org/gnome/desktop/screensaver/user-switch-enabled)"; fi
s=$(cat /etc/dconf/db/local.d/00-cp-privacy-extra $L/00-cp-privacy-extra); run p2
eq "a second run changes nothing" "$s 0 1" "$(cat /etc/dconf/db/local.d/00-cp-privacy-extra $L/00-cp-privacy-extra) $(grep -c 'CHANGED.*old trash' "$W/out") $(grep -c 'OK.*old trash deleted, old temporary files deleted, no user switching' "$W/out")"
# Only one of them: only its keys.
rm -rf /etc/dconf; mkdir -p /etc/dconf/db/local.d; conf 'DESKTOP_USER_SWITCH="no"'; run p3
eq "only DESKTOP_USER_SWITCH: two keys, the trash left" "2 0" "$(wc -l <$L/00-cp-privacy-extra) $(grep -c 'remove-old' /etc/dconf/db/local.d/00-cp-privacy-extra)"
eq "DESKTOP_USER_SWITCH=yes (the README allows it) writes nothing" 0 "$(rm -rf /etc/dconf; mkdir -p /etc/dconf/db/local.d; conf 'DESKTOP_USER_SWITCH="yes"'; run k1; ls /etc/dconf/db/local.d/*privacy-extra* 2>/dev/null | wc -l)"
(( fail )) && grep -E 'ERROR|command not found|old trash' "$W/out"
echo "desktop-privacy-keys: $pass passed, $fail failed"; (( fail == 0 ))
