#!/usr/bin/env bash
# 110-apps-desktop.sh: the system dconf database locks notifications off on the lock screen and drives that neither mount
# nor open by themselves (GNOME and Cinnamon), and it applies: the user profile names it and it is compiled, also when
# its files were there before without dconf update. MEDIA_AUTOMOUNT="yes" keeps automount. dconf itself reads the
# result, through the default profile. Runs as root in a container.
if (( EUID != 0 )); then echo "desktop-dconf-keys: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v dconf >/dev/null || { echo "desktop-dconf-keys: dconf not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nDESKTOP_RECENT_FILES="no"\n'; printf '%s\n' "$@"; } >"$W/config.conf"; chmod 600 "$W/config.conf"; }
run() { (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
id office1 >/dev/null 2>&1 || useradd -m office1
rd() { runuser -u office1 -- env -u DCONF_PROFILE HOME=/home/office1 XDG_RUNTIME_DIR=/tmp XDG_CACHE_HOME=/tmp dconf read "$1" 2>&1; }
L=/etc/dconf/db/local.d/locks
rm -rf /etc/dconf; mkdir -p /etc/dconf/db/local.d; conf; run d1
eq "no notifications on the GNOME lock screen" false "$(rd /org/gnome/desktop/notifications/show-in-lock-screen)"
eq "GNOME drives do not mount by themselves" false "$(rd /org/gnome/desktop/media-handling/automount)"
eq "GNOME drives do not open by themselves" false "$(rd /org/gnome/desktop/media-handling/automount-open)"
eq "Cinnamon drives do not mount by themselves" false "$(rd /org/cinnamon/desktop/media-handling/automount)"
eq "Cinnamon never autoruns" true "$(rd /org/cinnamon/desktop/media-handling/autorun-never)"
eq "the recent files list stays off as the config asks" false "$(rd /org/gnome/desktop/privacy/remember-recent-files)"
eq "lock delay 0" "uint32 0" "$(rd /org/gnome/desktop/screensaver/lock-delay)"
eq "the new keys are locked" 3 "$(cat $L/* | grep -cxE '/org/gnome/desktop/notifications/show-in-lock-screen|/org/(gnome|cinnamon)/desktop/media-handling/automount')"
eq "the user profile names the local database" 1 "$(grep -cx 'system-db:local' /etc/dconf/profile/user)"
s=$(cat /etc/dconf/db/local.d/*-* $L/* /etc/dconf/profile/user); run d2
eq "a second run changes nothing" "$s 0" "$(cat /etc/dconf/db/local.d/*-* $L/* /etc/dconf/profile/user) $(grep -c 'CHANGED\]' "$W/out")"
# The files are all there, but the database was never compiled from them: the settings do not apply yet.
rm -f /etc/dconf/db/local; run d3
eq "a database never compiled is compiled" false "$(rd /org/gnome/desktop/notifications/show-in-lock-screen)"
eq "... and the run says why" 1 "$(grep -c 'CHANGED\].*compiled database is older' "$W/out")"
# The README lets drives mount by themselves.
conf 'MEDIA_AUTOMOUNT="yes"'; run d4
eq "MEDIA_AUTOMOUNT=yes: automount not locked" 0 "$(cat $L/* | grep -cE 'media-handling/automount$')"
eq "MEDIA_AUTOMOUNT=yes: automount-open still locked" 2 "$(cat $L/* | grep -cE 'media-handling/automount-open$')"
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
rm -rf "$W"
echo "desktop-dconf-keys: $pass passed, $fail failed"; (( fail == 0 ))
