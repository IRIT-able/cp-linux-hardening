#!/usr/bin/env bash
# Container test (Debian 12 with dconf-cli): the removable-media block of 110-apps-desktop.sh locks autorun-never,
# automount-open and automount for GNOME and Cinnamon in the system dconf database; MEDIA_AUTOMOUNT="yes" leaves automount.  Run as root: bash tests/sh/test-media-autorun.sh
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
command -v dconf >/dev/null || { echo "dconf not installed - skipped"; exit 0; }
LOG=$(mktemp); MEDIA_AUTORUN_FIX=yes
# Other tests in the same container may have locked these keys already: start from no lock file.
rm -f /etc/dconf/db/local.d/00-cp-media /etc/dconf/db/local.d/locks/00-cp-media
report() { echo "REPORT $*" >>"$LOG"; }; info() { :; }; ok() { echo "OK $*" >>"$LOG"; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }; section() { :; }; backup_file() { :; }
blk() { sed -n '/^section "Removable media never runs programs/,/^CP_CAT="BROWSER"/p' "$REPO/110-apps-desktop.sh" | sed '$d'; }
eval "$(blk)"
eq "fixed on the first run" 1 "$(grep -c '^FIX' "$LOG")"
eq "six keys locked" 6 "$(wc -l </etc/dconf/db/local.d/locks/00-cp-media)"
eq "automount-open locked for GNOME" 1 "$(grep -cx /org/gnome/desktop/media-handling/automount-open /etc/dconf/db/local.d/locks/00-cp-media)"
eq "automount-open false for Cinnamon" 1 "$(awk '/^\[org\/cinnamon\/desktop\/media-handling\]/{s=1;next} /^\[/{s=0} s && /^automount-open=false$/' /etc/dconf/db/local.d/00-cp-media | wc -l)"
eq "the compiled database has the value" false "$(DCONF_PROFILE=/etc/dconf/profile/user dconf read /org/gnome/desktop/media-handling/automount-open 2>/dev/null)"
: >"$LOG"; eval "$(blk)"
eq "second run only reports ok" "0 1" "$(grep -c '^FIX' "$LOG") $(grep -c '^OK removable' "$LOG")"
eq "automount false in the compiled database" false "$(DCONF_PROFILE=/etc/dconf/profile/user dconf read /org/gnome/desktop/media-handling/automount 2>/dev/null)"
# MEDIA_AUTOMOUNT="yes" (the README lets drives mount by themselves): automount is not locked.
MEDIA_AUTOMOUNT=yes; : >"$LOG"; eval "$(blk)"
eq "MEDIA_AUTOMOUNT=yes is a change" 1 "$(grep -c '^FIX removable' "$LOG")"
eq "four keys locked" 4 "$(wc -l </etc/dconf/db/local.d/locks/00-cp-media)"
unset MEDIA_AUTOMOUNT
rm -f "$LOG"
echo "media-autorun: $pass passed, $fail failed"; (( fail == 0 ))
