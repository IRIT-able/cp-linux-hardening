#!/usr/bin/env bash
# Container test (dconf-cli): the recently-used-files block of 110-apps-desktop.sh with DESKTOP_RECENT_MAX_AGE locks
# recent-files-max-age for GNOME and Cinnamon in the system dconf database.  Run as root: bash tests/sh/test-recent-age.sh
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
command -v dconf >/dev/null || { echo "recent-age: dconf not installed - skipped"; exit 0; }
rm -f /etc/dconf/db/local.d/00-cp-recent-age /etc/dconf/db/local.d/locks/00-cp-recent-age
LOG=$(mktemp); DESKTOP_RECENT_FILES=""; DESKTOP_REMOVE_OLD_TRASH=""; DESKTOP_REMOVE_OLD_TEMP=""; DESKTOP_USER_SWITCH=""
report() { echo "REPORT $*" >>"$LOG"; }; info() { :; }; ok() { echo "OK $*" >>"$LOG"; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }; section() { :; }; backup_file() { :; }
blk() { sed -n '/^section "Recently used files list/,/^section "Removable media never runs programs/p' "$REPO/110-apps-desktop.sh" | sed '$d'; }
DESKTOP_RECENT_MAX_AGE=""; eval "$(blk)"
eq "empty option changes nothing" 0 "$(grep -c '^FIX' "$LOG")"
DESKTOP_RECENT_MAX_AGE="30"; : >"$LOG"; eval "$(blk)"
eq "set on the first run" 1 "$(grep -c '^FIX.*30 days' "$LOG")"
eq "both keys locked" 2 "$(wc -l </etc/dconf/db/local.d/locks/00-cp-recent-age)"
eq "the compiled database has the value" 30 "$(DCONF_PROFILE=/etc/dconf/profile/user dconf read /org/gnome/desktop/privacy/recent-files-max-age 2>/dev/null)"
: >"$LOG"; eval "$(blk)"
eq "second run only reports ok" "0 1" "$(grep -c '^FIX' "$LOG") $(grep -c '^OK.*30 days' "$LOG")"
DESKTOP_RECENT_MAX_AGE="thirty"; : >"$LOG"; eval "$(blk)"
eq "a value that is not a number is only reported" "0 1" "$(grep -c '^FIX' "$LOG") $(grep -c '^REPORT.*not a number' "$LOG")"
rm -f "$LOG"
echo "recent-age: $pass passed, $fail failed"; (( fail == 0 ))
