#!/usr/bin/env bash
# freebsd/tests/test-backup-link.sh - backup_file (freebsd/lib/common.sh) of a settings file that is a symlink.
# Offline, on sample files. Usage: bash freebsd/tests/test-backup-link.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; T=$CP_STATE_DIR
trap 'rm -rf "$T"' EXIT
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
mkdir -p "$T/www" "$T/inc"; echo "good settings" >"$T/www/site.conf"; ln -s "$T/www/site.conf" "$T/inc/site.conf"
MODE=apply; CP_BACKUP=$T/backup; file_flags() { [[ -L $1 ]] && echo - || echo schg; }; chflags() { echo "$2" >"$T/flags"; }
backup_file "$T/inc/site.conf" >/dev/null; echo "bad settings" >"$T/inc/site.conf"
eq "the backup holds the original text" "good settings" "$(cat "$T/backup$T/inc/site.conf")"
eq "the flags of the file behind the link are cleared" "$(realpath "$T/www/site.conf")" "$(cat "$T/flags" 2>/dev/null)"

printf '\nbackup-link: %d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
