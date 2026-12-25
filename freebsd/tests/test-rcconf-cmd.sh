#!/usr/bin/env bash
# freebsd/tests/test-rcconf-cmd.sh - freebsd/100-persistence.sh: a line in rc.conf / rc.conf.local that is not an
# assignment and starts a program no package installed is commented out; assignments, packaged programs and
# RCLOCAL_FIX=no are left alone.
# Usage: bash freebsd/tests/test-rcconf-cmd.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
BLOCK=$(awk '/^  rc_bad=\(\)$/ {p=1} p {print} p && /^  fi$/ {exit}' "$HERE/../100-persistence.sh")
eq "the block is there" 1 "$([[ -n $BLOCK ]] && echo 1)"
mkdir -p "$T/opt/qa" "$T/pkg"; printf '#!/bin/sh\n' >"$T/opt/qa/sync-up"; cp "$T/opt/qa/sync-up" "$T/pkg/helper"; chmod 755 "$T/opt/qa/sync-up" "$T/pkg/helper"
LISTEN_RE='nc -l'; _NCL='nc -l'; . "$HERE/../lib/persist.sh"
unflag() { :; }; is_protected_path() { return 1; }; is_protected_service() { return 1; }; svc_script() { return 1; }
is_pkg_file() { [[ $1 == "$T/pkg/"* ]]; }; backup_file() { :; }; put_back() { cat "$1" >"$2"; rm -f "$1"; }; report() { :; }; would() { :; }
is_apply() { return 0; }; forensics_gate() { return 0; }; fix() { shift; "$@"; }
run() { f=$T/rc.conf.local; printf '%s\n' "$@" >"$f"; eval "$BLOCK"; cat "$f"; }
OUT=$(RCLOCAL_FIX=yes run 'sshd_enable="YES"' ": \$($T/opt/qa/sync-up >/dev/null 2>&1 &)" "$T/pkg/helper start" 'hostname="qa"')
eq "the line starting a program from no package is commented out" 1 "$(grep -c "^# disabled by cp scripts: : \$($T/opt/qa/sync-up" <<<"$OUT")"
eq "assignments are kept" 2 "$(grep -cE '^(sshd_enable|hostname)=' <<<"$OUT")"
eq "a packaged program is kept" 1 "$(grep -c "^$T/pkg/helper start$" <<<"$OUT")"
OUT=$(RCLOCAL_FIX=no run ": \$($T/opt/qa/sync-up &)")
eq "RCLOCAL_FIX=no leaves it" 0 "$(grep -c '^# disabled' <<<"$OUT")"
OUT=$(RCLOCAL_FIX=yes run 'ifconfig_em0="DHCP"' 'echo hello')
eq "a line naming no program file is left" 0 "$(grep -c '^# disabled' <<<"$OUT")"
echo "rcconf-cmd: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
