#!/usr/bin/env bash
# freebsd/tests/test-rsync-root.sh - rsyncd modules that run as root (rsync_new in freebsd/lib/persist.sh): each gets the account
# of its folder only when that one can do the module's work there. Offline, on sample folders; needs root (chown).
# Usage: bash freebsd/tests/test-rsync-root.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if (( EUID != 0 )) || ! command -v setpriv >/dev/null; then echo "rsync-root: needs root and setpriv, skipped"; exit 0; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; chmod 755 "$T"; export CP_STATE_DIR=$T/state
. "$HERE/../lib/common.sh"; . "$HERE/../lib/persist.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
stat() { case "$*" in "-L -f %Su "*) command stat -Lc %U "$4" ;; "-L -f %Sg "*) command stat -Lc %G "$4" ;; *) command stat "$@" ;; esac; }
run_as() { local u=$1 g=$2; shift 2; setpriv --reuid="$(id -u "$u")" --regid="$(getent group "$g" | cut -d: -f3)" --clear-groups "$@"; }
is_pkg_file() { return 0; }
D=$T/d; mkdir -p "$D"/{pub,private,upload,mail}; chmod 755 "$D" "$D"/*; echo x | tee "$D/pub/a" "$D/private/a" "$D/mail/a" >/dev/null; chmod 644 "$D"/*/a
chmod 600 "$D/private/a"; chown -R mail:mail "$D/mail"; chmod 600 "$D/mail/a"
new() { rsync_new "$1" "$T/out" && grep -vE 'use chroot|strict modes|transfer logging|list =' "$T/out" | sed "s|$D/||" | paste -sd'|' - | tr -s ' '; }
printf 'uid = root\ngid = wheel\n[pub]\n path = %s/pub\n[private]\n path = %s/private\n[mail]\n path = %s/mail\n uid = 0\n' "$D" "$D" "$D" >"$T/c"
new "$T/c" >"$T/o"
eq "readable by all: nobody; only root's: root stays; an account's folder: that account" "uid = nobody|gid = wheel|[pub]| uid = nobody| gid = nogroup| path = pub|[private]| uid = root| gid = root| path = private|[mail]| gid = mail| path = mail| uid = mail" "$(cat "$T/o")"
eq "the one that stays root's is named" private "${RS_ROOT[*]}"
cp "$T/out" "$T/c2"; new "$T/c2" >/dev/null; eq "a second run changes nothing" "" "$(diff "$T/out" "$T/c2")"
printf '[up]\n path = %s/upload\n uid = root\n read only = no\n' "$D" >"$T/c"; new "$T/c" >/dev/null; eq "uploads into a folder only root can write" "up 1" "${RS_ROOT[*]} $(grep -c 'uid = root' "$T/out")"
printf 'uid = root\n&include %s/more.conf\n[pub]\n path = %s/pub\n' "$T" "$D" >"$T/c"; printf '[x]\n path = %s/private\n' "$D" >"$T/more.conf"; new "$T/c" >/dev/null
eq "modules in an included file take over the line above: it stays, and this file's module gets its own" "1 1 1" "$RS_GLOBAL $(grep -c '^uid = root' "$T/out") $(grep -c 'uid = nobody' "$T/out")"
echo "rsync-root: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
