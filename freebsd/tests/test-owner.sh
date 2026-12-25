#!/usr/bin/env bash
# freebsd/tests/test-owner.sh - who owns a file (is_pkg_file, is_base_file, pkg_owner in freebsd/lib/common.sh): base
# installed from distribution sets, base from packages, and a package list that cannot be read. Offline: pkg and stat are
# stand-ins, the files are samples. Usage: bash freebsd/tests/test-owner.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; T=$CP_STATE_DIR
trap 'rm -rf "$T"' EXIT
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
own() { is_pkg_file "$1" && echo owned || echo foreign; }
stat() { local f=$2; shift 2; [[ $f == %m ]] && command stat -c %Y "$1"; }

mkdir -p "$T/usr/bin" "$T/usr/local/bin" "$T/stock/etc"
for f in usr/bin/tar usr/bin/planted usr/local/bin/sudo usr/local/bin/x; do echo "$f" >"$T/$f"; done
touch -d 2025-01-01 "$T/ref" "$T/usr/bin/tar" "$T/usr/local/bin/x"; touch -d 2025-03-01 "$T/usr/bin/planted"
printf '/usr/local/bin/sudo\n%s\n' "$T/usr/local/bin/sudo" >"$T/list"
PKG_OUT=$T/list; PKG_RC=0; PKG_INFO=sudo-1.9
pkg() { case "$1 ${2:-}" in "query -a") cat "$PKG_OUT"; return $PKG_RC ;; "info -q") echo "$PKG_INFO" ;; *) return 1 ;; esac; }
fresh() { _PKG_FILES=(); _PKG_LOADED=0; _BASE_PKG=0; _BASE_REF=""; N_ERR=0; : >"$CP_LOG"; }
base_ref_mtime() { command stat -c %Y "$T/ref"; }
BASE_DIRS=("$T/usr/bin"); PKG_DB=$T/local.sqlite; ETC_STOCK=$T/stock; : >"$PKG_DB"

# ---------- distribution sets ----------
fresh
eq "sets: a base program" owned "$(own "$T/usr/bin/tar")"
eq "sets: a program newer than the base set" foreign "$(own "$T/usr/bin/planted")"
eq "sets: a path that climbs out of base" foreign "$(touch -r "$T/usr/bin/tar" "$T/old"; own "$T/usr/bin/../../old")"
eq "sets: a packaged program" owned "$(own "$T/usr/local/bin/sudo")"
eq "sets: an old file outside base" foreign "$(own "$T/usr/local/bin/x")"
cp /etc/passwd "$T/stock/etc/passwd"
eq "sets: a file of /etc as the release ships it" owned "$(own /etc/passwd)"
echo x >>"$T/stock/etc/passwd"
eq "sets: an edited file of /etc" foreign "$(own /etc/passwd)"
eq "sets: a file of /etc the release has not" foreign "$(own /etc/group)"
is_pkg_file "$T/usr/bin/tar"; eq "sets: the owner has a name" FreeBSD-base "$(pkg_owner "$T/usr/bin/tar")"

# ---------- pkgbase ----------
printf '/bin/sh\n' >"$T/list2"; PKG_OUT=$T/list2; fresh
eq "pkgbase: a file no package lists, whatever its date" foreign "$(own "$T/usr/bin/tar")"
eq "pkgbase: a listed file" owned "$(own /bin/sh)"

# ---------- the list cannot be read ----------
PKG_OUT=$T/list; PKG_RC=75; fresh
is_pkg_file "$T/usr/local/bin/x" 2>"$T/err"; eq "pkg fails: nothing is foreign" 0 $?
eq "pkg fails: said once, on stderr" 1 "$( (is_pkg_file /a; is_pkg_file /b) 2>>"$T/err"; grep -c 'could not be read' "$T/err")"
eq "pkg fails: no text on stdout" "" "$(is_pkg_file /a 2>/dev/null)"
eq "pkg fails: sudo still has an owner" unknown-package "$(pkg_owner "$T/usr/local/bin/sudo")"
PKG_RC=0; PKG_OUT=/dev/null; fresh
is_pkg_file "$T/usr/local/bin/x" 2>/dev/null; eq "an empty list although packages are installed: nothing is foreign" 0 $?
rm -f "$PKG_DB"; PKG_RC=1; fresh
eq "no package was ever installed: the empty list is right" foreign "$(own "$T/usr/local/bin/x")"

# ---------- the helpers built on it (lib/owned.sh, lib/persist.sh) ----------
. "$HERE/../lib/owned.sh"; . "$HERE/../lib/persist.sh"; CP_PKG_WAIT=0; PKG_WAIT=0
in_base_tree() { [[ $1 == "$T"/usr/bin/* || $1 == /bin/* ]]; }; is_pkgbase() { (( _BASE_PKG )); }; REF=$(base_ref_mtime); STOCK=$T/none
: >"$PKG_DB"; PKG_OUT=$T/list; PKG_RC=75; fresh; pkg_files_ready 2>/dev/null
eq "the list cannot be read: where a program comes from is unknown" unknown "$(prog_origin "$T/usr/local/bin/x" 2>/dev/null)"
PKG_RC=0; _PKG_GAVE_UP=0; fresh; pkg_list_ready
eq "sets: a base file is stock, a planted one is foreign" "no yes" "$(foreign "$T/usr/bin/tar" && echo yes || echo no) $(foreign "$T/usr/bin/planted" && echo yes || echo no)"
base_stock "$T/usr/bin/tar"; eq "sets: base_stock goes by the date" 0 $?
eq "sets: an old file from no package outside base" alien "$(prog_origin "$T/usr/local/bin/x")"
PKG_OUT=$T/list2; fresh; pkg_list_ready
eq "pkgbase: module 100 and 110 do not take a faked date for a base file" yes "$(foreign "$T/usr/bin/tar" && echo yes || echo no)"

printf '\nowner: %d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
