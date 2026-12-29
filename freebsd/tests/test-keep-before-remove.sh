#!/usr/bin/env bash
# freebsd/tests/test-keep-before-remove.sh - on FreeBSD too a step that takes out what no package installed first asks
# whether the README keeps it: is_pkg_file (the package list, then readme_kept), pkg_owner, and the helpers built on it
# (foreign, unowned_prog, prog_origin in freebsd/lib/persist.sh and owned.sh). A README_SETTINGS FILE, a path keep list, a
# folder in one and a full path in the README text keep a file; one nobody names is still foreign.
# Offline: pkg is a stand-in, the files are samples. Usage: bash freebsd/tests/test-keep-before-remove.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; T=$CP_STATE_DIR
trap 'rm -rf "$T"' EXIT
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
own() { is_pkg_file "$1" 2>>"$T/said" && echo owned || echo foreign; }
stat() { local f=$2; shift 2; [[ $f == %m ]] && command stat -c %Y "$1"; }
mk() { mkdir -p "${1%/*}"; printf '#!/bin/sh\necho %s\n' "${1##*/}" >"$1"; chmod 755 "$1"; }

L=$T/usr/local
for f in sbin/sudo etc/shop/app.conf libexec/shop/report etc/munin/plugins/orders lib/collect/one lib/collect/deep/two bin/nightly bin/stray; do mk "$L/$f"; done
printf '/bin/sh\n%s\n' "$L/sbin/sudo" >"$T/list"
pkg() { case "$1 ${2:-}" in "query -a") cat "$T/list" ;; "info -q") echo sudo-1.9 ;; *) return 1 ;; esac; }
PKG_DB=$T/local.sqlite; : >"$PKG_DB"; BASE_DIRS=("$T/base"); ETC_STOCK=$T/stock
printf '<p>The job %s copies the orders every night.</p>\n<p>%s is a hacking tool and is not allowed.</p>\n' "$L/bin/nightly" "$L/bin/stray" >"$T/README.txt"
README_SETTINGS=("shopd | $L/etc/shop/app.conf | timeout | 30" "munin_node | $L/etc/munin/plugins/orders | mode 755")
MAIL_KEEP_PROGRAMS=("$L/libexec/shop/report"); LOGGING_PROGRAMS_KEEP=("$L/lib/collect"); HOOK_KEEP=(/usr/local); README_FILE=("$T/README.txt")

eq "a packaged file" owned "$(own "$L/sbin/sudo")"
eq "a README_SETTINGS FILE" owned "$(own "$L/etc/shop/app.conf")"
eq "a munin plug-in a README_SETTINGS entry names" owned "$(own "$L/etc/munin/plugins/orders")"
eq "a path keep list (MAIL_KEEP_PROGRAMS)" owned "$(own "$L/libexec/shop/report")"
eq "a folder in a keep list, two levels down" "owned owned" "$(own "$L/lib/collect/one") $(own "$L/lib/collect/deep/two")"
eq "a full path in the README text" owned "$(own "$L/bin/nightly")"
eq "a path the README calls a hacking tool" foreign "$(own "$L/bin/stray")"
eq "pkg_listed: only the package list" no "$(pkg_listed "$L/bin/nightly" && echo yes || echo no)"
eq "the kept file is noted on stderr, nothing on stdout" "1 " "$(grep -c "nightly is from no package, but the README" "$T/said") $(is_pkg_file "$L/bin/nightly" 2>/dev/null)"
eq "pkg_owner of a kept file: an owner, so it is not foreign" unknown-package "$(pkg_owner "$L/bin/nightly" 2>/dev/null)"

# ---------- the helpers that decide what goes ----------
. "$HERE/../lib/owned.sh"; . "$HERE/../lib/persist.sh"; CP_PKG_WAIT=0; PKG_WAIT=0; REF=0; STOCK=$T/none
in_base_tree() { false; }; is_pkgbase() { true; }
eq "foreign: a kept file is not, a stray one is" "no yes" "$(foreign "$L/libexec/shop/report" 2>/dev/null && echo yes || echo no) $(foreign "$L/bin/stray" && echo yes || echo no)"
progs_run() { printf '%s\n' "$L/lib/collect/one" "$L/bin/stray"; }
eq "unowned_prog: the first program from no package that nobody keeps" "$L/bin/stray" "$(unowned_prog "x" 2>/dev/null)"
eq "prog_origin of a kept file" package "$(prog_origin "$L/etc/shop/app.conf" 2>/dev/null)"

# ---------- kept from "no package", not from what it holds ----------
mk "$L/libexec/shop/pexil-export"
printf '#!/bin/sh\n%s -q\n/bin/sh -c "nc -l 4455 -e /bin/sh"\n%s --quiet\n' "$L/sbin/sudo" "$L/bin/stray" >"$L/libexec/shop/pexil-export"
MAIL_KEEP_PROGRAMS+=("$L/libexec/shop/pexil-export")
: >"$T/red"; is_pkg_file "$L/libexec/shop/pexil-export" >"$T/out" 2>>"$T/red"
eq "a kept script with a listener is still kept, nothing on stdout" "0 " "$? $(cat "$T/out")"
eq "its listener: a REPORT with the file, the line and the words" 1 "$(grep -c "REPORT.*pexil-export, line 3: .*nc -l 4455.*the README keeps this file: take the line out by hand" "$T/red")"
eq "its call of a stray program: a REPORT naming it" 1 "$(grep -c "REPORT.*pexil-export, line 4, calls $L/bin/stray, which no package installed and the README does not name" "$T/red")"
eq "a packaged program in it is not named" 0 "$(grep -c "calls $L/sbin/sudo" "$T/red")"
echo "keep-before-remove (FreeBSD): $PASS passed, $FAIL failed"; (( FAIL == 0 ))
