#!/usr/bin/env bash
# freebsd/lib/common.sh pkg_set_it: a base file whose inode changed no later than its package's install time keeps the
# mode the package gave it (80-permissions.sh then leaves its SUID bit alone); a later change is not the package's.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); T=$(mktemp -d); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want $2 got $3"; fi; }
mkdir -p "$T/bin"; cat >"$T/bin/pkg" <<'X'
#!/bin/sh
[ "$1" = query ] && [ "$2" = %t ] && case $3 in FreeBSD-utilities) echo 1800000000 ;; FreeBSD-broken) echo x ;; esac
exit 0
X
chmod 755 "$T/bin/pkg"; PATH=$T/bin:$PATH
eval "$(sed -n '/^pkg_set_it() {/,/^}/p' "$R/freebsd/lib/common.sh")"
r() { pkg_set_it "$@" && echo yes || echo no; }
eq "changed when the package was installed" yes "$(r FreeBSD-utilities 1800000000)"
eq "changed within ten minutes after" yes "$(r FreeBSD-utilities 1800000590)"
eq "changed later: not the package's" no "$(r FreeBSD-utilities 1800000700)"
eq "a package pkg does not know" no "$(r FreeBSD-unknown 1700000000)"
eq "a time pkg cannot give" no "$(r FreeBSD-broken 1700000000)"
eq "no package" no "$(r '' 1700000000)"
eq "80-permissions asks it before taking a base bit away" 1 "$(grep -c 'pkg_set_it "$owner"' "$R/freebsd/80-permissions.sh")"
eq "ulog-helper is a usual SUID program" 1 "$(grep -c '/usr/libexec/ulog-helper' "$R/freebsd/80-permissions.sh")"
rm -rf "$T"; echo "test-freebsd-suid-pkgtime: $pass passed, $fail failed"; (( fail == 0 ))
