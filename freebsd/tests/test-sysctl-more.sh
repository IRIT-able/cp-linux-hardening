#!/usr/bin/env bash
# freebsd/tests/test-sysctl-more.sh - freebsd/90-sysctl.sh: net.inet.ip.check_interface is wanted at 1, and the boot
# loader's hw.mds_disable is raised to 3 when it is 0 or unset while a value of 1-3 is kept.
# Usage: bash freebsd/tests/test-sysctl-more.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; M=$HERE/../90-sysctl.sh
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
eq "check_interface wanted 1" 1 "$(grep -cE '^[[:space:]]*want net\.inet\.ip\.check_interface 1 ' "$M")"
eval "$(sed -n '/^lwant() {/,/^}/p' "$M")"
MDS=$(grep -E '^\[\[ \$\(loader_get hw\.mds_disable\)' "$M")
eq "the mds line is there" 1 "$([[ -n $MDS ]] && echo 1)"
mds() { # $1 loader value ("" for unset) -> prints what was set, or "kept"
  CUR=$1 SET=kept LOADER_FIX=yes
  loader_get() { [[ $1 == hw.mds_disable ]] && echo "$CUR"; }; loader_set() { SET="$1=$2"; }
  ok() { :; }; report() { SET="report"; }; fix() { shift; "$@"; }
  eval "$MDS"; echo "$SET"
}
eq "unset is raised to 3" "hw.mds_disable=3" "$(mds "")"
eq "0 is raised to 3" "hw.mds_disable=3" "$(mds 0)"
eq "1 is kept" kept "$(mds 1)"
eq "3 is kept" kept "$(mds 3)"
eq "LOADER_FIX=no only reports" report "$(CUR=0; LOADER_FIX=no; loader_get() { echo 0; }; report() { echo report; }; ok() { :; }; fix() { echo fixed; }; eval "$MDS")"
echo "sysctl-more: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
