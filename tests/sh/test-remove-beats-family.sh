#!/usr/bin/env bash
# REMOVE_PACKAGES naming one package of a required service's family (by its exact name) is not kept by the
# family pattern; a pattern in REMOVE_PACKAGES, a family member not named, and REQUIRED_PACKAGES still are.
set -u
W=$(cd "$(dirname "$0")/../.." && pwd); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want $2 got $3"; fi; }
run() { # lib, REQUIRED_SERVICES, REMOVE_PACKAGES, REQUIRED_PACKAGES, package
  bash -c 'set +u; . "$1" >/dev/null 2>&1; CP_LOG=/dev/null
    read -ra REQUIRED_SERVICES <<<"$2"; read -ra REMOVE_PACKAGES <<<"$3"; read -ra REQUIRED_PACKAGES <<<"$4"; INSTALL_PACKAGES=(); BSD_KEEP_PKGS=()
    is_protected_pkg "$5" && echo kept || echo free' _ "$@" 2>/dev/null; }
for L in lib/common.sh freebsd/lib/common.sh; do
  f=$W/$L; n=${L%%/*}
  if [[ $n == freebsd ]]; then S=apache24 A=ap24-mod_xyz B=ap24-mod_abc G='ap24-*'; else S=dovecot A=dovecot-pop3d B=dovecot-imapd G='dovecot-*'; fi
  eq "$n: $A named in REMOVE_PACKAGES goes" free "$(run "$f" $S "$A nmap" "" $A)"
  eq "$n: $B not named stays" kept "$(run "$f" $S "$A" "" $B)"
  eq "$n: a pattern in REMOVE_PACKAGES does not reach the family" kept "$(run "$f" $S "$G" "" $A)"
  eq "$n: REQUIRED_PACKAGES wins over REMOVE_PACKAGES" kept "$(run "$f" $S "$A" "$A" $A)"
  eq "$n: with no required service it is free" free "$(run "$f" "" "$A" "" $A)"
  # a file named like a family member in the current folder does not change the answer (globs not expanded)
  d=$(mktemp -d); touch "$d/${G%\*}zzz"
  eq "$n: a file in the cwd does not matter" kept "$(cd "$d" && run "$f" $S "" "" $B)"
  rm -rf "$d"
done
echo "remove-beats-family: $pass passed, $fail failed"; [[ $fail == 0 ]]
