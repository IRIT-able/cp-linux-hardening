#!/usr/bin/env bash
# pkg_owner and is_pkg_file (lib/common.sh) from the loaded file list give the same package as dpkg -S: a few hundred
# packaged files, a file in no package, a merged-/usr spelling, a file of a package with an :arch list, and a
# diverted file and its moved-aside copy. Needs a Debian-family system (dpkg); run it in a test container.
# Run: bash tests/sh/test-pkg-owner.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
command -v dpkg >/dev/null || { echo "SKIP pkg-owner (no dpkg)"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
info() { :; }; report() { :; }; ok() { :; }; fix() { :; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
dpkg_s() { dpkg -S "$1" 2>/dev/null | grep -v '^diversion by ' | head -1 | cut -d: -f1; }
# a few hundred regular files that dpkg -S gives exactly one package for
cat /var/lib/dpkg/info/*.list 2>/dev/null | while IFS= read -r f; do [[ -f $f && ! -L $f ]] && echo "$f"; done | awk 'NR % 7 == 0' | head -260 >"$T/files"
pkg_cache_load
n=0 bad=0
while IFS= read -r f; do
  want=$(dpkg_s "$f"); [[ -z $want || $want == *,* ]] && continue
  n=$((n+1))
  got=$(pkg_owner "$f") || got=""
  [[ $got == "$want" ]] || { bad=$((bad+1)); (( bad <= 5 )) && echo "  differs: $f dpkg=$want cache=$got"; }
done <"$T/files"
eq "packaged files compared ($n) give the same package as dpkg -S" 0 "$bad"
(( n >= 200 )) || { fail=$((fail+1)); echo "FAIL only $n files compared"; }
echo x >"$T/loose"
pkg_owner "$T/loose" >"$T/out"; rc=$?
eq "a file in no package: nothing printed, status 1" "1|" "$rc|$(cat "$T/out")"
is_pkg_file "$T/loose"; eq "is_pkg_file: a file in no package" 1 "$?"
ls_real=$(readlink -f "$(command -v ls)")
ls_want=$(dpkg_s /bin/ls); [[ -n $ls_want ]] || ls_want=$(dpkg_s "$ls_real")
eq "merged-/usr: /bin/ls as dpkg -S answers" "$ls_want" "$(pkg_owner /bin/ls)"
eq "merged-/usr: $ls_real, the other spelling, gives the same package" "$ls_want" "$(pkg_owner "$ls_real")"
is_pkg_file /bin/ls; eq "is_pkg_file /bin/ls" 0 "$?"
al=$(ls /var/lib/dpkg/info/*:*.list 2>/dev/null | head -1)
if [[ -n $al ]]; then
  af=$(while IFS= read -r f; do [[ -f $f && ! -L $f ]] && { echo "$f"; break; }; done <"$al")
  eq "a file of an :arch package ($(basename "$al" .list))" "$(dpkg_s "$af")" "$(pkg_owner "$af")"
else echo "SKIP :arch list (none on this system)"; fi
if [[ $(id -u) == 0 ]] && command -v dpkg-divert >/dev/null && [[ -f /usr/bin/tac ]]; then
  dpkg-divert --quiet --no-rename --package bash --divert /usr/bin/tac.cp-test --rename /usr/bin/tac
  ( unset _DPKG_FILES; declare -A _DPKG_FILES=(); _DPKG_LOADED=0; pkg_cache_load
    eq "a diverted path keeps the package dpkg -S names" "$(dpkg_s /usr/bin/tac)" "$(pkg_owner /usr/bin/tac)"
    eq "its moved-aside copy belongs to that package" coreutils "$(pkg_owner /usr/bin/tac.cp-test)"
    echo "$pass $fail" >"$T/sub" )
  read -r pass fail <"$T/sub"
  dpkg-divert --quiet --no-rename --package bash --remove /usr/bin/tac
  # The diverting package ships the path itself (two lists name it): it owns the path, coreutils the copy.
  printf '/.\n/usr\n/usr/bin\n/usr/bin/tac\n' >/var/lib/dpkg/info/qa-divert.list
  dpkg-divert --quiet --no-rename --package qa-divert --divert /usr/bin/tac.qa-orig /usr/bin/tac
  ( unset _DPKG_FILES; declare -A _DPKG_FILES=(); _DPKG_LOADED=0; pkg_cache_load
    eq "two lists name a diverted path: the diverting package owns it" qa-divert "$(pkg_owner /usr/bin/tac)"
    eq "two lists name a diverted path: the other package owns the moved-aside copy" coreutils "$(pkg_owner /usr/bin/tac.qa-orig)"
    echo "$pass $fail" >"$T/sub" )
  read -r pass fail <"$T/sub"
  dpkg-divert --quiet --no-rename --package qa-divert --remove /usr/bin/tac; rm -f /var/lib/dpkg/info/qa-divert.list
else echo "SKIP diversion (needs root and dpkg-divert)"; fi
echo "pkg-owner: $pass passed, $fail failed"; (( fail == 0 ))
