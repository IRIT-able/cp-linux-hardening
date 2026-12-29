#!/usr/bin/env bash
# tests/sh/test-trojan-restore.sh - 100-persistence.sh, programs that differ from their package: only the replaced file comes
# back, taken out of the package and checked against dpkg's md5sum; the package is not reinstalled. A program of a core
# package (libc-bin) comes back the same way, and when that cannot be done the core package is not reinstalled but named.
# A service that stops on the way is started again and named. In a throwaway container (it replaces programs).
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test replaces programs; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s: want %q got %q\n' "$1" "$2" "$3"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
id madeup >/dev/null 2>&1 || useradd -m -s /bin/bash madeup
printf 'CURRENT_USER="madeup"\nAUTHORIZED_ADMINS=(madeup)\nFORENSICS_DONE="yes"\n' >>"$W/config.conf"
apt-get -qq update >/dev/null 2>&1
apply() { CP_ASSUME_YES=1 PATH="$W/bin:$PATH" bash "$W/100-persistence.sh" --apply --config "$W/config.conf" </dev/null >"$W/out" 2>&1; }
real() { md5sum <"$1" | cut -d' ' -f1; }
want() { awk -v f="${1#/}" 'substr($0, 35) == f { print $1 }' /var/lib/dpkg/info/"$2".md5sums /var/lib/dpkg/info/"$2":*.md5sums 2>/dev/null | head -n 1; }
listed() { stat -c %Y /var/lib/dpkg/info/"$1".list 2>/dev/null || stat -c %Y /var/lib/dpkg/info/"$1":*.list; }

# 1. a program of procps: that one file comes back; the package's other files and its dpkg record are not rewritten
P=$(readlink -f /usr/bin/pmap); T=$(readlink -f /usr/bin/top); pk=$(dpkg -S "${P#/usr}" 2>/dev/null | head -n 1 | cut -d: -f1); [[ -n $pk ]] || pk=$(dpkg -S "$P" | head -n 1 | cut -d: -f1)
m0=$(stat -c %Y "$T"); l0=$(listed "$pk"); mode0=$(stat -c '%a %U:%G' "$P")
printf '#!/bin/sh\nexit 0\n' >"$P"; chmod 777 "$P"; touch -d '2001-01-01' "$P"
sleep 1; apply
eq "the replaced program is the package's again" "$(want "$P" "$pk")" "$(real "$P")"
eq "with the package's mode and owner" "$mode0" "$(stat -c '%a %U:%G' "$P")"
eq "it says the file alone came back" 1 "$(grep -c "the package's own copy put back from $pk alone" "$W/out")"
eq "the package's other programs are not rewritten" "$m0" "$(stat -c %Y "$T")"
eq "the package is not reinstalled" "$l0" "$(listed "$pk")"
eq "no reinstall line" 0 "$(grep -c "reinstall $pk" "$W/out")"

# 2. a program of libc-bin, the same way: libc is not reinstalled under the running programs
G=$(readlink -f /usr/bin/getent); cp -p "$G" "$W/getent.keep"; l0=$(listed libc-bin)
printf '#!/bin/sh\nexit 0\n' >"$G"; chmod 755 "$G"
apply
# the installed version must still be in the package sources (an image older than its updates has only a newer one);
# then the file comes back; if not, it is named in red and nothing is reinstalled
v=$(dpkg-query -W -f='${Version}' libc-bin)
if (cd "$(mktemp -d)" && apt-get download -q -o APT::Sandbox::User=root "libc-bin=$v") >/dev/null 2>&1; then
  eq "getent is libc-bin's again" "$(want "$G" libc-bin)" "$(real "$G")"
else
  echo "note: libc-bin $v is no longer in the sources here: the refusal is checked instead"
  eq "getent left, and named as not reinstalled" 1 "$(grep -c 'libc-bin is not reinstalled' "$W/out")"
  cp -p "$W/getent.keep" "$G"
fi
eq "libc-bin is not reinstalled" "$l0" "$(listed libc-bin)"

# 3. the fallback: a reinstall that would replace libc is not made but named; one of another package is made
lib() { bash -c '. "$1/lib/common.sh" >/dev/null 2>&1; set +u; CP_LOG=/dev/null; CP_CAT=TEST; '"$1" _ "$W" 2>&1; }
l0=$(listed libc-bin)
eq "libc-bin would replace libc: refused and named" "1 it would replace libc-bin under every running program" "$(lib 'deb_reinstall_safe libc-bin >/dev/null 2>&1; echo "$? $REPLY"')"
eq "and libc-bin is not reinstalled" "$l0" "$(listed libc-bin)"
printf '#!/bin/sh\nexit 0\n' >"$P"; chmod 755 "$P"
eq "procps is reinstalled" 0 "$(lib "deb_reinstall_safe $pk >/dev/null 2>&1; echo \$?")"
eq "and the program is the package's" "$(want "$P" "$pk")" "$(real "$P")"
# 4. a package that cannot be fetched (in the installed version) gives a reason and changes nothing
eq "no download, no change, a reason" "1 yes" "$(lib 'deb_file_restore nosuchpkg-xyz /usr/bin/x >/dev/null 2>&1; r=$?; [[ $REPLY == *"failed"* ]] && echo "$r yes" || echo "$r $REPLY"')"

# 5. svc_back: a service that ran before and does not now is started again and named; a listener that went away is named
out=$(bash -c '
  . "$1/lib/common.sh" >/dev/null 2>&1; set +u; CP_LOG=/dev/null; CP_CAT=TEST; CP_MODE=apply
  run=$(mktemp); printf "a.service\nb.service\n" >"$run"
  systemctl() { case $1 in list-units) sed "s/$/ loaded active running x/" "$run" ;; start) echo "$2" >>"$run" ;; is-active) grep -qx "${!#}" "$run" ;; esac; }
  ss() { cat "$run.ports" 2>/dev/null; }
  printf "tcp LISTEN 0 5 0.0.0.0:2222 0.0.0.0:*\n" >"$run.ports"
  s=$(mktemp); svc_snap "$s"; printf "a.service\n" >"$run"; : >"$run.ports"; svc_back "$s" "testpkg was put back"' _ "$W" 2>&1)
eq "the stopped service is started and named" 1 "$(grep -c 'b.service stopped while testpkg was put back; started again' <<<"$out")"
eq "the one that kept running is not" 0 "$(grep -c 'a.service stopped' <<<"$out")"
eq "the listener that went away is named" 1 "$(grep -c 'nothing listens on tcp 0.0.0.0:2222 any more' <<<"$out")"
rm -rf "$W"; echo "trojan-restore: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
