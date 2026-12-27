#!/usr/bin/env bash
# 10-users.sh and freebsd/10-users.sh, sudoers: an include line (@include, @includedir, #include, #includedir) that makes sudo
# read rules from outside sudoers.d is commented out once the rules it brought in are dealt with; the stock include of
# sudoers.d and a file in sudoers.d stay, and so does one an authorized admin needs for full sudo (a warning at the end); visudo -c takes the result; SUDOERS_INCLUDE_FIX=no only reports it; a second run
# changes nothing. Runs as root in a container with sudo installed; the FreeBSD module runs with stand-ins.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) && command -v visudo >/dev/null || { echo "sudoers-include: needs root and sudo (container), skipped"; exit 0; }
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "sudoers-include: only in a container"; exit 0; }
for u in qalead alice qabob; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
echo 'qalead:Str0ng-Harbor-41!' | chpasswd
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
conf='FORENSICS_DONE="yes"\nCURRENT_USER="qalead"\nAUTHORIZED_ADMINS=(qalead qabob)\nAUTHORIZED_USERS=(alice)\n'
cfg() { { cat "$REPO/config.conf.example"; printf "$conf"; printf '%s\n' "$@"; } >"$W/config.conf"; { cat "$REPO/freebsd/config.conf.example"; printf "$conf"; printf '%s\n' "$@"; } >"$W/freebsd/config.conf"; }
cp -p /etc/sudoers "$W/sudoers.orig"
check() { # name main-file sudoers.d other-dir command...
  local n=$1 s=$2 d=$3 o=$4; shift 4
  rm -f "$W"/st*/cp-warn-*
  mkdir -p "$d" "$o/rules.d"
  printf 'alice ALL=(ALL) NOPASSWD: ALL\n' >"$o/extra"; printf 'alice ALL=(ALL) ALL\n' >"$o/rules.d/one"; printf 'Defaults insults\n' >"$d/10-own"
  printf 'qabob ALL=(ALL:ALL) ALL\n' >"$o/admins"   # an authorized admin whose rights come only through an outside file
  chmod 440 "$o/extra" "$o/rules.d/one" "$d/10-own" "$o/admins"
  printf 'root ALL=(ALL:ALL) ALL\nqalead ALL=(ALL:ALL) ALL\n@include %s\n#includedir %s/rules.d/\n@includedir %s\n#include %s/10-own\n@include %s/admins\n' "$o/extra" "$o" "$d" "$d" "$o" >"$s"
  chmod 440 "$s"
  cfg 'SUDOERS_INCLUDE_FIX="no"'; cp -p "$s" "$W/before"
  "$@" --apply >"$W/out0" 2>&1
  eq "$n: with the option off the include lines stay" "3|3" "$(grep -cE '^[@#]include(dir)? '"$o" "$s")|$(grep -c "reads rules from outside" "$W/out0")"
  cfg; cp -p "$s" "$W/before"
  "$@" --audit >"$W/audit" 2>&1; eq "$n: audit changes nothing" "" "$(diff "$W/before" "$s")"
  eq "$n: audit names the three outside includes" 3 "$(grep 'WOULD CHANGE' "$W/audit" | grep -c 'include of rules from outside')"
  "$@" --apply >"$W/out" 2>&1
  # Linux: 10-users.sh gives the admin full rights through the sudo group, so that include goes too. FreeBSD here: only the
  # outside file gives them, so it stays, with a warning at the end (KEEPADM=1)
  local w=""; [[ ${KEEPADM:-0} == 1 ]] && w="@include $o/admins"
  eq "$n: the includes of outside files are commented out, unless an admin needs one" "$w" "$(grep -E '^[@#]include(dir)? '"$o" "$s")"
  eq "$n: the admin keeps full sudo, and a kept include is a warning at the end" "1 ${KEEPADM:-0}" "$("${SUDOQ:-sudo}" -n -l -U qabob 2>/dev/null | grep -c '(ALL : ALL) ALL' | sed 's/^[1-9].*/1/') $(cat "$W"/st*/cp-warn-* 2>/dev/null | grep -c 'admins" stays: qabob would lose full sudo rights')"
  eq "$n: the include of sudoers.d and of a file in it stay" 2 "$(grep -cE '^(@includedir '"$d"'|#include '"$d"'/10-own)$' "$s")"
  eq "$n: no step failed but a kept admin include" "${KEEPADM:-0}" "$(grep -c 'FAILED' "$W/out")"
  eq "$n: visudo accepts the file" 0 "$(visudo -cqf "$s" >/dev/null 2>&1; echo $?)"
  cp -p "$s" "$W/before"; "$@" --apply >"$W/out2" 2>&1; eq "$n: the second run changes nothing" "" "$(diff "$W/before" "$s")"
  rm -rf "$o"
}
linux() { (cd "$W" && CP_STATE_DIR=$W/st CP_ASSUME_YES=1 bash ./10-users.sh "$1" </dev/null); }
check Linux /etc/sudoers /etc/sudoers.d /usr/local/share/shop linux
eq "Linux: alice has no sudo rights left" 0 "$(sudo -l -U alice 2>/dev/null | grep -c 'ALL')"
eq "Linux: qalead keeps them" 1 "$(sudo -l -U qalead 2>/dev/null | grep -c '(ALL : ALL) ALL' | sed 's/^[1-9].*/1/')"
cp -p "$W/sudoers.orig" /etc/sudoers; rm -f /etc/sudoers.d/10-own

F=$W/fake; mkdir -p "$F" /usr/local/etc/sudoers.d
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"$F/$1"; chmod 755 "$F/$1"; }
sh_ uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
# sudo -l -U USER on the FreeBSD files: full rights when an active line of them, or of a file they include, gives USER ALL
sh_ sudo 'u=""; while (( $# )); do [[ $1 == -U ]] && { u=$2; shift; }; shift; done; f=/usr/local/etc/sudoers; { cat "$f"; grep -E "^@include[[:space:]]" "$f" | awk "{print \$2}" | xargs -r cat; } 2>/dev/null | grep -qE "^$u[[:space:]]+ALL=\(ALL(:ALL)?\)[[:space:]]+ALL" && printf "User %s may run:\n    (ALL : ALL) ALL\n" "$u"; exit 0'
sh_ freebsd-version 'echo 15.0-RELEASE'; sh_ pkg 'exit 0'; sh_ service 'exit 1'; sh_ sysrc 'exit 1'
sh_ pw 'case $1 in usershow|user) shift; [[ $1 == show ]] && shift; [[ $1 == -n ]] && shift; getent passwd "$1" ;; groupshow) getent group "$2" ;; *) exit 0 ;; esac'
sh_ stat 'case $1 in -f|-Lf) f=$2; shift 2 ;; *) exec /usr/bin/stat "$@" ;; esac; [[ -e $1 ]] || exit 1; f=${f//%Lp/$(/usr/bin/stat -c %a "$1")}; f=${f//%Su/$(/usr/bin/stat -c %U "$1")}; f=${f//%Sg/$(/usr/bin/stat -c %G "$1")}; echo "$f"'
saved=$(mktemp -d); for c in uname freebsd-version pkg service sysrc pw stat sudo; do [[ -e /sbin/$c ]] && cp -a /sbin/$c "$saved/"; cp "$F/$c" /sbin/; done   # the library puts /sbin first in PATH
bsd() { (cd "$W/freebsd" && CP_STATE_DIR=$W/stb CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 bash ./10-users.sh "$1" </dev/null); }
SUDOQ=/sbin/sudo KEEPADM=1 check FreeBSD /usr/local/etc/sudoers /usr/local/etc/sudoers.d /opt/shop bsd
rm -rf /usr/local/etc/sudoers /usr/local/etc/sudoers.d; for c in uname freebsd-version pkg service sysrc pw stat sudo; do rm -f /sbin/$c; [[ -e $saved/$c ]] && cp -a "$saved/$c" /sbin/; done; rm -rf "$saved"

export CP_STATE_DIR=$W/st2
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null; set +eu
printf '@include ../shop/x\n@includedir /etc/sudoers.d/../../tmp/y\n@includedir /etc/sudoers.d/\n@include "/etc/sudoers.d/a b"\n' >"$W/t"
mkdir -p "$W/etc"; cp "$W/t" "$W/etc/sudoers"
eq "a relative path and a .. that leaves sudoers.d are outside" $'@include ../shop/x\n@includedir /etc/sudoers.d/../../tmp/y' "$(sudo_includes_outside "$W/etc/sudoers" /etc/sudoers.d)"
rm -rf "$W"; userdel -r alice 2>/dev/null; userdel -r qalead 2>/dev/null; userdel -r qabob 2>/dev/null
echo "sudoers-include: $pass passed, $fail failed"; (( fail == 0 ))
