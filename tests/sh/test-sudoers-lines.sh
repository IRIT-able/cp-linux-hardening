#!/usr/bin/env bash
# 10-users.sh and freebsd/10-users.sh, sudoers: a line that is edited does not change the ones below it, so each of them
# is still found and handled in the same run; what the log calls CHANGED is in the file; a second run changes nothing.
# sudoers_line_edit (lib/common.sh) fails when the line is not there. Runs as root in a container with sudo installed;
# the FreeBSD module runs with stand-ins for FreeBSD's stat, pw and uname.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) && command -v visudo >/dev/null || { echo "sudoers-lines: needs root and sudo (container), skipped"; exit 0; }
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "sudoers-lines: only in a container"; exit 0; }
for u in qalead qaguest; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
echo 'qalead:Str0ng-Harbor-41!' | chpasswd   # with a locked password the student's NOPASSWD stays (test-sudoers-rules.sh)
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
conf='FORENSICS_DONE="yes"\nCURRENT_USER="qalead"\nAUTHORIZED_ADMINS=(qalead)\nAUTHORIZED_USERS=(qaguest)\n'
{ cat "$REPO/config.conf.example"; printf "$conf"; } >"$W/config.conf"; { cat "$REPO/freebsd/config.conf.example"; printf "$conf"; } >"$W/freebsd/config.conf"
rules() { printf '%s\n' 'qalead ALL=(ALL) NOPASSWD: ALL' 'qaguest ALL=(ALL) NOPASSWD: ALL' 'qaguest ALL=(root) NOPASSWD: /usr/bin/printf a\,b' \
  'Defaults timestamp_timeout=-1' 'Defaults visiblepw, passwd_tries=2' 'Defaults visiblepw, env_keep += "LD_PRELOAD"' 'Defaults visiblepw, mailerpath=/opt/qa/none, insults'; }
want=$(printf '%s\n' 'qalead ALL=(ALL) ALL' 'Defaults passwd_tries=2' 'Defaults insults')
check() { # name file command...: two runs and what is in the file afterwards
  local n=$1 f=$2; shift 2; chmod 440 "$f"; cp -p "$f" "$W/before"
  "$@" --audit >"$W/audit" 2>&1; eq "$n: audit changes nothing" "" "$(diff "$W/before" "$f")"
  "$@" --apply >"$W/out" 2>&1
  eq "$n: every line is handled in one run" "$want" "$(grep -Ev '^(#|$)' "$f")"
  eq "$n: no line failed" 0 "$(grep -c 'FAILED' "$W/out")"
  eq "$n: visudo accepts the file" 0 "$(visudo -cqf "$f" >/dev/null 2>&1; echo $?)"
  cp -p "$f" "$W/before"; "$@" --apply >"$W/out2" 2>&1; eq "$n: the second run changes nothing" "|0" "$(diff "$W/before" "$f")|$(grep 'CHANGED' "$W/out2" | grep -c 'sudoers')"
}
linux() { (cd "$W" && CP_STATE_DIR=$W/st CP_ASSUME_YES=1 bash ./10-users.sh "$1" </dev/null); }
rules >/etc/sudoers.d/40-qa; check Linux /etc/sudoers.d/40-qa linux
eq "Linux: the account that is no administrator has no sudo rights left" 0 "$(sudo -l -U qaguest 2>/dev/null | grep -c '(ALL) ALL')"; rm -f /etc/sudoers.d/40-qa

F=$W/fake; mkdir -p "$F" /usr/local/etc/sudoers.d
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"$F/$1"; chmod 755 "$F/$1"; }
sh_ uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
sh_ freebsd-version 'echo 15.0-RELEASE'; sh_ pkg 'exit 0'; sh_ service 'exit 1'; sh_ sysrc 'exit 1'
sh_ pw 'case $1 in usershow|user) shift; [[ $1 == show ]] && shift; [[ $1 == -n ]] && shift; getent passwd "$1" ;; groupshow) getent group "$2" ;; *) exit 0 ;; esac'
sh_ stat 'case $1 in -f|-Lf) f=$2; shift 2 ;; *) exec /usr/bin/stat "$@" ;; esac; [[ -e $1 ]] || exit 1; f=${f//%Lp/$(/usr/bin/stat -c %a "$1")}; f=${f//%Su/$(/usr/bin/stat -c %U "$1")}; f=${f//%Sg/$(/usr/bin/stat -c %G "$1")}; echo "$f"'
saved=$(mktemp -d); for c in uname freebsd-version pkg service sysrc pw stat; do [[ -e /sbin/$c ]] && cp -a /sbin/$c "$saved/"; cp "$F/$c" /sbin/; done   # the library puts /sbin first in PATH
bsd() { (cd "$W/freebsd" && CP_STATE_DIR=$W/stb CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 bash ./10-users.sh "$1" </dev/null); }
printf 'root ALL=(ALL:ALL) ALL\n' >/usr/local/etc/sudoers; rules >/usr/local/etc/sudoers.d/qa; check FreeBSD /usr/local/etc/sudoers.d/qa bsd
rm -f /usr/local/etc/sudoers /usr/local/etc/sudoers.d/qa; for c in uname freebsd-version pkg service sysrc pw stat; do rm -f /sbin/$c; [[ -e $saved/$c ]] && cp -a "$saved/$c" /sbin/; done; rm -rf "$saved"

export CP_STATE_DIR=$W/st2
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null; set +eu; CP_BACKUP=$W/b
printf 'Defaults insults\n' >"$W/s"; cp "$W/s" "$W/s0"
eq "a line that is not there: refused, the file stays" "1|" "$(sudoers_line_edit "$W/s" 'Defaults rootpw' sudoers_off_stream >/dev/null 2>&1; echo $?)|$(diff "$W/s" "$W/s0")"
rm -rf "$W"; userdel -r qaguest 2>/dev/null; userdel -r qalead 2>/dev/null
echo "sudoers-lines: $pass passed, $fail failed"; (( fail == 0 ))
