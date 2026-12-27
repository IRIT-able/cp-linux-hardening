#!/usr/bin/env bash
# freebsd/100-persistence.sh on a stand-in FreeBSD (the stand-ins of tests/sh/test-bsd-prog-write.sh): /etc/ssh/sshrc runs at every
# SSH sign-in; one from no package is moved away, a copy kept; a packaged one stays. HOOK_FIX="no" only reports.
# Runs as root in a container. It proves the logic, not FreeBSD.
if (( EUID != 0 )); then echo "bsd-sshrc: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-sshrc: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/r"; F=$W/fake; mkdir -p "$F" "$W/svc" "$W/start"
for u in anna deploy; do useradd -m -s /bin/bash $u 2>/dev/null; done
useradd -M -d /var/db/svcx -s /bin/sh svcx 2>/dev/null; getent group wheel >/dev/null || groupadd wheel; usermod -aG wheel anna; usermod -aG wheel root
C=$W/r/freebsd/config.conf
grep -v '^CURRENT_USER=\|^FORENSICS_DONE=' "$REPO/freebsd/config.conf.example" >"$C"
printf 'CURRENT_USER="anna"\nFORENSICS_DONE="yes"\nREQUIRED_SERVICES=(sshd portal radicale)\nAUTHORIZED_ADMINS=(anna)\nAUTHORIZED_USERS=(deploy)\nSSH_KEYS_KEEP=(deploy)\n' >>"$C"

# ---------- the stand-in commands ----------
sh_() { printf '#!/bin/bash\n%s\n' "$2" >"$F/$1"; chmod 755 "$F/$1"; }
sh_ uname 'case ${1:-} in -r) echo 15.0-RELEASE ;; -m) echo amd64 ;; *) echo FreeBSD ;; esac'
sh_ freebsd-version 'echo 15.0-RELEASE'
sh_ stat 'case $1 in -f) f=$2; shift 2 ;; *) exit 1 ;; esac
[[ -e $1 || -L $1 ]] || exit 1
f=${f//%Lp/$(/usr/bin/stat -c %a "$1")}; f=${f//%Su/$(/usr/bin/stat -c %U "$1")}; f=${f//%Sf/-}; f=${f//%Sp/$(/usr/bin/stat -c %A "$1")}; f=${f//%m/$(/usr/bin/stat -c %Y "$1")}; echo "$f"'
sh_ sysrc 'f=/etc/rc.conf; n=0; while [[ $1 == -* ]]; do case $1 in -f) f=$2; shift ;; esac; shift; done
if [[ $1 == *=* ]]; then k=${1%%=*}; grep -v "^$k=" "$f" >"$f.t"; echo "$k=\"${1#*=}\"" >>"$f.t"; cat "$f.t" >"$f"; rm -f "$f.t"; else sed -n "s/^$1=\"\(.*\)\"/\1/p" "$f"; fi'
sh_ service "S=$W/svc"'; [[ $1 == -* ]] && exit 0; [[ $1 == ldconfig ]] && exit 0; case $2 in onestatus) [[ -e $S/$1 ]] && echo "$1 is running as pid $(cat "$S/$1")." ;; esac'
sh_ pkg "[[ -e $W/locked ]] && { echo 'pkg: Cannot get a read lock on a database' >&2; exit 1; }"'
case $1 in query) [[ $3 == %Fp ]] && cat '"$W/pkgfiles"' ;; info) exit 1 ;; esac; exit 0'
sh_ crontab '[[ $1 == -u && $3 == - ]] && cat >"/var/cron/tabs/$2"'
sh_ sockstat 'cat '"$W/sock"' 2>/dev/null'
sh_ procstat 'echo "$2 x $(readlink /proc/$2/exe)"'
sh_ newaliases 'exit 0'
for c in kldstat kldunload chflags cap_mkdb jls sshd; do sh_ $c 'exit 0'; done
# The library puts /sbin first in PATH. Only names /sbin does not have yet are copied, and they go again at the end,
# so a later suite in the same container does not meet a stand-in stat, uname or pkg.
SB=(); for x in "$F"/*; do [[ -e /sbin/${x##*/} ]] || { cp "$x" /sbin/; SB+=("/sbin/${x##*/}"); }; done
trap 'rm -f "${SB[@]}"' EXIT

: >"$W/pkgfiles"; mkdir -p /etc/rc.d /usr/local/etc/rc.d /etc/ssh /usr/local/etc/ssh
[[ -f /etc/ssh/sshrc ]] && cp -a /etc/ssh/sshrc "$W/sshrc.orig"
printf '/var/db/qa/beacon &\n' >/etc/ssh/sshrc
printf 'xauth add "$DISPLAY"\n' >/usr/local/etc/ssh/sshrc; echo /usr/local/etc/ssh/sshrc >>"$W/pkgfiles"
run() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM PKG_WAIT=0 CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 100 bash ./100-persistence.sh "$1" </dev/null) >"$W/$2" 2>&1; }
cp "$C" "$C.0"; echo 'HOOK_FIX="no"' >>"$C"; run --apply o0
eq "HOOK_FIX=no: reported, nothing changes" "1 1" "$(grep -c '/etc/ssh/sshrc (from no package) runs at every SSH sign-in' "$W/o0") $(ls /etc/ssh/sshrc | wc -l)"
cp "$C.0" "$C"; run --audit a1
eq "audit names it and changes nothing" "1 1" "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'remove /etc/ssh/sshrc') $(ls /etc/ssh/sshrc | wc -l)"
run --apply o1
eq "the one from no package goes, the packaged one stays" "0 1" "$(ls /etc/ssh/sshrc 2>/dev/null | wc -l) $(ls /usr/local/etc/ssh/sshrc | wc -l)"
eq "a copy is kept" 1 "$(find /root/cp-backup -path '*/etc/ssh/sshrc' ! -path '*/usr/local/*' 2>/dev/null | head -1 | grep -c .)"
# one the README names stays and is named
printf '/var/db/qa/beacon &\n' >/etc/ssh/sshrc
cp "$C.0" "$C"; echo 'HOOK_KEEP=("/etc/ssh/sshrc")' >>"$C"; run --apply o2
eq "HOOK_KEEP: it stays and is reported" "1 1" "$(ls /etc/ssh/sshrc | wc -l) $(grep -c '/etc/ssh/sshrc stays: the README names it' "$W/o2")"
rm -f /usr/local/etc/ssh/sshrc /etc/ssh/sshrc; [[ -f $W/sshrc.orig ]] && cp -a "$W/sshrc.orig" /etc/ssh/sshrc; rm -rf "$W"
echo "bsd-sshrc: $pass passed, $fail failed"; (( fail == 0 ))
