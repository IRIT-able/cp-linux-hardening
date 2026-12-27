#!/usr/bin/env bash
# freebsd/100-persistence.sh on a stand-in FreeBSD (the stand-ins of tests/sh/test-bsd-prog-write.sh): local_periodic names a
# second folder beside the stock one: its scripts are judged like the others (one from no package that runs a program from
# no package goes), and the folder leaves the list when no package uses it. A folder with packaged files stays in the list.
# CRON_FIX="no" only reports. Runs as root in a container. It proves the logic, not FreeBSD.
if (( EUID != 0 )); then echo "bsd-periodic-extra: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-periodic-extra: only in a container"; exit 0; fi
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

: >"$W/pkgfiles"; mkdir -p /etc/rc.d /usr/local/etc/rc.d /etc/defaults /usr/local/etc/periodic/daily /var/db/qa/periodic/daily
for f in /etc/defaults/periodic.conf /etc/periodic.conf; do [[ -f $f ]] && cp -a $f "$W/${f##*/}.orig"; done
printf 'local_periodic="${_localbase}/etc/periodic"\n' >/etc/defaults/periodic.conf
printf '#!/bin/sh\necho x\n' >/var/db/qa/beacon; chmod 755 /var/db/qa/beacon
plant() { printf 'daily_output="root"\nlocal_periodic="/usr/local/etc/periodic /var/db/qa/periodic"\n' >/etc/periodic.conf
  printf '#!/bin/sh\n/var/db/qa/beacon\n' >/var/db/qa/periodic/daily/500.qa; chmod 755 /var/db/qa/periodic/daily/500.qa; }
run() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM PKG_WAIT=0 CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 100 bash ./100-persistence.sh "$1" </dev/null) >"$W/$2" 2>&1; }
lp() { grep -c '^local_periodic=' /etc/periodic.conf; }
cp "$C" "$C.0"
plant; echo 'CRON_FIX="no"' >>"$C"; run --apply o0
eq "CRON_FIX=no: reported, nothing changes" "1 1 1" "$(grep -c 'local_periodic=' "$W/o0" | sed 's/[1-9][0-9]*/1/') $(lp) $(ls /var/db/qa/periodic/daily | wc -l)"
cp "$C.0" "$C"; run --audit a1
eq "audit names both" "1 1" "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'local_periodic back to the stock') $(grep 'WOULD CHANGE' "$W/a1" | grep -c 'delete periodic script /var/db/qa/periodic/daily/500.qa')"
run --apply o1
eq "the folder leaves the list, the other setting stays" "0 1" "$(lp) $(grep -c '^daily_output="root"' /etc/periodic.conf)"
eq "its script from no package goes" 0 "$(ls /var/db/qa/periodic/daily | wc -l)"
eq "no step failed" 0 "$(grep -c FAILED "$W/o1")"
plant; echo /var/db/qa/periodic/daily/500.qa >>"$W/pkgfiles"; run --apply o2
eq "a folder with a package's files stays in the list" "1 1" "$(lp) $(grep -c 'holds files of a package' "$W/o2")"
: >"$W/pkgfiles"; plant; echo 'HOOK_KEEP=("/var/db/qa/periodic")' >>"$C"; run --apply o3
eq "a folder the README names stays in the list" "1 1" "$(lp) $(grep -c 'holds files of a package or is named by the README' "$W/o3")"
rm -rf /var/db/qa /usr/local/etc/periodic; rm -f /etc/defaults/periodic.conf /etc/periodic.conf
for f in /etc/defaults/periodic.conf /etc/periodic.conf; do [[ -f $W/${f##*/}.orig ]] && cp -a "$W/${f##*/}.orig" $f; done; rm -rf "$W"
echo "bsd-periodic-extra: $pass passed, $fail failed"; (( fail == 0 ))
