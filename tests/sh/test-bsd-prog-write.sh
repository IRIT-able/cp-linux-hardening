#!/usr/bin/env bash
# freebsd/100-persistence.sh on a stand-in FreeBSD (tests/sh/test-bsd-persistence.sh has the same stand-ins): a program that
# root runs from /etc/crontab, cron.d or root's own table and that group or others may write loses group and other write; a
# job of another account and a data file the job writes stay as they are; PROG_WRITE_FIX=no only reports; a second run changes
# nothing. Runs as root in a container. It proves the logic, not FreeBSD.
if (( EUID != 0 )); then echo "bsd-prog-write: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-prog-write: only in a container"; exit 0; fi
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

: >"$W/pkgfiles"; mkdir -p /etc/cron.d /var/cron/tabs /etc/rc.d /usr/local/etc/rc.d /usr/local/shop/bin /usr/local/shop/data /opt/shop
printf '#!/bin/sh\necho nightly\n' >/usr/local/shop/bin/nightly; chmod 777 /usr/local/shop/bin/nightly
printf '#!/bin/sh\necho mine\n' >/usr/local/shop/bin/anna-job; chmod 777 /usr/local/shop/bin/anna-job
printf '#!/bin/sh\necho tidy\n' >/opt/shop/tidy; chmod 775 /opt/shop/tidy
printf 'x\n' >/usr/local/shop/data/out.log; chmod 666 /usr/local/shop/data/out.log
printf 'SHELL=/bin/sh\n15\t2\t*\t*\t*\troot\t/usr/local/shop/bin/nightly >>/usr/local/shop/data/out.log 2>&1\n' >/etc/crontab
printf '@daily anna /usr/local/shop/bin/anna-job\n' >/etc/cron.d/shop
printf '0 5 * * * sh /opt/shop/tidy\n' >/var/cron/tabs/root
modes() { /usr/bin/stat -c %a /usr/local/shop/bin/nightly /opt/shop/tidy /usr/local/shop/bin/anna-job /usr/local/shop/data/out.log | paste -sd' '; }
run() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM PKG_WAIT=0 CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 100 bash ./100-persistence.sh "$1" </dev/null) >"$W/$2" 2>&1; }
echo 'HOOK_FIX="no"' >>"$C"; cp "$C" "$C.0"; echo 'PROG_WRITE_FIX="no"' >>"$C"; run --apply o0
eq "with the option off nothing changes" "777 775 777 666" "$(modes)"
eq "with the option off both are reported" 2 "$(grep -c 'which group or others may change' "$W/o0")"
cp "$C.0" "$C"; run --audit a0
eq "audit changes nothing" "777 775 777 666" "$(modes)"
eq "audit names both" 2 "$(grep 'WOULD CHANGE' "$W/a0" | grep -c 'root runs it from a cron job')"
run --apply o1
eq "root's programs lose group and other write; anna's job and the data file stay" "755 755 777 666" "$(modes)"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/o1")"
run --apply o2; eq "the second run changes nothing" 0 "$(grep -c 'CHANGED.*chmod go-w' "$W/o2")"
rm -rf "$W" /usr/local/shop /opt/shop /etc/cron.d/shop /var/cron/tabs/root; : >/etc/crontab
echo "bsd-prog-write: $pass passed, $fail failed"; (( fail == 0 ))
