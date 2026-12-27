#!/usr/bin/env bash
# freebsd/100-persistence.sh on a stand-in FreeBSD (the stand-ins of tests/sh/test-bsd-prog-write.sh): when a cron.d line is taken
# out, the program it ran goes too (from no package), and what that one starts: two levels. A program HOOK_KEEP names, one
# another setting file or a wrapper script that stays names, a file it only writes and the third level stay. CHAIN_FIX="no" takes out the line alone.
if (( EUID != 0 )); then echo "bsd-hook-chain: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-hook-chain: only in a container"; exit 0; fi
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

: >"$W/pkgfiles"; mkdir -p /etc/rc.d /usr/local/etc/rc.d /etc/cron.d
plant() {
  mkdir -p /var/db/qa /usr/local/shop/bin
  printf '#!/bin/sh\n/var/db/qa/stage2 >/var/db/qa/out.log\n/var/db/qa/shared\n/usr/local/shop/bin/report\n/var/db/qa/wrapped\n' >/var/db/qa/stage1
  # a wrapper script that stays runs this one as well
  printf '#!/bin/sh\necho w\n' >/var/db/qa/wrapped; chmod 755 /var/db/qa/wrapped
  mkdir -p /usr/local/bin; printf '#!/bin/sh\n/var/db/qa/wrapped\n' >/usr/local/bin/qa-wrap; chmod 755 /usr/local/bin/qa-wrap
  printf '#!/bin/sh\n/var/db/qa/stage3\n' >/var/db/qa/stage2
  printf '#!/bin/sh\necho 3\n' >/var/db/qa/stage3; printf '#!/bin/sh\necho s\n' >/var/db/qa/shared; printf '#!/bin/sh\necho r\n' >/usr/local/shop/bin/report
  chmod 755 /var/db/qa/stage1 /var/db/qa/stage2 /var/db/qa/stage3 /var/db/qa/shared /usr/local/shop/bin/report; echo x >/var/db/qa/out.log
  printf '*/10 * * * * root /var/db/qa/stage1\n' >/etc/cron.d/qa
  mkdir -p /usr/local/etc; printf 'helper=/var/db/qa/shared\n' >/usr/local/etc/qa-other.conf
}
run() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM PKG_WAIT=0 CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 100 bash ./100-persistence.sh "$1" </dev/null) >"$W/$2" 2>&1; }
there() { local f r=""; for f; do [[ -e $f ]] && r+="1 " || r+="0 "; done; echo "${r% }"; }
# the Debian Python files of the container are no FreeBSD package files: not this test's business
printf 'HOOK_KEEP=("/usr/local/shop/bin")\nPY_HOOK_FIX="no"\n' >>"$C"; cp "$C" "$C.0"
plant; run --audit a1
eq "audit names both levels and changes nothing" "1 1 1 1" "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'remove /var/db/qa/stage1 too') $(grep 'WOULD CHANGE' "$W/a1" | grep -c 'remove /var/db/qa/stage2 too') $(there /var/db/qa/stage1 /var/db/qa/stage2)"
run --apply o1
eq "the cron line goes" 0 "$(grep -c '^[^#].*stage1' /etc/cron.d/qa 2>/dev/null || true)"
eq "the program it ran and the one that starts go" "0 0" "$(there /var/db/qa/stage1 /var/db/qa/stage2)"
eq "the third level, the data file, the shared and the kept program stay" "1 1 1 1" "$(there /var/db/qa/stage3 /var/db/qa/out.log /var/db/qa/shared /usr/local/shop/bin/report)"
eq "the shared one is named with the file that names it" 1 "$(grep -c '/var/db/qa/shared, which /var/db/qa/stage1 ran, stays: /usr/local/etc/qa-other.conf' "$W/o1")"
eq "a program a kept wrapper script runs stays and is named" "1 1 1" "$(there /var/db/qa/wrapped /usr/local/bin/qa-wrap) $(grep -c '/var/db/qa/wrapped, which /var/db/qa/stage1 ran, stays: /usr/local/bin/qa-wrap' "$W/o1")"
eq "no step failed" 0 "$(grep -c FAILED "$W/o1")"
rm -rf /var/db/qa; plant; echo 'CHAIN_FIX="no"' >>"$C"; run --apply o2
eq "CHAIN_FIX=no: the line goes, the programs stay" "1 1" "$(there /var/db/qa/stage1 /var/db/qa/stage2)"
rm -rf /var/db/qa /usr/local/shop /usr/local/etc/qa-other.conf /etc/cron.d/qa /usr/local/bin/qa-wrap "$W"
echo "bsd-hook-chain: $pass passed, $fail failed"; (( fail == 0 ))
