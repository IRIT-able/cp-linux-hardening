#!/usr/bin/env bash
# freebsd/100-persistence.sh on a stand-in FreeBSD (the stand-ins of tests/sh/test-bsd-prog-write.sh): ENV= in the setenv of a
# login.conf class names a file sh reads in every shell - a sign-in hook. One from no package, a missing one and a loader
# variable go, cap_mkdb follows; the other variables, a file in the account's own home (~/) and a packaged file stay.
# HOOK_FIX="no" only reports. Runs as root in a container. It proves the logic, not FreeBSD.
if (( EUID != 0 )); then echo "bsd-login-env: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "bsd-login-env: only in a container"; exit 0; fi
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

: >"$W/pkgfiles"; mkdir -p /etc/rc.d /usr/local/etc/rc.d /usr/local/share/qa /usr/local/share/shop
printf 'echo hi\n' >/usr/local/share/qa/.rc; printf 'echo shop\n' >/usr/local/share/shop/shrc; echo /usr/local/share/shop/shrc >>"$W/pkgfiles"
[[ -f /etc/login.conf ]] && cp -a /etc/login.conf "$W/login.orig"
sh_ cap_mkdb "echo \"cap_mkdb \$*\" >>$W/calls"; cp "$F/cap_mkdb" /sbin/cap_mkdb
plant() { cat >/etc/login.conf <<'C'
default:\
	:passwd_format=sha512:\
	:setenv=BLOCKSIZE=K,ENV=/usr/local/share/qa/.rc,LD_PRELOAD=/usr/local/lib/libqa.so:\
	:umask=022:
staff:\
	:setenv=BASH_ENV=/nonexistent/qa:\
	:tc=default:
shop:\
	:setenv=ENV=/usr/local/share/shop/shrc:\
	:tc=default:
russian|Russian Users Accounts:\
	:setenv=ENV=~/.shrc,LANG=ru_RU.UTF-8:\
	:tc=default:
C
}
run() { (cd "$W/r/freebsd" && CP_TS=$RANDOM$RANDOM PKG_WAIT=0 CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 100 bash ./100-persistence.sh "$1" </dev/null) >"$W/$2" 2>&1; }
cp "$C" "$C.0"
plant; echo 'HOOK_FIX="no"' >>"$C"; run --apply o0
eq "HOOK_FIX=no: reported, nothing changes" "1 0" "$(grep -c 'login.conf sets start-up or loader variables' "$W/o0") $(grep -c 'BLOCKSIZE=K,ENV=/usr/local/share/qa/.rc' /etc/login.conf | sed 's/1/0/')"
cp "$C.0" "$C"; run --audit a1
eq "audit names it" 1 "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'login.conf: take')"
eq "audit changes nothing" 1 "$(grep -c 'ENV=/usr/local/share/qa/.rc' /etc/login.conf)"
: >"$W/calls"; run --apply o1
eq "the hook and the loader variable go, BLOCKSIZE stays" "	:setenv=BLOCKSIZE=K:\\" "$(grep BLOCKSIZE /etc/login.conf)"
eq "a missing file goes with its setenv" 0 "$(grep -c 'BASH_ENV' /etc/login.conf)"
eq "a packaged file and the account's own stay" "1 1" "$(grep -c 'ENV=/usr/local/share/shop/shrc' /etc/login.conf) $(grep -c 'setenv=ENV=~/.shrc,LANG=ru_RU.UTF-8' /etc/login.conf)"
eq "cap_mkdb ran" 1 "$(grep -c 'cap_mkdb /etc/login.conf' "$W/calls")"
eq "the classes are all there" 4 "$(grep -cE '^[a-z]' /etc/login.conf)"
s=$(cat /etc/login.conf); run --apply o2; eq "a second run changes nothing" "$s" "$(cat /etc/login.conf)"
rm -rf /usr/local/share/qa /usr/local/share/shop /sbin/cap_mkdb; if [[ -f $W/login.orig ]]; then cp -a "$W/login.orig" /etc/login.conf; else rm -f /etc/login.conf; fi; rm -rf "$W"
echo "bsd-login-env: $pass passed, $fail failed"; (( fail == 0 ))
