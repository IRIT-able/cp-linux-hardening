#!/usr/bin/env bash
# freebsd/90-sysctl.sh, SECURELEVEL_BOOT: the README's level goes into rc.conf (kern_securelevel_enable=YES and
# kern_securelevel) for the next boot; a higher level that is set stays; without the option nothing changes.
# Runs on Linux with the FreeBSD stand-in (root, in a container).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "freebsd-securelevel: needs root - tests/run-tests.sh runs it in a container"; exit 0; }
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh"
conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd)' "$@"; }
val() { grep -E "^$1=" /etc/rc.conf | tail -1 | cut -d= -f2 | tr -d '"'; }
setrc() { touch /etc/rc.conf; sed -i -E '/^kern_securelevel(_enable)?=/d' /etc/rc.conf; [[ -n $1 ]] && printf 'kern_securelevel_enable="%s"\nkern_securelevel="%s"\n' "$1" "$2" >>/etc/rc.conf; }
setrc NO -1; conf; bsd_run 90-sysctl apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "without the option nothing changes" "NO -1" "$(val kern_securelevel_enable) $(val kern_securelevel)"
setrc NO -1; conf 'SECURELEVEL_BOOT="1"'; bsd_run 90-sysctl apply
eq "the README's level is set for the next boot" "YES 1" "$(val kern_securelevel_enable) $(val kern_securelevel)"
eq "... and what it locks is reported" 1 "$(grep -c 'securelevel 1 from the next boot on' "$W/out")"
eq "the running level is not raised now" 0 "$(grep -cE 'sysctl (-w )?kern\.securelevel=' "$W/calls")"
setrc YES 2; conf 'SECURELEVEL_BOOT="1"'; bsd_run 90-sysctl apply
eq "a higher level stays" "YES 2" "$(val kern_securelevel_enable) $(val kern_securelevel)"
setrc NO -1; conf 'SECURELEVEL_BOOT="high"'; bsd_run 90-sysctl apply
eq "a value that is not a level is reported and left" "NO -1 1" "$(val kern_securelevel_enable) $(val kern_securelevel) $(grep -c 'is not a level from 0 to 3' "$W/out")"
setrc NO -1; conf 'SECURELEVEL_BOOT="1"'; bsd_run 90-sysctl check
eq "check mode changes nothing" "NO -1" "$(val kern_securelevel_enable) $(val kern_securelevel)"
echo "freebsd-securelevel: $pass passed, $fail failed"; (( fail == 0 ))
