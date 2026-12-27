#!/usr/bin/env bash
# freebsd/60-software.sh on a stand-in FreeBSD: a package on the remove list that a required service needs through another
# package is not offered: "pkg delete" would take the service along. It is reported with what it would take; a package that
# nothing required needs is still deleted. pkg is a stand-in that knows who needs whom.
if (( EUID != 0 )); then echo "bsd-software-revdep: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "bsd-software-revdep: only in a container"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; bsd_accounts "anna:$(bsd_hash plain-17):1001:1001::0:0:Anna:/home/anna:/bin/sh"
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/streamd
# installed packages, and "NAME: what needs it"
printf 'hashlib\ncodec\nstreamd\nspare\n' >"$W/installed"; printf 'hashlib codec\ncodec streamd\n' >"$W/needs"
bsd_sh pkg "W=$W"'
needers() { local q=("$@") out=() n; while (( ${#q[@]} )); do n=${q[0]}; q=("${q[@]:1}"); [[ " ${out[*]} " == *" $n "* ]] && continue; out+=("$n"); q+=($(awk -v n="$n" "\$1 == n {print \$2}" "$W/needs")); done; printf "%s\n" "${out[@]}"; }
case $1 in
  info) [[ $2 == -e ]] && grep -qx -- "$3" "$W/installed" ;;
  query) case $2 in -g) [[ $3 == %n ]] && { for x in $(cat "$W/installed"); do [[ $x == $4 ]] && echo "$x"; done; }; exit 0 ;; %c) echo "a package" ;; %o) echo "misc/$3" ;; %Fp) cat "$W/pkgfiles" ;; -a) exit 0 ;; esac ;;
  which) grep -qx -- "$3" "$W/pkgfiles" && echo testpkg-1.0 ;;
  delete) shift; dry=0; [[ $1 == -n ]] && dry=1; shift; [[ $1 == -y ]] && shift
    echo "Installed packages to be REMOVED:"; for x in $(needers "$@"); do printf "\t%s: 1.0\n" "$x"; done; echo
    (( dry )) || for x in $(needers "$@"); do grep -vx -- "$x" "$W/installed" >"$W/i"; cat "$W/i" >"$W/installed"; done ;;
esac; exit 0'
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(streamd)' 'REMOVE_PACKAGES=(hashlib spare)'
bsd_run 60-software audit; cp "$W/out" "$W/audit"
eq "audit: the library the service needs is not offered" 0 "$(grep -c 'pkg delete hashlib' "$W/audit")"
eq "audit: it is reported with what it would take" 1 "$(grep -c 'hashlib (listed in REMOVE_PACKAGES) stays: deleting it would also remove streamd' "$W/audit")"
eq "audit: the other one is still offered" 1 "$(grep -c 'pkg delete spare' "$W/audit")"
bsd_run 60-software apply
eq "apply: the service and what it needs stay, the other one goes" "hashlib codec streamd" "$(paste -sd' ' "$W/installed")"
eq "apply: no error" 0 "$(grep -cE 'ERROR|refusing' "$W/out")"
rm -rf "$W"; echo "bsd-software-revdep: $pass passed, $fail failed"; (( fail == 0 ))
