#!/usr/bin/env bash
# 10-users.sh: rights through a second group with sudo's group ID, sudo as the primary group, a group administrator in
# gshadow; service accounts that their package puts into adm stay there. Root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "admin-groups: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for u in qaboss qaann qabob qacal qadee; do useradd -m -s /bin/bash $u; echo "$u:Str0ng-Harbor-41!" | chpasswd; done; usermod -aG sudo qaboss
gid=$(getent group sudo | cut -d: -f3); echo "qahelpers:x:$gid:qabob" >>/etc/group; echo 'qahelpers:!::qabob' >>/etc/gshadow
usermod -g sudo qacal; usermod -g adm qadee; gpasswd -A qadee,qaann sudo; gpasswd -A qadee,root shadow
useradd -r -s /usr/sbin/nologin qareq; useradd -r -s /usr/sbin/nologin qa.pkg; useradd -r -s /usr/sbin/nologin qaodd
for u in qareq qa.pkg qaodd qabob; do usermod -aG adm $u; done
printf '#!/bin/sh\nadduser --system qa.pkg\nusermod -a -G adm qa.pkg\n' >/var/lib/dpkg/info/qa-pkg.postinst
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
AUTHORIZED_ADMINS=(qaboss qaann); AUTHORIZED_USERS=(qabob qacal qadee); CURRENT_USER="qaboss"
FORENSICS_DONE="yes"; REQUIRED_SERVICES=(qareq); GROUP_ADD=(); SET_PASSWORDS=(); NEW_USERS=(); GROUPS_CREATE=()
C
export CP_STATE_DIR="$W/state"; mkdir "$CP_STATE_DIR"
run() { (cd "$W" && CP_TS=$1 SUDO_USER=qaboss CP_ASSUME_YES=1 bash ./10-users.sh --apply >"$W/$1" 2>&1 </dev/null); }
run r1
root() { if sudo -n -l -U "$1" 2>/dev/null | grep -qE '\) ALL'; then echo root; else echo none; fi; }
in_adm() { id -nG "$1" | tr ' ' '\n' | grep -cx adm; }
if command -v sudo >/dev/null; then
  eq "sudo through a second group with its ID" none "$(root qabob)"; eq "sudo as primary group" none "$(root qacal)"; eq "administrators keep sudo" "root root" "$(root qaboss) $(root qaann)"
fi
eq "the second group is reported" 1 "$(grep -c 'REPORT.*qahelpers has the same group ID' "$W/r1")"
eq "the user's own group is primary again" qacal "$(id -gn qacal)"; eq "adm as primary group" "qadee 0" "$(id -gn qadee) $(in_adm qadee)"
eq "group administrators: only an authorized one and root stay" "qaann|root" "$(awk -F: '$1=="sudo"{print $3}' /etc/gshadow)|$(awk -F: '$1=="shadow"{print $3}' /etc/gshadow)"
eq "adm: a user is out, service accounts stay" "0 1 1 1" "$(in_adm qabob) $(in_adm qareq) $(in_adm qa.pkg) $(in_adm qaodd)"
eq "adm: only the account nobody explains is reported" "qaodd" "$(sed -n 's/.*privileged group adm: \([^(]*\) (.*/\1/p' "$W/r1")"
eq "no failed step" "" "$(grep ERROR "$W/r1")"
run r2; eq "second run changes nothing" "" "$(grep -E 'CHANGED|ERROR' "$W/r2")"
(( fail )) && grep -hE 'CHANGED|ERROR|REPORT' "$W/r1" | head -40
echo "admin-groups: $pass passed, $fail failed"; (( fail == 0 ))
