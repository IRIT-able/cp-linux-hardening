#!/usr/bin/env bash
# 10-users.sh: what a deletion may take along. A home outside /home or shared with someone else, the processes of an
# account with the same UID, the accounts of services and of packages (with a UID of 1000 or more, or with a password
# on them) all stay; names in other capitals are reported; new accounts and groups with a dot or a capital are made.
# Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "user-deletion: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
has() { if id "$1" >/dev/null 2>&1; then echo yes; else echo no; fi; }
is() { if test "$1" "$2"; then echo yes; else echo no; fi; }
hash() { getent shadow "$1" | cut -d: -f2; }
P='Str0ng-Harbor-41!'
for u in qaboss qaann qabob qacal qaeve qafay; do useradd -m -s /bin/bash $u; echo "$u:$P" | chpasswd; done; usermod -aG sudo qaboss
useradd -m -s /bin/bash qagone; echo note >/home/qagone/x                                       # an ordinary one: account and home go
useradd -M -d /home/qaann -s /bin/bash qaspy; mkdir -p /srv/qaweb; touch /srv/qaweb/index.html   # homes that are not their own
useradd -M -d /srv/qaweb -s /bin/bash qaweb; useradd -M -d /home -s /bin/bash qahome; useradd -M -d / -s /bin/bash qaroot
useradd -o -u "$(id -u qaboss)" -M -s /bin/bash qazed
useradd -m -d /var/qamail -u 5000 -s /usr/sbin/nologin qamail; touch /var/qamail/inbox           # a mail store's account
useradd -m -s /bin/bash qadaemon; useradd -m -s /bin/bash qaunit                                 # accounts of required services
useradd -m -s /bin/bash QaJones 2>/dev/null; useradd -m -s /bin/bash QAANN
useradd -r -d /var/lib/qadb -m -s /bin/bash qadb; touch /var/lib/qadb/table; echo "qadb:$P" | chpasswd
echo "www-data:$P" | chpasswd; www=$(getent passwd www-data)
useradd -r -d /home/qahid -m -s /bin/bash qahid; echo "qahid:$P" | chpasswd                       # a person hidden among system UIDs
useradd -m -s /bin/bash -u 65001 qahigh; echo "qahigh:$P" | chpasswd
useradd -r -d /usr/qaempty -s /bin/bash qaempty; usermod -s '' qaempty; useradd -r -s /usr/bin/python3 qapy
useradd -r -d /home/qades -m -s /usr/sbin/nologin qades; usermod -p abhKo2urtNdfg qades
useradd -o -u "$(id -u qacal)" -M -s /bin/bash qatwin; usermod -g qatwin qacal; gtwin=$(id -g qacal)   # the group of a deleted account is another one's
setsid su qaboss -s /bin/sh -c 'exec sleep 300' >/dev/null 2>&1 & sleep 1
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
AUTHORIZED_ADMINS=(qaboss); AUTHORIZED_USERS=(qaann qabob qacal qaeve qafay qajones qa1 qa2 qa3 qa4 qa5); CURRENT_USER="qaboss"
FORENSICS_DONE="yes"; REQUIRED_SERVICES=(qadaemon qaapp); GROUP_ADD=(); SET_PASSWORDS=(); FORCE_PW_CHANGE=()
NEW_USERS=("qa.dot:standard"); GROUPS_CREATE=(QaCrew)
C
mkdir "$W/stub"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/state"; mkdir "$CP_STATE_DIR"
cat >"$W/stub/systemctl" <<'S'
#!/bin/sh
case "$*" in *"-p User"*qaapp.service*) echo qaunit ;; esac
exit 0
S
chmod +x "$W/stub/systemctl"
for i in 1 2 3 4 5; do useradd -m -s /bin/bash qa$i; done   # more listed than unlisted accounts
cp -a /etc/login.defs "$W/login.defs"; sed -i 's/^UID_MIN.*/UID_MIN 100/' /etc/login.defs
(cd "$W" && SUDO_USER=qaboss CP_ASSUME_YES=1 bash ./10-users.sh --apply >"$W/out" 2>&1 </dev/null); cp "$CP_STATE_DIR"/cp-log-* "$W/log"
eq "an ordinary unlisted account goes, with its home" "no no" "$(has qagone) $(is -e /home/qagone)"
eq "home of someone else: account gone, folder kept" "no yes" "$(has qaspy) $(is -d /home/qaann)"
eq "home in /srv: account gone, files kept" "no yes" "$(has qaweb) $(is -e /srv/qaweb/index.html)"
eq "home /home and /: accounts gone, everything kept" "no no yes yes" "$(has qahome) $(has qaroot) $(is -d /home/qabob) $(is -d /usr/share)"
eq "the message names the folder that is kept" 1 "$(grep -c 'CHANGED.*qaweb.*/srv/qaweb.*kept' "$W/out")"
eq "same UID as the student: account gone, the student's processes run on" "no yes" "$(has qazed) $(pgrep -u qaboss sleep >/dev/null && echo yes || echo no)"
eq "same UID: a group that is another account's primary group stays" "no $gtwin qatwin" "$(has qatwin) $(id -g qacal) $(id -gn qacal)"
eq "a system account nothing explains is named in the summary" 1 "$(cat "$CP_STATE_DIR"/cp-warn* | grep -c 'qadb .*userdel qadb')"
eq "a mail store's account and mail stay" "yes yes 1" "$(has qamail) $(is -e /var/qamail/inbox) $(grep -c 'REPORT.*qamail' "$W/out")"
eq "an account named like a required service, and one its unit runs as, stay" "yes yes" "$(has qadaemon) $(has qaunit)"
eq "UID_MIN 100 in login.defs: package accounts are not on the list" 0 "$(grep -cE 'delete unauthorized user (messagebus|sshd|systemd|qadb|www-data)' "$W/out")"
eq "other capitals than in the list: reported, not deleted" "yes 1" "$(has QaJones) $(grep -c 'REPORT.*qajones, but QaJones differs only in capitals' "$W/out")"
eq "other capitals than an account that exists: deleted" no "$(has QAANN)"
eq "a system account with a password keeps account and data, loses the password" "yes yes yes" "$(has qadb) $(is -e /var/lib/qadb/table) $([[ $(hash qadb) == '!'* ]] && echo yes)"
eq "www-data stays as it was, without a password" "$www yes" "$(getent passwd www-data) $([[ $(hash www-data) == '!'* ]] && echo yes)"
eq "a hidden person's account goes, with the home" "no no" "$(has qahid) $(is -e /home/qahid)"
eq "UID 65001 with a password goes" no "$(has qahigh)"
eq "an old DES hash counts as a password" no "$(has qades)"
eq "empty shell field and an interpreter as shell" "/usr/sbin/nologin /usr/sbin/nologin" "$(getent passwd qaempty | cut -d: -f7) $(getent passwd qapy | cut -d: -f7)"
eq "a new user with a dot, a group with a capital" "yes 1" "$(has qa.dot) $(getent group QaCrew | wc -l)"
eq "no failed step" "" "$(grep ERROR "$W/out")"
(cd "$W" && CP_TS=second SUDO_USER=qaboss CP_ASSUME_YES=1 bash ./10-users.sh --apply >"$W/out2" 2>&1 </dev/null)
eq "second run changes nothing" "" "$(grep -E 'CHANGED|ERROR' "$W/out2")"
(( fail )) && grep -hE 'CHANGED|ERROR|REPORT' "$W/out" | head -60
cat "$W/login.defs" >/etc/login.defs; pkill -u qaboss sleep
for u in $(awk -F: '$1 ~ /^([Qq]a|QA)/ {print $1}' /etc/passwd); do userdel "$u" 2>/dev/null; done; for g in $(awk -F: '$1 ~ /^([Qq]a|QA)/ {print $1}' /etc/group); do groupdel "$g"; done; rm -rf /home/[Qq]a* /home/QA* /var/qamail /srv/qaweb /var/lib/qadb
echo "user-deletion: $pass passed, $fail failed"; (( fail == 0 ))
