#!/usr/bin/env bash
# freebsd/10-users.sh from start to end on a stand-in FreeBSD (freebsd/tests/standin.bash): shared UIDs, service accounts,
# homes that are not a person's own, UID 0 accounts in a row, an empty root password, GROUP_ADD, wheel's group ID twice.
if (( EUID != 0 )); then echo "freebsd-users: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-users: only in a container"; exit 0; fi
command -v visudo >/dev/null || { echo "SKIP freebsd-users: no visudo"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
has() { grep -q "^$1:" /etc/master.passwd && echo there || echo gone; }; shell_of() { awk -F: -v u="$1" '$1==u{print $10}' /etc/master.passwd; }
hash_of() { awk -F: -v u="$1" '$1==u{print $2}' /etc/master.passwd; }; ex() { [[ -e $1 ]] && echo there || echo gone; }
said() { grep -c -- "$1" "$W/out"; }; members() { grep "^$1:" /etc/group | cut -d: -f4; }
people=("anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "bert:$H:1002:1002::0:0:Bert:/home/bert:/bin/sh" "cora:$H:1003:1003::0:0:Cora:/home/cora:/bin/sh" "dora:$H:1004:1004::0:0:Dora:/home/dora:/bin/sh")
conf=('AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(bert cora dora)' 'CURRENT_USER="anna"')

# ---------- accounts ----------
bsd_accounts "${people[@]}" "qaextra:$H:1001:1001::0:0:Extra:/home/qaextra:/bin/sh" "qamole:$H:1010:1010::0:0:Mole:/home/qamole:/bin/sh" \
  'qatrack:*:1101:1101::0:0:Track daemon:/var/db/qatrack:/usr/sbin/nologin' 'qafeed:*:1102:1102::0:0:Feed daemon:/home/qafeed:/usr/sbin/nologin' "qaweb:$H:1103:1103::0:0:Web:/usr/local/www/site:/bin/sh" \
  'www:*:80:80::0:0:World Wide Web Owner:/nonexistent:/usr/sbin/nologin' "qawww:$H:80:80::0:0:x:/nonexistent:/bin/sh" "news:$H:8:8::0:0:News:/:/usr/sbin/nologin" \
  'postgres:*:770:770::0:0:PostgreSQL Daemon:/var/db/postgres:/bin/sh' 'games:*:7:13::0:0:Games:/:/bin/sh' 'uucp:*:66:66::0:0:UUCP pseudo-user:/var/spool/uucppublic:/bin/sh' 'qasvc:*:601:601::0:0:Svc:/var/db/qasvc:/bin/sh' \
  "qaghost:$H:60123:60123::0:0:G:/home/qaghost:/bin/sh" "qades:$(perl -e 'print crypt("pw-17x","ab")'):777:777::0:0:D:/nonexistent:/bin/sh" \
  "qaroot1:$H:0:0::0:0:One:/root:/bin/sh" "qaroot2:$H:0:0::0:0:Two:/root:/bin/sh"
mkdir -p /var/db/qatrack /usr/local/www/site; echo data >/var/db/qatrack/db; echo page >/usr/local/www/site/index.html
echo '0 * * * * true' >/var/cron/tabs/qamole; echo 'qafeed_user="qafeed"' >/etc/rc.conf
printf 'qaback:*:0:cora\n' >>/etc/group
bsd_config "${conf[@]}" 'REQUIRED_SERVICES=(sshd postgresql nginx qatrack qasvc)' 'GROUP_ADD=("bert:operator" "cora:wheel")'
cp /etc/master.passwd "$W/mp"; bsd_run 10-users audit; eq "audit changes nothing, and says what it would do" " 1" "$(diff "$W/mp" /etc/master.passwd) $(said "WOULD.*delete unauthorized user qamole")"
bsd_run 10-users apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "second name on the student's UID" gone "$(has qaextra)"; eq "no kill by a shared UID" 0 "$(grep -cE 'pkill .* (qaextra|qawww)$' "$W/calls")"
eq "own UID: account, home and processes go" "gone gone 1" "$(has qamole) $(ex /home/qamole) $(grep -c 'pkill .* qamole$' "$W/calls")"
eq "service account with a UID over 1000 and its data stay" "there there 1" "$(has qatrack) $(ex /var/db/qatrack/db) $(said 'qatrack.*looks like a service')"
eq "account rc.conf runs a service with" there "$(has qafeed)"
eq "a home that is a web folder is kept and named" "gone there 1" "$(has qaweb) $(ex /usr/local/www/site/index.html) $(said 'qaweb is still there.*: /usr/local/www/site')"
eq "second name on www's UID" "gone there" "$(has qawww) $(has www)"
eq "password on a base account: only the password goes" '*' "$(hash_of news)"
eq "login shells: PostgreSQL's and a required service's stay, a base account's goes" "/bin/sh /bin/sh /usr/sbin/nologin" "$(shell_of postgres) $(shell_of qasvc) $(shell_of games)"
eq "... uucp given a general shell goes too (its port gives it uucico, not a shell)" "/usr/sbin/nologin" "$(shell_of uucp)"
eq "account with UID 60123" gone "$(has qaghost)"; eq "hidden account with a DES hash" gone "$(has qades)"
eq "two UID 0 accounts in a row" "gone gone" "$(has qaroot1) $(has qaroot2)"; eq "nothing made up" 0 "$(said 'UID 0 account [^q]')"
eq "GROUP_ADD into operator stays" "root,bert" "$(members operator)"; eq "GROUP_ADD never makes an administrator" "root,anna 1" "$(members wheel) $(said 'cora:wheel would make')"
eq "second group with wheel's ID: not an administrator" " 1" "$(members qaback) $(said 'group qaback has the group ID of wheel')"
eq "the people stay" "there there there" "$(has anna) $(has bert) $(has cora)"
bsd_run 10-users apply; eq "second run changes nothing" "" "$(grep '\[CHANGED\]' "$W/out")"
# accounts required services run as (rc.conf, or the default in the port's rc.d script), and a base account with more than a password
bsd_accounts "${people[@]}" "git:$H:211:211::0:0:Git:/var/db/qaforge:/bin/sh" "qarun:$H:1212:1212::0:0:Run:/home/qarun:/bin/sh" "qamole:$H:213:213::0:0:Mole:/nonexistent:/bin/sh" "games:$H:7:13::0:0:Games:/:/bin/sh"
printf '#!/bin/sh\n# qaother_user (str): Default "qamole"\n: ${qaforge_user:="git"}\n' >/usr/local/etc/rc.d/qaforge; echo 'qajob_user="qarun"' >/etc/rc.conf
bsd_config "${conf[@]}" 'REQUIRED_SERVICES=(sshd qaforge qajob)'; bsd_run 10-users apply
eq "accounts required services run as stay, and are named" "there there 2" "$(has git) $(has qarun) $(said 'REPORT.*the required service qa.* runs as it')"; eq "... another hidden account goes" gone "$(has qamole)"
eq "base account with a password and a shell: both go in one run" "* /usr/sbin/nologin" "$(hash_of games) $(shell_of games)"
bsd_run 10-users apply; eq "... second run changes nothing" "" "$(grep '\[CHANGED\]' "$W/out")"; rm -f /usr/local/etc/rc.d/qaforge; : >/etc/rc.conf; bsd_config "${conf[@]}"
# started by hand on a terminal: crontab's question must not stop the run
bsd_accounts "${people[@]}" "qamole:$H:1010:1010::0:0:Mole:/home/qamole:/bin/sh"; echo '0 * * * * true' >/var/cron/tabs/qamole
mkfifo "$W/idle"; exec 9<>"$W/idle"   # a terminal where nobody types
( cd "$W/r/freebsd" && CP_STATE_DIR="$W/state" CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 timeout 40 script -qec 'bash ./10-users.sh --apply' /dev/null <&9 >"$W/tty" 2>&1 ); exec 9>&-
eq "run on a terminal ends, user with a crontab gone" "gone" "$(has qamole)"

# ---------- an empty root password ----------
root_empty() { sed -i 's/^root:[^:]*:/root::/' /etc/master.passwd; }
printf 'root ALL=(ALL:ALL) ALL\n%%wheel ALL=(ALL:ALL) ALL\n' >/usr/local/etc/sudoers
bsd_accounts "${people[@]}"; root_empty; bsd_run 10-users apply; eq "root empty, sudo works for an administrator: '*'" '*' "$(hash_of root)"
rm -f /usr/local/etc/sudoers; bsd_accounts "${people[@]}"; root_empty; bsd_run 10-users apply
p=$(sed -n 's/.*  root://p' "$W/state/cp-state/generated-passwords.txt"); h=$(hash_of root); s=$(cut -d'$' -f3 <<<"$h")
eq "root empty, no sudo or doas: a generated password that is written down" "1 $h" "$([[ -n $p ]] && echo 1) $(openssl passwd -6 -salt "$s" "$p")"
bsd_config 'CURRENT_USER=""'; root_empty; bsd_run 10-users apply; eq "root empty, config not filled in: only reported" " 1" "$(hash_of root) $(said 'root has an EMPTY password - set one')"

(( fail )) && [[ -n ${QA_SHOW:-} ]] && cat "$W/out"
echo "freebsd-users: $pass passed, $fail failed"; (( fail == 0 ))
