#!/usr/bin/env bash
# 50-services.sh OpenDKIM key files: others lose access, but the daemon keeps reading its keys - root:opendkim 640/750
# stays group-readable, a key the daemon could only read through "others" is given to the daemon's account, and a key
# owned by root that the daemon needs after UserID root -> opendkim becomes the daemon's. Checked as the daemon's user
# (runuser). Runs as root in a container with opendkim installed (systemctl is a stub).
if (( EUID != 0 )); then echo "opendkim-keys: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v opendkim >/dev/null && id opendkim >/dev/null 2>&1 || { echo "opendkim-keys: opendkim not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
reads() { runuser -u opendkim -- test -r "$1" && echo yes || echo no; }
O=/etc/opendkim.conf; cp -a $O /root/qa-opendkim.conf
K=/etc/dkimkeys; mkdir -p $K /etc/opendkim/keys
openssl genrsa -out $K/grp.private 1024 2>/dev/null; chown root:opendkim $K/grp.private; chmod 640 $K/grp.private
cp $K/grp.private $K/wide.private; chown root:root $K/wide.private; chmod 644 $K/wide.private
cp $K/grp.private $K/rootonly.private; chown root:root $K/rootonly.private; chmod 600 $K/rootonly.private
chown root:opendkim $K; chmod 755 $K
# a folder and a key the daemon owns itself: no group access is needed
cp $K/grp.private /etc/opendkim/keys/own.private; chown opendkim:opendkim /etc/opendkim/keys /etc/opendkim/keys/own.private
chmod 755 /etc/opendkim/keys; chmod 640 /etc/opendkim/keys/own.private
printf '%s\n' 'UserID root' 'KeyFile /etc/dkimkeys/grp.private' 'Domain qa.test' 'Selector a' 'Socket local:/run/opendkim/opendkim.sock' >$O
printf '%s\n' 'a._domainkey.qa.test qa.test:a:/etc/dkimkeys/wide.private' 'b._domainkey.qa.test qa.test:b:/etc/dkimkeys/rootonly.private' 'c._domainkey.qa.test qa.test:c:/etc/opendkim/keys/own.private' >/etc/opendkim/qa-keytable
printf '%s\n' '*@qa.test a._domainkey.qa.test' >/etc/opendkim/qa-signingtable
printf '%s\n' 'KeyTable file:/etc/opendkim/qa-keytable' 'SigningTable refile:/etc/opendkim/qa-signingtable' >>$O
eq "before: the daemon reads the root:opendkim 640 key" yes "$(reads $K/grp.private)"
eq "before: the daemon reads the 644 key" yes "$(reads $K/wide.private)"
cp $O /root/qa-planted.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(opendkim)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
eq "opendkim -n accepts the planted file" 0 "$(opendkim -n -x /root/qa-planted.conf >/dev/null 2>&1; echo $?)"
eq "UserID root replaced by opendkim" 1 "$(grep -cx 'UserID opendkim' $O)"
eq "root:opendkim key: still 640" 640 "$(stat -c %a $K/grp.private)"
eq "root:opendkim key: the daemon still reads it" yes "$(reads $K/grp.private)"
eq "the 644 key: others lose read" 0 "$(( 8#$(stat -c %a $K/wide.private) & 8#007 ))"
eq "the 644 key: the daemon still reads it" yes "$(reads $K/wide.private)"
eq "root-only key after UserID root -> opendkim: the daemon reads it" yes "$(reads $K/rootonly.private)"
eq "no key readable by others" 0 "$(find $K -type f -perm /007 | wc -l)"
eq "root:opendkim key folder: 750" 750 "$(stat -c %a $K)"
eq "the daemon still enters the key folder" yes "$(runuser -u opendkim -- test -x $K && echo yes || echo no)"
eq "folder the daemon owns: 700 (owner only)" 700 "$(stat -c %a /etc/opendkim/keys)"
eq "key the daemon owns: 600 (owner only)" 600 "$(stat -c %a /etc/opendkim/keys/own.private)"
eq "the daemon still reads its own key" yes "$(reads /etc/opendkim/keys/own.private)"
mv /root/qa-opendkim.conf $O; rm -f /etc/opendkim/qa-keytable /etc/opendkim/qa-signingtable
echo "opendkim-keys: $pass passed, $fail failed"; (( fail == 0 ))
