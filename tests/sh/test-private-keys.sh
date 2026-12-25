#!/usr/bin/env bash
# 80-permissions.sh, private keys: a key a service reads as its own account stays readable (through a Let's Encrypt
# link, or in /etc/ssl/private), others are closed whatever their name. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "private-keys: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
m() { stat -c %a "$1"; }
key() { local f; for f; do mkdir -p "$(dirname "$f")"; printf -- '-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n' >"$f"; chmod 644 "$f"; done; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
P=/etc/ssl/private; mkdir -p $P /etc/qa-broker /etc/letsencrypt/live/{x,y}; pm=$(m $P); mkdir "$W/old"; mv $P/* "$W/old/" 2>/dev/null
useradd -r -s /usr/sbin/nologin qabroker 2>/dev/null
LE=/etc/letsencrypt/archive; key $LE/x/privkey1.pem $LE/y/privkey1.pem $P/b.key /etc/openvpn/server.key /etc/ipsec.d/private/s.key /etc/apache2/ssl/{site.KEY,server.pvk,bundle.crt} /etc/qa-app/app.pem
ln -s ../../archive/x/privkey1.pem /etc/letsencrypt/live/x/privkey.pem; ln -s ../../archive/y/privkey1.pem /etc/letsencrypt/live/y/privkey.pem
printf 'keyfile /etc/letsencrypt/live/x/privkey.pem\nkeyfile2 %s/b.key\n' $P >/etc/qa-broker/broker.conf
chgrp qabroker $P/b.key; chmod 640 $P/b.key; chmod 755 $P
export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
reads() { setpriv --reuid=qabroker --regid=qabroker --clear-groups cat "$1" >/dev/null 2>&1 && echo yes || echo no; }
eq "before: the service reads both keys" "yes yes" "$(reads $P/b.key) $(reads /etc/letsencrypt/live/x/privkey.pem)"
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --apply >"$W/out" 2>&1)
eq "after: it still does" "yes yes" "$(reads $P/b.key) $(reads /etc/letsencrypt/live/x/privkey.pem)"
eq "the folder can no longer be listed" "711 1" "$(m $P) $(grep -c 'REPORT.*ssl/private stays open to pass' "$W/out")"
eq "the linked key is reported" 1 "$(grep -c "REPORT.*$LE/x/privkey1.pem.*qa-broker/broker.conf" "$W/out")"
eq "a key no other service names is closed" 640 "$(m $LE/y/privkey1.pem)"
for f in /etc/openvpn/server.key /etc/ipsec.d/private/s.key /etc/apache2/ssl/{site.KEY,server.pvk,bundle.crt}; do eq "$f closed" 640 "$(m $f)"; done
eq "an unknown program's key is only reported" "644 1" "$(m /etc/qa-app/app.pem) $(grep -c 'REPORT.*qa-app/app.pem holds a private key' "$W/out")"
rm $P/b.key; key $P/c.key; chmod 755 $P
(cd "$W" && CP_TS=qa2 bash ./80-permissions.sh --apply >"$W/out2" 2>&1)
eq "without such a key the folder closes" "710 640" "$(m $P) $(m $P/c.key)"
# keys for group ssl-cert in a folder that is not that group's: a member still reads them. exim's key, which no setting names
groupadd -f ssl-cert; usermod -aG ssl-cert qabroker; key $P/d.key /etc/exim4/exim.key; chgrp ssl-cert $P/d.key; chmod 640 $P/d.key; og=$(stat -c %G $P); chown root:root $P; chmod 755 $P
member() { setpriv --reuid=qabroker --regid=qabroker --init-groups cat "$1" >/dev/null 2>&1 && echo yes || echo no; }
eq "before: a member of ssl-cert reads its key" yes "$(member $P/d.key)"
(cd "$W" && CP_TS=qa3 bash ./80-permissions.sh --apply >"$W/out3" 2>&1)
eq "after: it still does" "yes 711" "$(member $P/d.key) $(m $P)"
eq "exim's key only reported" "644 1" "$(m /etc/exim4/exim.key) $(grep -c 'REPORT.*exim4/exim.key holds a private key' "$W/out3")"
rm -f $P/d.key /etc/exim4/exim.key; chgrp "$og" $P
(( fail )) && grep -E 'key|ssl|ERROR|line [0-9]' "$W/out" | cut -c1-200
rm -f $P/c.key; mv "$W"/old/* $P/ 2>/dev/null; chmod "$pm" $P; rm -rf "$W" /etc/qa-app /etc/qa-broker /etc/letsencrypt /etc/apache2/ssl /etc/openvpn/server.key /etc/ipsec.d/private/s.key; userdel qabroker 2>/dev/null
echo "private-keys: $pass passed, $fail failed"; (( fail == 0 ))
