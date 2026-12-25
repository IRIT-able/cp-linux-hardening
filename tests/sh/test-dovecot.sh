#!/usr/bin/env bash
# dovecot_harden (lib/common.sh) through 110-apps-desktop.sh, as root in a container with dovecot-imapd and
# dovecot-pop3d installed: ssl, plaintext auth, logged passwords, trusted networks, anonymous mechanism,
# first_valid_uid, DOVECOT_PROTOCOLS, a stray !include_try, the TLS key mode; doveconf reads the result; the old files
# come back when dovecot does not restart (systemctl is a stub).
if (( EUID != 0 )); then echo "dovecot: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v doveconf >/dev/null || { echo "dovecot: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
D=/etc/dovecot; tar -C / -cf /root/qa-dovecot.tar etc/dovecot
cat >$D/conf.d/90-qa.conf <<'C'
ssl = no
disable_plaintext_auth = no
login_trusted_networks = 0.0.0.0/0
auth_mechanisms = plain anonymous
first_valid_uid = 0
auth_debug_passwords = yes
protocols = imap pop3
C
mkdir -p /var/lib/qa; printf 'auth_verbose = yes\n' >/var/lib/qa/.extra.conf
printf '!include_try /var/lib/qa/.extra.conf\n' >>$D/dovecot.conf
key=$(doveconf -h ssl_key 2>/dev/null); key=${key#<}; key=$(readlink -f "$key"); [[ -f $key ]] && chmod 644 "$key"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(dovecot)\nDOVECOT_PROTOCOLS="imap"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out" 2>&1)
eq "ssl required" required "$(doveconf -h ssl)"
eq "no plaintext auth" yes "$(doveconf -h disable_plaintext_auth)"
eq "no trusted networks" "" "$(doveconf -h login_trusted_networks)"
eq "no anonymous" plain "$(doveconf -h auth_mechanisms)"
eq "first_valid_uid 1000" 1000 "$(doveconf -h first_valid_uid)"
eq "no passwords in debug log" no "$(doveconf -h auth_debug_passwords)"
eq "protocols as the README says" imap "$(doveconf -h protocols)"
eq "stray include commented" 1 "$(grep -c '^# disabled by cp scripts (reads a stray settings file): !include_try /var/lib/qa/.extra.conf' $D/dovecot.conf)"
eq "stock includes kept" 1 "$(grep -c '^!include conf.d/\*.conf' $D/dovecot.conf)"
eq "doveconf -n accepts the result" 0 "$(doveconf -n >/dev/null 2>&1; echo $?)"
if [[ -f $key ]]; then
  if [[ $(stat -c %G "$key") == ssl-cert ]]; then eq "TLS key: others lose read, group ssl-cert keeps it (640)" 640 "$(stat -c %a "$key")"
  else eq "TLS key 600" 600 "$(stat -c %a "$key")"; fi
fi
# dovecot does not come back: everything is put back
rm -rf $D; tar -C / -xf /root/qa-dovecot.tar; printf 'ssl = no\n' >$D/conf.d/90-qa.conf
CP_TS=qa2; (cd "$W" && QA_DOWN=1 yes | QA_DOWN=1 bash ./110-apps-desktop.sh --apply >"$W/out2" 2>&1)
eq "rolled back when dovecot does not start" no "$(doveconf -h ssl)"
rm -rf $D; tar -C / -xf /root/qa-dovecot.tar
# mail kept under a system account (vmail, UID below 1000): first_valid_uid goes up to that UID, not to 1000; the
# edit works without GNU sed -i (a sed that refuses -i stands in for BSD sed)
id vmail >/dev/null 2>&1 || useradd -r -u 150 -d /var/vmail -s /usr/sbin/nologin vmail
vu=$(id -u vmail); printf 'first_valid_uid = 0
mail_uid = vmail
mail_gid = vmail
ssl = no
' >$D/conf.d/90-qa.conf
mkdir -p "$W/stub2"; printf '#!/bin/sh
for a; do case $a in -i*|-[A-Za-z]*i*) echo "sed: no -i here" >&2; exit 1 ;; esac; done
exec /bin/sed "$@"
' >"$W/stub2/sed"
chmod +x "$W/stub2/sed"
CP_TS=qa3; (cd "$W" && PATH="$W/stub2:$PATH" yes | PATH="$W/stub2:$PATH" bash ./110-apps-desktop.sh --apply >"$W/out3" 2>&1)
eq "vmail (UID $vu) keeps reading mail: first_valid_uid $vu" "$vu" "$(doveconf -h first_valid_uid)"
eq "without sed -i the settings are still changed (ssl required)" required "$(doveconf -h ssl)"
printf 'first_valid_uid = %s\nmail_uid = vmail\n' "$vu" >$D/conf.d/90-qa.conf
CP_TS=qa4; (cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out4" 2>&1)
eq "first_valid_uid already at the mail UID: left" "$vu" "$(doveconf -h first_valid_uid)"
rm -rf $D; tar -C / -xf /root/qa-dovecot.tar
# virtual users in a passwd-file with a system UID, a webmail host in login_trusted_networks, "ssl = yes" written out in a
# listener, and a key another server reads through its own group
getent group qa-mta >/dev/null || groupadd -r qa-mta
mkdir -p /var/vmail/pat/new /var/vmail/pat/cur /var/vmail/pat/tmp; chown -R "$vu" /var/vmail; printf 'pat:{PLAIN}Qa-1:%s:%s::/var/vmail/pat::\n' "$vu" "$(id -g vmail)" >$D/users; chmod 644 $D/users
cat >$D/conf.d/90-qa.conf <<C
passdb {
  driver = passwd-file
  args = scheme=CRYPT username_format=%u $D/users
}
userdb {
  driver = passwd-file
  args = username_format=%u $D/users
}
mail_location = maildir:~/
first_valid_uid = $vu
login_trusted_networks = 0.0.0.0/0 10.47.0.9 0.0.0.0/1
disable_plaintext_auth = no
service imap-login {
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
protocol pop3 {
  disable_plaintext_auth = no
}
C
key=$(doveconf -h ssl_key); key=$(readlink -f "${key#<}"); chgrp qa-mta "$key"; chmod 644 "$key"
CP_TS=qa6; (cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out6" 2>&1)
eq "UIDs of a passwd-file userdb count" "$vu" "$(doveconf -h first_valid_uid)"
eq "the webmail host stays trusted, the internet does not" 10.47.0.9 "$(doveconf -h login_trusted_networks)"
eq "and is reported" 1 "$(grep -c 'login_trusted_networks = 10.47.0.9 stays' "$W/out6")"
eq "a listener with ssl = yes does not stop the fix" "yes required" "$(doveconf -h disable_plaintext_auth) $(doveconf -h ssl)"
eq "the listener keeps its own ssl" 1 "$(grep -c '^    ssl = yes' $D/conf.d/90-qa.conf)"
eq "a weak protocol block is reported" 1 "$(grep -c 'in the block protocol pop3: disable_plaintext_auth = no' "$W/out6")"
eq "the other server keeps read on the key" "qa-mta 640" "$(stat -c '%G %a' "$key")"
chgrp root "$key"; chmod 600 "$key"; rm -rf /var/vmail $D; tar -C / -xf /root/qa-dovecot.tar
# no readable backup: nothing is changed and the folder is never removed
printf 'ssl = no\n' >$D/conf.d/90-qa.conf
mkdir -p "$W/stub3"; printf '#!/bin/sh\ncase "$*" in *-cf*) exit 2 ;; esac\nexec /bin/tar "$@"\n' >"$W/stub3/tar"; chmod +x "$W/stub3/tar"
CP_TS=qa5; (cd "$W" && PATH="$W/stub3:$PATH" yes | PATH="$W/stub3:$PATH" bash ./110-apps-desktop.sh --apply >"$W/out5" 2>&1)
eq "backup could not be made: settings left" no "$(doveconf -h ssl)"
eq "backup could not be made: the config folder is still there" 1 "$([[ -f $D/dovecot.conf ]] && echo 1)"
rm -rf $D; tar -C / -xf /root/qa-dovecot.tar
echo "dovecot: $pass passed, $fail failed"; (( fail == 0 ))
