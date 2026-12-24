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
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ "$1" = is-active ] && [ -n "$QA_DOWN" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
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
echo "dovecot: $pass passed, $fail failed"; (( fail == 0 ))
