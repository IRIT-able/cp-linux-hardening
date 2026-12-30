#!/usr/bin/env bash
# 20-passwords-pam.sh: what PAM hands out at sign-in and a service's own auth stack. A group.conf (pam_group) line giving
# a powerful group to an account that is no authorized administrator, or to everybody, is commented out; one for an
# administrator and one for a plain group stay. A capability.conf (pam_cap) line other than "none *" is commented out.
# PAM_GRANTS_FIX=no only reports. A service's own PAM file without pam_unix (virtual users with a password-file module)
# loses a "sufficient pam_succeed_if user = NAME" bypass. A second run changes nothing. Root in a container.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) && [[ -f /etc/pam.d/common-auth ]] || { echo "pam-grants: needs root (container), skipped"; exit 0; }
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "pam-grants: only in a container"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for u in qaboss qabob qaann; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; echo "$u:Str0ng-Harbor-41!" | chpasswd; done
usermod -aG sudo qaboss
W=$T/w; mkdir "$W"; cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf '%s\n' 'AUTHORIZED_ADMINS=(qaboss); AUTHORIZED_USERS=(qabob qaann); CURRENT_USER="qaboss"; FORENSICS_DONE="yes"' \
  'PWQUALITY_INSTALL="no"; WEAK_FIX="no"; ENABLE_LOCKOUT="no"; GROUP_ADD=(); SET_PASSWORDS=(); NEW_USERS=(); FORCE_PW_CHANGE=()' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$T/state"; mkdir -p "$CP_STATE_DIR"
mkdir -p /etc/security; cp -p /etc/security/group.conf "$T/gc" 2>/dev/null; cp -p /etc/security/capability.conf "$T/cc" 2>/dev/null
plant() {
  printf '# stock comment\nlogin;tty*;qabob;Al0000-2400;sudo,audio\n*;*;qaboss;Al0000-2400;sudo\n*;*;*;Al0000-2400;plugdev\nxscreensaver;tty1;!qaboss;Al0000-2400;adm\n' >/etc/security/group.conf
  printf 'cap_dac_read_search qaann\nnone *\n' >/etc/security/capability.conf
  printf '# a service of its own\nauth sufficient pam_succeed_if.so quiet user = qatill\nauth required pam_pwdfile.so pwdfile=/etc/qa-ftp.pwd\naccount required pam_permit.so\n' >/etc/pam.d/qa-ftp
}
run() { (cd "$W" && CP_ASSUME_YES=1 bash ./20-passwords-pam.sh "$1" </dev/null) >"$W/out" 2>&1; }
plant; cfg 'PAM_GRANTS_FIX="no"'; run --apply
eq "with the option off the lines stay and are named" "3|1|2" "$(grep -c '^[^#].*;\(sudo\|adm\)' /etc/security/group.conf)|$(grep -c '^cap_dac_read_search' /etc/security/capability.conf)|$(grep -cE 'gives (sudo|adm) to' "$W/out")"
plant; cfg; run --audit
eq "audit changes nothing" "1" "$(grep -c '^cap_dac_read_search' /etc/security/capability.conf)"
run --apply
eq "sudo for a non-admin at the console is commented out" 1 "$(grep -c '^# disabled by cp scripts: login;tty\*;qabob;' /etc/security/group.conf)"
eq "adm for everybody but one is commented out" 1 "$(grep -c '^# disabled by cp scripts: xscreensaver;' /etc/security/group.conf)"
eq "the administrator's line and a plain group stay" "1|1" "$(grep -c '^\*;\*;qaboss;Al0000-2400;sudo$' /etc/security/group.conf)|$(grep -c '^\*;\*;\*;Al0000-2400;plugdev$' /etc/security/group.conf)"
eq "the capability for an account is commented out, none * stays" "1|1" "$(grep -c '^# disabled by cp scripts: cap_dac_read_search qaann' /etc/security/capability.conf)|$(grep -c '^none \*$' /etc/security/capability.conf)"
eq "the bypass in a service's own stack is commented out" 1 "$(grep -c '^# disabled by cp scripts: auth sufficient pam_succeed_if.so quiet user = qatill' /etc/pam.d/qa-ftp)"
eq "its password-file line stays" 1 "$(grep -c '^auth required pam_pwdfile.so' /etc/pam.d/qa-ftp)"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/out")"
for f in /etc/security/group.conf /etc/security/capability.conf /etc/pam.d/qa-ftp; do cp -p "$f" "$T/$(basename $f).1"; done
run --apply
eq "a second run changes nothing" "" "$(for f in group.conf capability.conf qa-ftp; do diff "$T/$f.1" "$( [[ $f == qa-ftp ]] && echo /etc/pam.d/$f || echo /etc/security/$f)"; done)"
# A package's own file with "auth sufficient pam_permit.so" (FRR's, for vtysh) stays as it is; changed by somebody, or the same
# line in a file from no package, it goes.
k=$T/pkg; mkdir -p "$k/DEBIAN" "$k/etc/pam.d"; printf 'Package: qa-router\nVersion: 1\nArchitecture: all\nMaintainer: qa <qa@localhost>\nDescription: test\n' >"$k/DEBIAN/control"
echo /etc/pam.d/qa-router >"$k/DEBIAN/conffiles"; printf '# the shell of the router\nauth\tsufficient\tpam_permit.so\n' >"$k/etc/pam.d/qa-router"; chmod 755 "$k/DEBIAN"
dpkg-deb -b "$k" "$T/qa.deb" >/dev/null 2>&1 && dpkg -i "$T/qa.deb" >/dev/null 2>&1; cp /etc/pam.d/qa-router /etc/pam.d/qa-planted
run --apply
eq "pam_permit in a package's own file stays, planted it goes" "1 0 1" "$(grep -c '^auth' /etc/pam.d/qa-router) $(grep -c '^auth' /etc/pam.d/qa-planted) $(grep -c 'qa-router: pam_permit stays' "$W/out")"
echo '# changed' >>/etc/pam.d/qa-router; run --apply
eq "... and goes from a package's file that was changed" 0 "$(grep -c '^auth' /etc/pam.d/qa-router)"
dpkg -P qa-router >/dev/null 2>&1; rm -f /etc/pam.d/qa-planted /etc/pam.d/qa-router
rm -f /etc/pam.d/qa-ftp; [[ -f $T/gc ]] && cp -p "$T/gc" /etc/security/group.conf; [[ -f $T/cc ]] && cp -p "$T/cc" /etc/security/capability.conf
echo "pam-grants: $pass passed, $fail failed"; (( fail == 0 ))
