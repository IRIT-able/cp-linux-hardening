#!/usr/bin/env bash
# 110-apps-desktop.sh, vsftpd with virtual users: a "sufficient pam_succeed_if user = X" line in the PAM service it uses (no
# pam_unix there), a chroot list that frees users, local privileges for virtual users, octal options without their 0, a private
# key others can read and a hosts.allow line that loads other settings for one address are fixed; per-user files that write or
# point outside the user's folder are reported. Runs as root in a container; systemctl is a stand-in.
if (( EUID != 0 )); then echo "vsftpd-virtual: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
F=/etc/vsftpd.conf; [[ -f $F ]] && cp -a $F "$W/orig"; cp -a /etc/hosts.allow "$W/hosts.allow" 2>/dev/null
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(vsftpd)\n%s\n' "${2:-}"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
get() { awk -v k="$1" '{ sub(/^[ \t]+/, ""); i = index($0, "="); if (substr($0, 1, i - 1) == k) v = substr($0, i + 1) } END { print v }' "${2:-$F}"; }
has() { grep -cF -- "$1" "$W/out"; }
id qa-boss >/dev/null 2>&1 || useradd -m qa-boss
plant() {
  printf 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nwrite_enable=YES\nguest_enable=YES\nguest_username=ftp\nvirtual_use_local_privs=YES\npam_service_name=qa-vftp\nuser_sub_token=$USER\nlocal_root=/srv/qa-vftp/$USER\nuser_config_dir=/etc/qa-vftp-users\nchroot_local_user=YES\nchroot_list_enable=YES\nchroot_list_file=/etc/qa-vftp.chroot_list\nanon_umask=77\nlocal_umask=22\nxferlog_enable=YES\ntcp_wrappers=YES\nssl_enable=YES\nrsa_cert_file=/etc/qa-vftp.pem\nrsa_private_key_file=/etc/qa-vftp.key\n' >$F
  printf 'auth sufficient pam_succeed_if.so user = qa-guest\nauth required pam_pwdfile.so pwdfile=/etc/qa-vftp.passwd\naccount required pam_permit.so\n' >/etc/pam.d/qa-vftp
  printf 'qa-boss\n' >/etc/qa-vftp.chroot_list; mkdir -p /etc/qa-vftp-users
  printf 'local_root=/srv/qa-vftp/qa-v1\n' >/etc/qa-vftp-users/qa-v1
  printf 'local_root=/srv\nwrite_enable=YES\nanon_other_write_enable=YES\n' >/etc/qa-vftp-users/qa-v2
  printf -- '-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----\n' >/etc/qa-vftp.key; chmod 644 /etc/qa-vftp.key; : >/etc/qa-vftp.pem
  printf 'sshd: ALL\nvsftpd: 198.51.100.23: setenv VSFTPD_LOAD_CONF /etc/qa-vftp-open.conf\n' >/etc/hosts.allow
}
plant; run v1
eq "PAM: the any-password line out, the password check stays" "1 1" "$(grep -c '^# disabled by cp scripts: auth sufficient pam_succeed_if' /etc/pam.d/qa-vftp) $(grep -c '^auth required pam_pwdfile.so' /etc/pam.d/qa-vftp)"
eq "chroot list off, its users named" "NO 1" "$(get chroot_list_enable) $(has 'let qa-boss (/etc/qa-vftp.chroot_list) out of the FTP folder')"
eq "virtual users without local rights" NO "$(get virtual_use_local_privs)"
eq "octal options with their 0" "077 022" "$(get anon_umask) $(get local_umask)"
eq "private key for root alone" 600 "$(stat -c %a /etc/qa-vftp.key)"
eq "hosts.allow: other settings for one address gone, the rest stays" "1 1" "$(grep -c '^# disabled by cp scripts: vsftpd: 198.51.100.23: setenv VSFTPD_LOAD_CONF' /etc/hosts.allow) $(grep -c '^sshd: ALL' /etc/hosts.allow)"
eq "per-user file outside its folder and with write rights reported" "1 1 1" "$(has 'qa-v2 local_root=/srv, outside its own folder') $(has 'lets qa-v2 write (write_enable=YES)') $(has 'lets qa-v2 write (anon_other_write_enable=YES)')"
eq "a per-user file inside its folder is not reported" 0 "$(has 'qa-v1 local_root')"
s=$(cat $F /etc/pam.d/qa-vftp /etc/hosts.allow); run v2; eq "second run changes nothing" "$s" "$(cat $F /etc/pam.d/qa-vftp /etc/hosts.allow)"
plant; run v3 'VSFTPD_CHROOT_LIST_KEEP="yes"'; eq "VSFTPD_CHROOT_LIST_KEEP keeps the list" YES "$(get chroot_list_enable)"
rm -rf /etc/pam.d/qa-vftp /etc/qa-vftp* $F; [[ -f $W/orig ]] && mv "$W/orig" $F; [[ -f $W/hosts.allow ]] && cp "$W/hosts.allow" /etc/hosts.allow
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "vsftpd-virtual: $pass passed, $fail failed"; (( fail == 0 ))
