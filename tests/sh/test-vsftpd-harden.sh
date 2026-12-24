#!/usr/bin/env bash
# 110-apps-desktop.sh: vsftpd settings that are right in any FTP_MODE (VSFTPD_HARDEN), and per-account local_root
# (VSFTPD_USER_ROOTS, else an end summary line). Runs as root in a container; vsftpd itself checks the result.
if (( EUID != 0 )); then echo "vsftpd-harden: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v vsftpd >/dev/null || { echo "vsftpd-harden: vsftpd not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
get() { awk -F= -v k="$2" '$1==k {v=$2} END{print v}' "$1"; }
cp -a /etc/vsftpd.conf /etc/vsftpd.conf.qa-orig
mkdir -p /srv/qa-ftp/pub /srv/qa-ftp/in /etc/vsftpd/qa-users
cat >/etc/vsftpd.conf <<'CONF'
listen=YES
anonymous_enable=YES
local_enable=YES
write_enable=YES
anon_root=/srv/qa-ftp/pub
anon_upload_enable=YES
anon_mkdir_write_enable=YES
anon_other_write_enable=YES
anon_world_readable_only=NO
xferlog_enable=NO
max_login_fails=40
delay_failed_login=0
ls_recurse_enable=YES
pasv_promiscuous=YES
port_promiscuous=YES
local_umask=000
user_config_dir=/etc/vsftpd/qa-users
secure_chroot_dir=/var/run/vsftpd/empty
CONF
printf 'local_root=/\n' >/etc/vsftpd/qa-users/dropper
printf 'local_root=/\n' >/etc/vsftpd/qa-users/viewer; chmod 666 /etc/vsftpd/qa-users/viewer
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(vsftpd)\nVSFTPD_USER_ROOTS=("dropper=/srv/qa-ftp/in")\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out" 2>&1)
C=/etc/vsftpd.conf
for kv in anon_upload_enable=NO anon_mkdir_write_enable=NO anon_other_write_enable=NO anon_world_readable_only=YES \
          xferlog_enable=YES max_login_fails=3 delay_failed_login=1 ls_recurse_enable=NO pasv_promiscuous=NO \
          port_promiscuous=NO local_umask=022; do
  eq "${kv%%=*}" "${kv#*=}" "$(get $C "${kv%%=*}")"
done
for kv in anonymous_enable=YES local_enable=YES write_enable=YES anon_root=/srv/qa-ftp/pub; do
  eq "kept ${kv%%=*}" "${kv#*=}" "$(get $C "${kv%%=*}")"
done
eq "dropper gets the README folder" /srv/qa-ftp/in "$(get /etc/vsftpd/qa-users/dropper local_root)"
eq "viewer left as is" / "$(get /etc/vsftpd/qa-users/viewer local_root)"
eq "viewer named in the end summary" 1 "$(grep -c 'qa-users/viewer gives viewer local_root=/.*VSFTPD_USER_ROOTS' "$CP_STATE_DIR/cp-warn-qa.txt" 2>/dev/null)"
eq "viewer file not writable by others" 644 "$(stat -c %a /etc/vsftpd/qa-users/viewer)"
# vsftpd reads the result: with a config error it exits at once instead of waiting for connections.
timeout 2 vsftpd $C >"$W/vs.out" 2>&1; eq "vsftpd accepts the file (still running at the timeout)" 124 $?
# VSFTPD_ANON_UPLOAD="yes" keeps an anonymous drop box.
sed -i 's/^anon_upload_enable=.*/anon_upload_enable=YES/' $C
printf 'VSFTPD_ANON_UPLOAD="yes"\n' >>"$W/config.conf"; CP_TS=qa2
(cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out2" 2>&1)
eq "drop box kept with VSFTPD_ANON_UPLOAD" YES "$(get $C anon_upload_enable)"
mv /etc/vsftpd.conf.qa-orig /etc/vsftpd.conf; rm -rf /etc/vsftpd/qa-users /srv/qa-ftp
echo "vsftpd-harden: $pass passed, $fail failed"; (( fail == 0 ))
