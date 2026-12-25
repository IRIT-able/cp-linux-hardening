#!/usr/bin/env bash
# 110-apps-desktop.sh: vsftpd's file is read as vsftpd reads it (TRUE, 1, leading spaces, anonymous logins when nothing is set,
# a umask of 0), and anonymous visitors keep the README's folder when FTP_ANON_ROOT is another one. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-vsftpd: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
# vsftpd "starts" unless its file has a line the test calls bad
printf '#!/bin/sh\n[ "$1" = is-active ] && grep -q "^qa_refuse" /etc/vsftpd.conf && grep -q "^xferlog_enable=YES" /etc/vsftpd.conf && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
F=/etc/vsftpd.conf; [[ -f $F ]] && cp -a $F "$W/orig"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(vsftpd)\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
get() { awk -v k="$1" '{ sub(/^[ \t]+/, ""); i = index($0, "="); if (substr($0, 1, i - 1) == k) v = substr($0, i + 1) } END { print v }' $F; }
printf 'anonymous_enable=TRUE\nwrite_enable=YES\nanon_upload_enable=1\nanon_mkdir_write_enable=TRUE\n anon_other_write_enable=true\nxferlog_enable=1\nanon_umask=0\nlocal_umask=0\nanon_root=/srv/qa-ftp\n' >$F
run q1 ''
eq "anonymous uploads off in every spelling" "NO NO NO" "$(get anon_upload_enable) $(get anon_mkdir_write_enable) $(get anon_other_write_enable)"
eq "umask 0" "022 022" "$(get anon_umask) $(get local_umask)"
eq "settings that were right are left as written" "TRUE 1" "$(get anonymous_enable) $(get xferlog_enable)"
s=$(cat $F); run q2 ''; eq "second run changes nothing" "$s 0" "$(cat $F) $(grep -c 'CHANGED\] vsftpd' "$W/out")"
printf 'write_enable=YES\nanon_upload_enable=YES\n' >$F; run q3 ''
eq "no anonymous_enable line means anonymous logins: uploads off" NO "$(get anon_upload_enable)"
printf 'anonymous_enable=NO\nlocal_enable=YES\n anonymous_enable=YES\n' >$F; run q4 'FTP_MODE="local"'
eq "an indented line counts" 0 "$(grep -c 'anonymous_enable=YES' $F)"
mkdir -p /srv/qa-ftp /var/qa-anon; echo list >/srv/qa-ftp/prices.txt; A='FTP_MODE="anonymous-only"
FTP_ROOT="/srv/qa-ftp"
FTP_ANON_ROOT="/var/qa-anon"'
plant() { printf 'anonymous_enable=YES\nlocal_enable=NO\nanon_root=/srv/qa-ftp\n' >$F; }
plant; run q5 "$A"; eq "an empty folder of that name becomes the link" "list" "$(cat "$(get anon_root)/prices.txt" 2>&1)"
eq "anon_root is the name asked for" /var/qa-anon "$(get anon_root)"
rm -rf /var/qa-anon; mkdir /var/qa-anon; echo other >/var/qa-anon/notes.txt; plant; run q6 "$A"
eq "a folder with other files is left, the README's folder is served" "/srv/qa-ftp other" "$(get anon_root) $(cat /var/qa-anon/notes.txt)"
eq "and named at the end of the run" 1 "$(grep -c '/var/qa-anon (FTP_ANON_ROOT)' "$W/st/cp-warn-q6.txt")"
printf 'qa_refuse=1\nanonymous_enable=NO\n' >$F; s=$(cat $F); run q7 ''; eq "vsftpd does not start: put back" "$s" "$(cat $F)"
rm -rf /srv/qa-ftp /var/qa-anon $F; [[ -f $W/orig ]] && mv "$W/orig" $F
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-vsftpd: $pass passed, $fail failed"; (( fail == 0 ))
