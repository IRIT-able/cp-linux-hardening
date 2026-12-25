#!/usr/bin/env bash
# 80-permissions.sh: copies of /etc/shadow go (world-readable, readable by a group of people, or a user's own), the
# password files of services (htpasswd, mosquitto_passwd) and the toolkit's backups stay.
# Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "shadow-copies: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
there() { [[ -e $1 ]] && echo yes || echo no; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; echo 'FORENSICS_DONE="yes"' >>"$W/config.conf"
useradd -m qa1 2>/dev/null; useradd -m qa2 2>/dev/null; echo 'qa1:Summer2024x' | chpasswd; echo 'qa2:Winter2024x' | chpasswd
mkdir -p /etc/mosquitto /etc/apache2 /root/cp-backup/old/etc /var/www
printf 'u1:$7$101$c2FsdA==$aGFzaGhhc2g=\nu2:$7$101$c2FsdA==$aGFzaGhhc2g=\n' >/etc/mosquitto/passwd
printf 'u1:$2y$05$abcdefghijklmnopqrstuu\nu2:$2y$05$abcdefghijklmnopqrstuu\n' >/etc/apache2/.htpasswd
awk -F: '$2 ~ /^\$/ {print $1 ":" $2}' /etc/shadow >/etc/qa-web.users; echo 'auth_file=/etc/qa-web.users' >/etc/qa-web.conf   # the accounts' own hashes, in use
STAY=(/etc/mosquitto/passwd /etc/apache2/.htpasswd /etc/qa-web.users)
cp /etc/shadow /var/www/s1; cp /etc/shadow /usr/share/misc/s2; cp /etc/shadow /home/qa1/s3; chown qa1 /home/qa1/s3; cp /etc/shadow /etc/s4; chgrp users /etc/s4
awk -F: '$2 ~ /^\$/ {print $1 ":" $2}' /etc/shadow >/var/tmp/s5
GO=(/var/www/s1 /usr/share/misc/s2 /home/qa1/s3 /etc/s4 /var/tmp/s5)
chmod 644 "${STAY[@]}" /var/www/s1 /usr/share/misc/s2 /var/tmp/s5; chmod 600 /home/qa1/s3; chmod 640 /etc/s4
cp /etc/shadow /root/cp-backup/old/etc/shadow; chmod 644 /root/cp-backup/old/etc/shadow
# a rootless container's own account file belongs to the user
J=/home/qa1/.local/share/containers/storage/overlay/a/diff; mkdir -p $J/etc $J/usr/bin; cp /etc/passwd /etc/shadow $J/etc/; chmod 640 $J/etc/shadow; J2=${J/a\/diff/b/diff}; mkdir -p $J2/etc; cp /etc/shadow $J2/etc/   # a layer that holds only what changed
chown -R qa1 /home/qa1/.local
export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --audit >"$W/audit" 2>&1); eq "audit deletes nothing" yes "$(there /var/www/s1)"
(cd "$W" && CP_TS=qa bash ./80-permissions.sh --apply >"$W/out" 2>&1)
for f in "${STAY[@]}"; do eq "$f stays and is reported" "yes 1" "$(there "$f") $(grep -c "REPORT.*$f .*holds password hashes" "$W/out")"; done
for f in "${GO[@]}"; do eq "$f goes, copy kept" "no yes" "$(there "$f") $(there "$CP_STATE_DIR/cp-backup/qa$f")"; done
eq "a backup of the toolkit stays" yes "$(there /root/cp-backup/old/etc/shadow)"
eq "a container's account file stays, reported" "yes 1" "$(there $J/etc/shadow) $(grep -c "REPORT.*$J/etc/shadow .*another system" "$W/out")"
eq "... and so does one in a layer of its own" yes "$(there $J2/etc/shadow)"
eq "/etc/shadow stays" yes "$(there /etc/shadow)"
(( fail )) && grep -E 'hashes|ERROR|line [0-9]' "$W/out" | cut -c1-200
rm -rf "$W" "${STAY[@]}" /etc/qa-web.conf /root/cp-backup/old; userdel -r qa1 2>/dev/null; userdel -r qa2 2>/dev/null
echo "shadow-copies: $pass passed, $fail failed"; (( fail == 0 ))
