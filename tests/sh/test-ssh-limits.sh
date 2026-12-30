#!/usr/bin/env bash
# 30-ssh.sh: the limits as the real sshd reads them (sshd -T): AuthorizedKeysFile, MaxAuthTries, ClientAliveInterval (0 means
# never, so it is set), ClientAliveCountMax, LoginGraceTime, MaxSessions, RequiredRSASize. Runs as root in a container with
# openssh-server installed (systemctl is a stub).
if (( EUID != 0 )); then echo "ssh-limits: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v sshd >/dev/null || [[ -x /usr/sbin/sshd ]] || { echo "ssh-limits: openssh-server not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
C=/etc/ssh/sshd_config; B=/root/qa-sshd_config; cp -a $C $B
mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1
# RequiredRSASize is OpenSSH 9.1 and later: older sshd (8.9 on Ubuntu 22.04 and Mint 21) refuses the whole file with it.
rsa=0; /usr/sbin/sshd -t -o RequiredRSASize=2048 >/dev/null 2>&1 && rsa=1
printf '%s\n' 'AuthorizedKeysFile .ssh/authorized_keys /var/tmp/.k/%u' 'MaxAuthTries 8' 'ClientAliveInterval 0' 'ClientAliveCountMax 9' 'LoginGraceTime 300' 'MaxSessions 20' 'MaxStartups 1000:90:2000' 'X11UseLocalhost no' 'Ciphers aes256-ctr,aes128-cbc,chacha20-poly1305@openssh.com,3des-cbc' 'MACs hmac-sha2-256,hmac-md5,hmac-sha1-96,hmac-sha1,umac-64@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha2-512-etm@openssh.com' >>$C
(( rsa )) && echo 'RequiredRSASize 1024' >>$C
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(ssh)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out" 2>&1)
t() { /usr/sbin/sshd -T 2>/dev/null | awk -v k="$1" '$1==k {print $2}'; }
eq "sshd accepts the result" 0 "$(/usr/sbin/sshd -t >/dev/null 2>&1; echo $?)"
eq "MaxAuthTries" 3 "$(t maxauthtries)"
eq "ClientAliveInterval" 300 "$(t clientaliveinterval)"
eq "ClientAliveCountMax" 3 "$(t clientalivecountmax)"
eq "LoginGraceTime" 60 "$(t logingracetime)"
eq "MaxSessions" 4 "$(t maxsessions)"
eq "MaxStartups back to 10:30:100" 10:30:100 "$(t maxstartups)"
if (( rsa )); then eq "RequiredRSASize raised to 2048" 2048 "$(t requiredrsasize)"
else eq "no RequiredRSASize written for an sshd that does not know it" 0 "$(grep -ci '^[[:space:]]*RequiredRSASize' $C)"; fi
eq "X11UseLocalhost back to yes" yes "$(t x11uselocalhost)"
eq "PermitOpen none" none "$(t permitopen)"
eq "PermitListen none" none "$(t permitlisten)"
eq "Ciphers: CBC and 3DES gone, the rest in order" "aes256-ctr,chacha20-poly1305@openssh.com" "$(t ciphers)"
eq "MACs: MD5, SHA-1, truncated and umac-64 gone, encrypt-then-MAC first" "hmac-sha2-512-etm@openssh.com,hmac-sha2-256" "$(t macs)"
eq "KexAlgorithms: no SHA-1 group in effect" 0 "$(t kexalgorithms | tr ',' '\n' | grep -cE 'group1-sha1|group14-sha1|group-exchange-sha1')"
eq "AuthorizedKeysFile written out in the file" 1 "$(grep -cx 'AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2' $C)"
eq "AuthorizedKeysFile back to the user's .ssh" ".ssh/authorized_keys .ssh/authorized_keys2" "$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="authorizedkeysfile" {$1=""; sub(/^ /,""); print}')"
# A value already inside the limit is kept.
cp -a $B $C; printf 'ClientAliveInterval 120\n' >>$C
CP_TS=qa2; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out2" 2>&1)
eq "ClientAliveInterval 120 kept" 120 "$(t clientaliveinterval)"
(( rsa )) && eq "stock default (1024 in OpenSSH 9.x) also raised to 2048" 2048 "$(t requiredrsasize)"
eq "stock AuthorizedKeysFile kept" 0 "$(grep -c '^AuthorizedKeysFile' $C)"
# The README's own limits, stricter than the toolkit's: used; looser ones, or no number: the toolkit's stay.
cp -a $B $C; printf 'SSH_MAX_SESSIONS="3"\nSSH_LOGIN_GRACE="45"\n' >>"$W/config.conf"
CP_TS=qa3; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out3" 2>&1)
eq "SSH_MAX_SESSIONS=3: MaxSessions 3" 3 "$(t maxsessions)"
eq "SSH_LOGIN_GRACE=45: LoginGraceTime 45" 45 "$(t logingracetime)"
eq "... and sshd accepts it" 0 "$(/usr/sbin/sshd -t >/dev/null 2>&1; echo $?)"
CP_TS=qa4; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out4" 2>&1)
eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out4")"
cp -a $B $C; printf 'SSH_MAX_SESSIONS="8"\nSSH_LOGIN_GRACE="2m"\n' >>"$W/config.conf"
CP_TS=qa5; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out5" 2>&1)
eq "a looser README limit: MaxSessions 4 stays the most" 4 "$(t maxsessions)"
eq "no whole number: LoginGraceTime 60, and it is said" "60 1" "$(t logingracetime) $(grep -c 'SSH_LOGIN_GRACE="2m" is not a whole number' "$W/out5")"
# Only weak MACs in effect, or the stock list (with hmac-sha1 and umac-64 in it): what stays is umac-128 and the SHA-2 ones.
cp -a $B $C; printf 'MACs hmac-sha1,hmac-md5\n' >>$C
CP_TS=qa6; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out6" 2>&1)
eq "MACs: nothing strong in effect: the strong list" "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,umac-128@openssh.com" "$(t macs)"
cp -a $B $C; grep -viE '^[[:space:]]*macs[[:space:]]' $B >$C
CP_TS=qa7; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out7" 2>&1)
eq "MACs: the stock list loses SHA-1 and umac-64" "0 0 1" "$(t macs | tr ',' '\n' | grep -c sha1) $(t macs | tr ',' '\n' | grep -c umac-64) $(t macs | tr ',' '\n' | grep -c 'hmac-sha2-256-etm')"
CP_TS=qa8; (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out8" 2>&1)
eq "MACs: a second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out8")"
mv $B $C
echo "ssh-limits: $pass passed, $fail failed"; (( fail == 0 ))
