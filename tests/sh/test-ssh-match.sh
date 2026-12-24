#!/usr/bin/env bash
# 30-ssh.sh: UsePAM, weak lines inside Match blocks, undo when sshd -t refuses. sshd is a stand-in that reads the two files, so
# this runs as root in a container (tests/run-tests.sh) without OpenSSH.
if (( EUID != 0 )); then echo "ssh-match: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; echo 'REQUIRED_SERVICES=(ssh)' >>"$W/config.conf"
mkdir -p "$W/fake" /etc/ssh/sshd_config.d
cat >"$W/fake/sshd" <<E
#!/bin/bash
[[ \$1 == -T ]] && cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config | awk 'tolower(\$1)=="match"{exit} !/^[ \t]*#/ && NF>1 && !(tolower(\$1) in s) {s[tolower(\$1)]=1; print tolower(\$1), tolower(\$2)}'
[[ -e $W/refuse && \$1 == -t && \$# == 1 ]] && ! grep -q '^    PermitRootLogin yes' /etc/ssh/sshd_config && { echo refused >&2; exit 1; }
exit 0
E
printf '#!/bin/sh\nexit 1\n' >"$W/fake/systemctl"; chmod 755 "$W"/fake/*
plant() {
cat >/etc/ssh/sshd_config <<'E'
UsePAM no
Ciphers aes256-ctr,3des-cbc,aes128-cbc,aes256-gcm@openssh.com
MACs hmac-md5
KexAlgorithms +diffie-hellman-group1-sha1,curve25519-sha256
HostKeyAlgorithms -ssh-dss
Match User qa
    PermitRootLogin yes
    PermitEmptyPasswords yes
    X11Forwarding yes
Match Group sftp
    PermitRootLogin no
    ForceCommand internal-sftp
E
printf 'MACs hmac-sha2-256,hmac-md5-96\n' >/etc/ssh/sshd_config.d/qa.conf
}
run() { (cd "$W" && PATH="$W/fake:$PATH" bash ./30-ssh.sh "$1" >"$W/$2" 2>&1); }
C=/etc/ssh/sshd_config
plant; cat $C /etc/ssh/sshd_config.d/* | md5sum >"$W/s"; run --audit audit; eq "audit changes nothing" "$(cat "$W/s")" "$(cat $C /etc/ssh/sshd_config.d/* | md5sum)"
run --apply out
eq "UsePAM" 1 "$(grep -cx 'UsePAM yes' $C)"
eq "Match: root and empty passwords out" 2 "$(grep -cE '^# disabled by cp scripts: +Permit(RootLogin|EmptyPasswords) yes' $C)"
eq "Match: other lines kept" 3 "$(grep -cE '^    (X11Forwarding yes|PermitRootLogin no|ForceCommand internal-sftp)' $C)"
eq "removal list kept" 1 "$(grep -cx 'HostKeyAlgorithms -ssh-dss' $C)"
run --apply out2; eq "second run changes nothing" 0 "$(grep -c '\[CHANGED\]' "$W/out2")"
plant; touch "$W/refuse"; run --apply out3
eq "refused by sshd -t: put back" 1 "$(grep -c '^    PermitRootLogin yes' $C)"
eq "earlier fixes of the same run survive the undo" 2 "$(grep -cE '^(UsePAM yes|PermitRootLogin no)$' $C)"
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" "$W/out3" | cut -c1-220 | head -40
rm -f /etc/ssh/sshd_config.d/qa.conf
echo "ssh-match: $pass passed, $fail failed"; (( fail == 0 ))
