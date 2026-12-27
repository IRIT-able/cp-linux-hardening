#!/usr/bin/env bash
# 30-ssh.sh against the real sshd: certificate logins (more than one CA key, principals other than the account's own name),
# drop-ins read before sshd_config that switch the revocation list off or let ssh-rsa sign certificates, and a Match block read
# before a group's one that frees a member from the group's ChrootDirectory/ForceCommand. sshd -T -C says what each user gets.
# Runs as root in a container with openssh-server; systemctl is a stand-in.
if (( EUID != 0 )); then echo "ssh-gaps: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
if [[ ! -x /usr/sbin/sshd ]]; then
  { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server; } >/dev/null 2>&1
  [[ -x /usr/sbin/sshd ]] || { echo "SKIP ssh-gaps: openssh-server is not installed"; exit 0; }
fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX) || exit 1; cp -r "$REPO/." "$W/"; mkdir "$W/fake"
printf '#!/bin/bash\ncase "$*" in "cat ssh") printf "ExecStart=/usr/sbin/sshd -D \\$SSHD_OPTS\\n" ;; esac\nexit 0\n' >"$W/fake/systemctl"; chmod 755 "$W/fake/systemctl"
C=/etc/ssh/sshd_config; D=/etc/ssh/sshd_config.d; ssh-keygen -A >/dev/null 2>&1; cp $C "$W/stock"
for u in qa-one qa-two; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
getent group qa-sftp >/dev/null || groupadd qa-sftp; usermod -aG qa-sftp qa-two
fresh() { cp "$W/stock" $C; rm -rf $D /etc/ssh/qa-*; mkdir -p $D /run/sshd; }
run() { local o=$1; shift; { cat "$REPO/config.conf.example"; printf '%s\n' 'REQUIRED_SERVICES=(ssh)' "$@"; } >"$W/config.conf"
  (cd "$W" && CP_TS="$o" PATH="$W/fake:$PATH" bash ./30-ssh.sh --apply >"$W/$o" 2>&1); }
T() { local k=$1; shift; /usr/sbin/sshd -T "$@" 2>/dev/null | awk -v k="$k" '$1 == k { $1 = ""; print substr($0, 2) }'; }
U() { T "$1" -C "user=$2,host=,addr="; }
n() { grep -cE -- "$1" "$W/$2"; }

# ---- certificates: two CA keys, extra principals ----
fresh; ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/qa-ca1; ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/qa-ca2
cat /etc/ssh/qa-ca1.pub /etc/ssh/qa-ca2.pub >/etc/ssh/qa-cas.pub; mkdir -p /etc/ssh/qa-principals; printf 'qa-one\nqa-ops\n' >/etc/ssh/qa-principals/qa-one
printf 'TrustedUserCAKeys /etc/ssh/qa-cas.pub\nAuthorizedPrincipalsFile /etc/ssh/qa-principals/%%u\n' >$D/40-cert.conf
run c1
eq "two CA keys reported" 1 "$(n 'qa-cas.pub \(TrustedUserCAKeys\) holds 2 CA keys' c1)"
eq "a principal besides the account's own name reported" 1 "$(n 'certificates for qa-ops log in as qa-one' c1)"
cp /etc/ssh/qa-ca1.pub /etc/ssh/qa-cas.pub; printf 'qa-one\n' >/etc/ssh/qa-principals/qa-one; run c2
eq "one CA key, own name only: nothing reported" "0 0" "$(n 'holds [0-9]+ CA keys' c2) $(n 'certificates for' c2)"

# ---- a drop-in read first: revocation off, ssh-rsa for certificates, a second key store ----
fresh; : >/etc/ssh/qa-revoked; printf 'RevokedKeys /etc/ssh/qa-revoked\n' >>$C
printf 'RevokedKeys none\nCASignatureAlgorithms +ssh-rsa\nAuthorizedKeysFile .ssh/authorized_keys /var/lib/qa-keys/%%u\n' >$D/05-qa.conf
eq "before: the drop-in wins" "none yes" "$(T revokedkeys) $(T casignaturealgorithms | grep -qw ssh-rsa && echo yes || echo no)"
run d1
eq "revocation list in effect again" /etc/ssh/qa-revoked "$(T revokedkeys)"
eq "ssh-rsa no longer signs certificates" no "$(T casignaturealgorithms | tr ',' '\n' | grep -qx ssh-rsa && echo yes || echo no)"
eq "the extra key store is gone" ".ssh/authorized_keys .ssh/authorized_keys2" "$(T authorizedkeysfile)"
eq "sshd accepts it" 0 "$(/usr/sbin/sshd -t >/dev/null 2>&1; echo $?)"
s=$(cat $C $D/*); run d2; eq "second run changes nothing" "$s" "$(cat $C $D/*)"

# ---- a Match block before the group's frees one member ----
fresh; printf 'Match User qa-two\n    ForceCommand none\n    ChrootDirectory none\n    X11Forwarding no\nMatch Group qa-sftp\n    ChrootDirectory /srv/qa-sftp\n    ForceCommand internal-sftp\n' >>$C
eq "before: qa-two is free" "none none" "$(U chrootdirectory qa-two) $(U forcecommand qa-two)"
run m0 'SSH_MATCH_FREE=(qa-two)'
eq "SSH_MATCH_FREE: left alone" "none none" "$(U chrootdirectory qa-two) $(U forcecommand qa-two)"
run m1
eq "qa-two gets the group's chroot and command" "/srv/qa-sftp internal-sftp" "$(U chrootdirectory qa-two) $(U forcecommand qa-two)"
eq "the block's other lines stay" 1 "$(grep -c '^    X11Forwarding no' $C)"
eq "a user outside the group is not touched" "none none" "$(U chrootdirectory qa-one) $(U forcecommand qa-one)"
s=$(cat $C); run m2; eq "second run changes nothing" "$s" "$(cat $C)"
fresh
(( fail )) && grep -hE 'ERROR|command not found' "$W"/[cdm][0-9]
echo "ssh-gaps: $pass passed, $fail failed"; (( fail == 0 ))
