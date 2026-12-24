#!/usr/bin/env bash
# 10-users.sh and 20-passwords-pam.sh: sudo rules for whole groups, nopasswdlogin, admin-only groups, hashes in /etc/passwd
# and /etc/group, pam_unix md5, umask lines, INACTIVE and TMOUT. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "login-accounts: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for u in qaboss qaann qabob; do useradd -m -s /bin/bash $u; echo "$u:Gr8t-Orchard-$u-7!" | chpasswd; done
usermod -aG sudo qaboss; for g in qahelp qaops qadesk nopasswdlogin; do groupadd -f $g; done
usermod -aG qahelp,nopasswdlogin,shadow qabob; usermod -aG qaops qaboss; usermod -aG nopasswdlogin,qadesk qaann; usermod -aG nopasswdlogin qaboss
useradd -r -s /usr/sbin/nologin qasvc 2>/dev/null; usermod -aG shadow qasvc
mkdir -p /etc/sudoers.d
printf '%%qahelp ALL=(ALL:ALL) ALL\n%%qaops ALL=(ALL) ALL\n%%qadesk ALL=(ALL) NOPASSWD: ALL\nALL ALL=(ALL) ALL\nDefaults rootpw\n' >/etc/sudoers.d/qa; chmod 440 /etc/sudoers.d/qa
hash=$(getent shadow qabob | cut -d: -f2); sed -i "s|^qabob:x:|qabob:$hash:|" /etc/passwd; sed -i 's|^qahelp:x:|qahelp:$6$abc$xyz:|' /etc/group
sed -E -i 's/^([^#]*pam_unix\.so.*)(yescrypt|sha512)/\1md5/' /etc/pam.d/common-password
printf 'umask 000\n' >>/etc/profile; printf '    umask 002 # shared\numask 022\numask 077\numask 007\n' >/home/qaann/.bash_profile; cp /etc/default/useradd /root/useradd.qa 2>/dev/null
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'E'
AUTHORIZED_ADMINS=(qaboss); AUTHORIZED_USERS=(qaann qabob); CURRENT_USER="qaboss"; SUDO_GROUPS_KEEP=(qadesk)
FORENSICS_DONE="yes"; PWQUALITY_INSTALL="no"; GROUPS_CREATE=(); GROUP_ADD=(); NEW_USERS=(); SET_PASSWORDS=(); FORCE_PW_CHANGE=()
E
run() { (cd "$W" && SUDO_USER=qaboss CP_ASSUME_YES=1 bash "./$1" "$2" >>"$W/$3" 2>&1 </dev/null); }
state() { md5sum /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers.d/qa /etc/profile /home/qaann/.bash_profile /etc/pam.d/common-password; ls /etc/profile.d; }
state >"$W/s"; run 10-users.sh --audit audit; run 20-passwords-pam.sh --audit audit; eq "audit changes nothing" "" "$(state | diff "$W/s" -)"
run 10-users.sh --apply out; run 20-passwords-pam.sh --apply out
S=/etc/sudoers.d/qa; act() { grep -Ev '^#' $S; }
eq "group with a non-administrator" 0 "$(act | grep -c '^%qahelp')"; eq "group of administrators stays" 1 "$(act | grep -c '^%qaops')"
eq "SUDO_GROUPS_KEEP stays" 1 "$(act | grep -c '^%qadesk')"; eq "rule for everyone" 0 "$(act | grep -c '^ALL')"; eq "rootpw gone" 0 "$(act | grep -c rootpw)"
eq "sudoers valid" 0 "$(visudo -c >/dev/null 2>&1; echo $?)"
in_g() { id -nG "$1" | tr ' ' '\n' | grep -cx "$2"; }
eq "nopasswdlogin: others out" "0 0" "$(in_g qabob nopasswdlogin) $(in_g qaann nopasswdlogin)"; eq "nopasswdlogin: own account reported" 1 "$(in_g qaboss nopasswdlogin)"
eq "shadow group: user out" 0 "$(in_g qabob shadow)"; eq "shadow group: service account kept" 1 "$(in_g qasvc shadow)"
eq "hash out of /etc/passwd" x "$(awk -F: '$1=="qabob"{print $2}' /etc/passwd)"; eq "hash out of /etc/group" 0 "$(grep -c '^qahelp:\$' /etc/group)"; eq "no group password left" 0 "$(grep -c '^qahelp:\$' /etc/gshadow)"
eq "pam_unix hash" 1 "$(grep -Ec '^[^#]*pam_unix\.so.*[[:space:]]yescrypt([[:space:]]|$)' /etc/pam.d/common-password)"; eq "no md5" 0 "$(grep -Ec '^[^#]*pam_unix\.so.*md5' /etc/pam.d/common-password)"
eq "umask in /etc/profile" 'umask 027' "$(grep '^umask' /etc/profile)"
eq "umask in a home: weak one only" '    umask 027 # shared|umask 022|umask 077|umask 007|' "$(tr '\n' '|' </home/qaann/.bash_profile)"
eq "INACTIVE" INACTIVE=30 "$(useradd -D | grep INACTIVE)"
eq "idle shell" 900 "$(bash -c '. /etc/profile.d/cp-idle-shell.sh; echo $TMOUT')"
eq "existing accounts get no inactive limit" "never never never" "$(for u in qaboss qaann qabob; do chage -l $u | sed -n 's/^Password inactive.*: //p'; done | tr '\n' ' ' | sed 's/ $//')"
run 10-users.sh --apply out2; run 20-passwords-pam.sh --apply out2
eq "second run changes nothing" "" "$(grep '\[CHANGED\]' "$W/out2")"
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" | head -60
rm -f /etc/sudoers.d/qa /etc/profile.d/cp-idle-shell.sh; sed -i '/^umask 027$/d' /etc/profile; [[ -f /root/useradd.qa ]] && mv /root/useradd.qa /etc/default/useradd
for u in qaboss qaann qabob qasvc; do userdel -r $u 2>/dev/null; done; for g in qahelp qaops qadesk nopasswdlogin; do groupdel $g 2>/dev/null; done
echo "login-accounts: $pass passed, $fail failed"; (( fail == 0 ))
