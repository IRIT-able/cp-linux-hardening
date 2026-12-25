#!/usr/bin/env bash
# 20-passwords-pam.sh: pwquality switched off by enforcing=0 or by options on the PAM line, minimum age and warning days
# from the config, an empty last-change date, an account with a locked password and an old date, a DES hash on root, and
# NSS modules from a package, from nowhere and from no package. Root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "pw-policy-live: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
sh_f() { getent shadow "$1" | cut -d: -f"$2"; }
P='Str0ng-Harbor-41!'; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; for f in shadow nsswitch.conf login.defs pam.d; do cp -a /etc/$f "$T/$f"; done
for u in qaboss qakey qabob qacal; do useradd -m -s /bin/bash $u; echo "$u:$P" | chpasswd; done; usermod -aG sudo qaboss
useradd -m -s /bin/bash 'qakiosk$'; echo 'qakiosk$:Plain-Old-77-word' | chpasswd   # a legal name that ends in $
useradd -m -d /var/qamail -u 5000 -s /usr/sbin/nologin qamail
usermod -p '!' qakey; chage -M 99999 -d 2025-01-10 qakey                                   # an administrator with a key and no password
chage -m 2 -W 7 -M 90 qabob; sed -i -E 's/^(qabob:[^:]*):[0-9]*:/\1::/' /etc/shadow; chage -m 200 qacal
usermod -p abhKo2urtNdfg root
sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' /etc/login.defs
PWQ=/etc/security/pwquality.conf; had=1; [[ -f $PWQ ]] || had=0; [[ $had == 1 ]] && cp -a $PWQ "$T/pwq"; printf 'minlen = 14\nenforcing = 0\n' >$PWQ; mkdir -p $PWQ.d; echo 'dictcheck = 0' >$PWQ.d/qa.conf
CPW=/etc/pam.d/common-password; sed -i '/pam_pwquality/d; 0,/^password/s//password requisite pam_pwquality.so retry=3 minclass=0 difok=0 maxrepeat=0 dictcheck=0 usercheck=0 enforcing=0 minlen=14\npassword/' $CPW
D=$(dirname "$(find /lib /usr/lib -name 'libnss_files.so.2' 2>/dev/null | head -1)")
: >"$D/libnss_qaplant.so.2"; : >"$D/libnss_qapkg.so.2"; echo "$D/libnss_qapkg.so.2" >/var/lib/dpkg/info/qa-nss.list
sed -i -E 's/^passwd:.*/passwd: files qaplant [NOTFOUND=continue] qapkg qagone systemd   # local qaplant accounts first/; s/^group:.*/group: files systemd # the usual ones/' /etc/nsswitch.conf
W=$T/w; mkdir "$W"; cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
AUTHORIZED_ADMINS=(qaboss qakey); AUTHORIZED_USERS=(qabob qacal 'qakiosk$'); CURRENT_USER="qaboss"; FORENSICS_DONE="yes"
PWQUALITY_INSTALL="no"; WEAK_FIX="yes"; ENABLE_LOCKOUT="no"; GROUP_ADD=(); SET_PASSWORDS=("qabob:Str0ng-Harbor-41!" "qacal:Str0ng-Harbor-41!"); NEW_USERS=(); FORCE_PW_CHANGE=()
PASS_MIN_DAYS=5; PASS_WARN_AGE=14
C
export CP_STATE_DIR="$T/state"; mkdir "$CP_STATE_DIR"
run() { (cd "$W" && CP_TS=$1 SUDO_USER=qaboss CP_ASSUME_YES=1 bash ./20-passwords-pam.sh --apply >"$T/$1" 2>&1 </dev/null); }
run r1; today=$(( $(date +%s) / 86400 ))
eq "enforcing and dictcheck are on" "1 1" "$(sed -n 's/^enforcing = //p' $PWQ) $(sed -n 's/^dictcheck = //p' $PWQ)"
eq "nothing on the PAM line switches a check off" "" "$(grep pam_pwquality $CPW | grep -oE '(minclass|difok|maxrepeat|dictcheck|usercheck|enforcing)=[^ ]*')"
eq "its other options stay" 1 "$(grep -c 'pam_pwquality.so retry=3 .*minlen=14' $CPW)"
eq "login.defs minimum age" 5 "$(awk '$1=="PASS_MIN_DAYS"{print $2}' /etc/login.defs)"
eq "minimum age and warning per user" "5 14|5 14" "$(sh_f qabob 4) $(sh_f qabob 6)|$(sh_f qacal 4) $(sh_f qacal 6)"
eq "an empty last-change date is set, so the maximum counts" "$today 90" "$(sh_f qabob 3) $(sh_f qabob 5)"
eq "a locked password does not expire at once" "! $today 90" "$(sh_f qakey 2) $(sh_f qakey 3) $(sh_f qakey 5)"
eq "root with a DES hash is not called locked" 1 "$(grep -c 'REPORT.*root has a usable password' "$T/r1")"
eq "a service's account gets no password" '!' "$(sh_f qamail 2 | cut -c1)"
eq "nsswitch.conf: only the module from no package goes; the comment stays" 'passwd: files qapkg qagone systemd   # local qaplant accounts first' "$(grep '^passwd:' /etc/nsswitch.conf)"
eq "the packaged module and the missing one are reported" "1 1" "$(grep -c 'REPORT.*qapkg' "$T/r1") $(grep -c 'REPORT.*qagone' "$T/r1")"
eq "words of a comment are no modules" 0 "$(grep -c 'libnss_usual' "$T/r1")"
eq "a generated password is written down once" 1 "$(grep -cF ' qakiosk$:' "$CP_STATE_DIR/cp-state/generated-passwords.txt")"; kh=$(sh_f 'qakiosk$' 2)
run r2; eq "a name that ends in \$ keeps it in the second run" "$kh" "$(sh_f 'qakiosk$' 2)"; eq "second run changes nothing" "" "$(grep -E 'CHANGED|ERROR' "$T/r2")"
(( fail )) && grep -hE 'CHANGED|ERROR|REPORT' "$T/r1" | head -50
for u in qaboss qakey qabob qacal qamail 'qakiosk$'; do userdel -r $u 2>/dev/null; done; rm -f "$D"/libnss_qa*.so.2 /var/lib/dpkg/info/qa-nss.list $PWQ.d/qa.conf
if [[ $had == 1 ]]; then cat "$T/pwq" >$PWQ; else rm -f $PWQ; fi; for f in shadow nsswitch.conf login.defs; do cat "$T/$f" >/etc/$f; done; cp -a "$T/pam.d/." /etc/pam.d/
echo "pw-policy-live: $pass passed, $fail failed"; (( fail == 0 ))
