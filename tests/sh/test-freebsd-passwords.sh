#!/usr/bin/env bash
# freebsd/20-passwords-pam.sh from start to end on a stand-in FreeBSD (freebsd/tests/standin.bash): whose password may be
# changed, nullok while an account that is kept has an empty password, DES hashes, and PAM files in both folders.
if (( EUID != 0 )); then echo "freebsd-passwords: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-passwords: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17); HW=$(bsd_hash password); touch /usr/lib/pam_passwdqc.so
hash_of() { awk -F: -v u="$1" '$1==u{print $2}' /etc/master.passwd; }; said() { grep -c -- "$1" "$W/out"; }
u() { echo "$1:$2:$3:$3::0:0:$1:/home/$1:/bin/sh"; }
P=/etc/pam.d; L=/usr/local/etc/pam.d
pam() { rm -f $P/* $L/*
  printf 'auth\trequired\tpam_unix.so\tno_warn try_first_pass nullok\naccount\trequired\tpam_unix.so\npassword\trequired\tpam_unix.so\tno_warn try_first_pass\n' >$P/system
  printf 'password\trequired\tpam_unix.so\tno_warn try_first_pass nullok\n' >$P/passwd
  printf 'auth\trequired\tpam_unix.so\tno_warn try_first_pass\naccount\trequired\tpam_unix.so\npassword\trequired\tpam_unix.so\tno_warn try_first_pass\n' >$P/sshd
  printf 'auth\tsufficient\tpam_rootok.so\tno_warn\nauth\tinclude\tsystem\naccount\tinclude\tsystem\n' >$P/su; }
nullok() { grep -lE '^[^#]*nullok' $P/* $L/* 2>/dev/null | wc -l; }
printf 'default:\\\n\t:passwd_format=sha512:\\\n\t:umask=022:\n' >/etc/login.conf
conf=('AUTHORIZED_ADMINS=(anna dora)' 'AUTHORIZED_USERS=(bert)' 'CURRENT_USER="anna"')

# ---------- whose password ----------
pam; bsd_accounts "$(u anna "$HW" 1001)" "$(u bert "$H" 1002)"; bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(bert)' 'CURRENT_USER=""' 'SET_PASSWORDS=("bert:Some-long-pw-17")' 'FORCE_PW_CHANGE=(bert)'
bsd_run 20-passwords-pam apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "own account unknown: no password changes" "$HW $H" "$(hash_of anna) $(hash_of bert)"; eq "... and the student is told" 1 "$(( $(said 'CURRENT_USER in config.conf') > 0 ))"
bsd_config; bsd_run 20-passwords-pam apply; eq "no user lists: no password changes" "$HW $H" "$(hash_of anna) $(hash_of bert)"
bsd_config "${conf[@]}"; bsd_run 20-passwords-pam apply; eq "own password stays, a user's is replaced" "same new" "$([[ $(hash_of anna) == "$HW" ]] && echo same) $([[ $(hash_of bert) != "$H" ]] && echo new)"

# ---------- DES hashes ----------
D=$(perl -e 'print crypt("password","ab")'); D2=$(perl -e 'print crypt("Qx7-tr1n","cd")')
bsd_accounts "$(u anna "$H" 1001)" "$(u bert "$D" 1002)" "$(u dora "$D2" 1003)"; bsd_run 20-passwords-pam apply
# shellcheck disable=SC2016
eq "a user's DES hash goes" '$6$' "$(hash_of bert | cut -c1-3)"; eq "an administrator's unguessed one is reported" "$D2 1" "$(hash_of dora) $(said 'REPORT.*dora: password stored as a DES hash')"
bsd_accounts "$(u anna "$H" 1001)" "$(u dora "$D" 1003)"; bsd_run 20-passwords-pam apply; eq "an administrator's guessable one goes" 1 "$(said "CHANGED.*dora.*has the password 'password'")"

# ---------- nullok ----------
pam; cp $P/system $L/qa-app; bsd_accounts "$(u anna "" 1001)" "$(u bert "$H" 1002)"; bsd_run 20-passwords-pam apply
eq "own password empty: nullok stays, with a warning" "3 1" "$(nullok) $(said 'anna: EMPTY password')"
bsd_accounts "$(u anna "$H" 1001)" "$(u bert "" 1002)"; bsd_run 20-passwords-pam apply
eq "a user's empty password is replaced: nullok goes everywhere" "0 new" "$(nullok) $([[ -n $(hash_of bert) ]] && echo new)"
pam; bsd_config "${conf[@]}" 'WEAK_PW_FIX="no"'; bsd_accounts "$(u anna "$H" 1001)" "$(u bert "" 1002)"; bsd_run 20-passwords-pam apply; eq "a user keeps an empty password (WEAK_PW_FIX=no): nullok stays" "2" "$(nullok)"

# ---------- password quality, pam_permit, pam_exec ----------
bsd_config "${conf[@]}"; pam; echo /bin/sh >>"$W/pkgfiles"; echo /usr/local/bin/qa-pkg >>"$W/pkgfiles"; mkdir -p /usr/local/bin
printf 'auth\tsufficient\tpam_permit.so\nauth\trequired\tpam_unix.so\tnullok\naccount\tinclude\tsystem\n' >$L/sudo
cp $L/sudo $L/sudo.default
printf 'auth\tsufficient\t/usr/lib/pam_permit.so.6\nauth\trequired\tpam_unix.so\naccount\trequired\tpam_unix.so\n' >$P/login
printf 'auth\trequired\tpam_permit.so\naccount\trequired\tpam_unix.so\n' >$P/other
printf 'auth\tsufficient\tpam_unix.so\nauth\trequired\tpam_permit.so\naccount\trequired\tpam_unix.so\n' >$P/xdm
printf 'auth\trequired\tpam_permit.so\naccount\trequired\tpam_unix.so\nsession\trequired\tpam_permit.so\n' | tee $L/lightdm-greeter $L/lightdm-autologin >$L/qa-kiosk
printf 'auth\trequired\tpam_unix.so\nauth\toptional\tpam_exec.so /bin/sh /var/tmp/.x.sh\nauth\toptional\tpam_exec.so /bin/sh /usr/local/bin/qa-pkg\naccount\trequired\tpam_unix.so\n' >$P/ftpd
bsd_accounts "$(u anna "$H" 1001)" "$(u bert "$H" 1002)"
cat $P/* $L/* | md5sum >"$W/s"; bsd_run 20-passwords-pam audit; eq "audit changes nothing, and says what it would do" "$(cat "$W/s") yes" "$(cat $P/* $L/* | md5sum) $(grep -q WOULD "$W/out" && echo yes)"
bsd_run 20-passwords-pam apply
a() { grep -E '^auth' "$1" | tr -s '\t ' ' ' | paste -sd'|'; }
eq "sudo's own policy" "auth required pam_unix.so" "$(a $L/sudo)"; eq "a sample is no service" 1 "$(grep -c '^auth.*pam_permit' $L/sudo.default)"
eq "pam_permit by full path" "auth required pam_unix.so" "$(a $P/login)"
eq "required pam_permit as the only check" "auth required pam_unix.so no_warn try_first_pass" "$(a $P/other)"
eq "required pam_permit after a sufficient check" "auth sufficient pam_unix.so|auth required pam_unix.so no_warn try_first_pass" "$(a $P/xdm)"
eq "greeter and automatic login stay" 2 "$(cat $L/lightdm-* | grep -c '^auth.*pam_permit')"; eq "another program's: only reported" "1 1" "$(grep -c '^auth.*pam_permit' $L/qa-kiosk) $(said 'REPORT.*qa-kiosk lets authentication through')"
eq "su's rootok line stays" 1 "$(grep -c '^auth.*pam_rootok' $P/su)"
eq "pam_exec through sh: the script counts" "auth required pam_unix.so|auth optional pam_exec.so /bin/sh /usr/local/bin/qa-pkg" "$(a $P/ftpd)"
eq "password quality for passwd, console and SSH logins" 3 "$(grep -lE '^password.*pam_passwdqc' $P/passwd $P/system $P/sshd | wc -l)"
KEEP_STATE=1 bsd_run 20-passwords-pam apply; eq "second run changes nothing" "" "$(grep '\[CHANGED\]' "$W/out")"

# ---------- login-backoff ----------
bsd_config "${conf[@]}"; lc() { printf 'default:\\\n\t:passwd_format=sha512:\\\n\t:umask=022:%b\n' "$1" >/etc/login.conf; }
bk() { grep -oE 'login-backoff=[0-9]+' /etc/login.conf | head -1; }
lc ''; bsd_run 20-passwords-pam apply; eq "login-backoff unset (3): left alone" "" "$(bk)"
lc '\\\n\t:login-backoff=10:'; bsd_run 20-passwords-pam apply; eq "login-backoff raised to 10: lowered to 3" "login-backoff=3" "$(bk)"
lc '\\\n\t:login-backoff=4:'; bsd_config "${conf[@]}" 'LOGIN_BACKOFF=5'; bsd_run 20-passwords-pam apply; eq "within LOGIN_BACKOFF: kept" "login-backoff=4" "$(bk)"
lc '\\\n\t:login-backoff=10:'; bsd_config "${conf[@]}" 'LOGIN_CONF_FIX="no"'; bsd_run 20-passwords-pam apply; eq "LOGIN_CONF_FIX=no: only reported" "login-backoff=10 1" "$(bk) $(said 'REPORT.*login-backoff is 10')"
lc ''; bsd_config "${conf[@]}"
(( fail )) && [[ -n ${QA_SHOW:-} ]] && cat "$W/out"
echo "freebsd-passwords: $pass passed, $fail failed"; (( fail == 0 ))
