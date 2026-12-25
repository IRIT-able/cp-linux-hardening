#!/usr/bin/env bash
# 20-passwords-pam.sh: auth stacks that accept any password. The module's own judgement (pam_auth_sim) of stock and
# changed stacks offline; then each planted form in /etc/pam.d/common-auth of a container: afterwards the right password
# works and a wrong one does not, for real where pamtester is installed. Also half a lockout, options that switch a
# lockout off, and nullok with a blank password of one's own. Root in a container (tests/run-tests.sh).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
eval "$(sed -n '/^pam_auth_sim() {/,/^}/p; /^pam_auth_rebuild() {/,/^}/p' "$REPO/20-passwords-pam.sh")"
judge() { echo "$(pam_auth_sim "$1" wrong)/$(pam_auth_sim "$1" right)"; }
STOCK=$'auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\nauth\toptional\t\t\tpam_cap.so\naccount\trequired\tpam_unix.so'
SSS=$'auth [success=3 default=ignore] pam_unix.so\nauth [success=2 default=ignore] pam_sss.so use_first_pass\nauth [success=1 default=ignore] pam_ldap.so\nauth requisite pam_deny.so\nauth required pam_permit.so'
LOCK=$'auth requisite pam_faillock.so preauth\nauth [success=3 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth sufficient pam_faillock.so authsucc\nauth requisite pam_deny.so\nauth required pam_permit.so'
i=0; for s in "$STOCK" "$SSS" "$LOCK" $'auth sufficient pam_rootok.so\n@include common-auth' $'auth sufficient pam_unix.so\nauth required pam_deny.so'; do i=$((i+1)); echo "$s" >"$T/s"
  eq "stock form $i" "deny/grant" "$(judge "$T/s")"; eq "stock form $i is not rebuilt into another" "$s" "$( (( i < 4 )) && pam_auth_rebuild "$T/s" || cat "$T/s")"; done
# A module that checks a password of its own (virtual users) after pam_unix is no open door; one that checks nothing is.
for m in userdb mysql pgsql radius_auth; do printf 'auth sufficient pam_unix.so\nauth required pam_%s.so x=y\n' $m >"$T/s"; eq "pam_unix or pam_$m" "deny/grant" "$(judge "$T/s")"; done
for m in env nologin permit; do printf 'auth sufficient pam_unix.so\nauth required pam_%s.so\n' $m >"$T/s"; eq "pam_unix, then only pam_$m" "grant/grant" "$(judge "$T/s")"; done
if (( EUID != 0 )) || [[ ! -f /etc/pam.d/common-auth ]]; then echo "pam-auth-stack: $pass passed, $fail failed (the rest needs root in a container)"; exit $((fail > 0)); fi

CA=/etc/pam.d/common-auth; cp -a /etc/pam.d "$T/pam.d"; cp -a /etc/security/faillock.conf "$T/flc" 2>/dev/null
useradd -m -s /bin/bash qaboss; usermod -aG sudo qaboss; useradd -m -s /bin/bash qabob; useradd -m -s /bin/bash qaann
P='Str0ng-Harbor-41!'; for u in qaboss qabob qaann; do echo "$u:$P" | chpasswd; done
W=$T/w; mkdir "$W"; cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
AUTHORIZED_ADMINS=(qaboss qaann); AUTHORIZED_USERS=(qabob); CURRENT_USER="qaboss"; FORENSICS_DONE="yes"
PWQUALITY_INSTALL="no"; WEAK_FIX="no"; ENABLE_LOCKOUT="no"; GROUP_ADD=(); SET_PASSWORDS=(); NEW_USERS=(); FORCE_PW_CHANGE=()
C
export CP_STATE_DIR="$T/state"; mkdir "$CP_STATE_DIR"; n=0
mkdir "$T/stub"; printf '#!/bin/sh\nexit 1\n' >"$T/stub/python3"; chmod +x "$T/stub/python3"   # the password guesses: not the point here, and slow
run() { n=$((n+1)); (cd "$W" && PATH="$T/stub:$PATH" CP_TS=r$n SUDO_USER=qaboss CP_ASSUME_YES=1 bash ./20-passwords-pam.sh "${1:---apply}" >"$T/out" 2>&1 </dev/null); }
real() { # SERVICE: what libpam says, "" without pamtester
  command -v pamtester >/dev/null || return
  local r w; w=$(pamtester "$1" qabob authenticate <<<'not-it' >/dev/null 2>&1 && echo grant || echo deny); r=$(pamtester "$1" qabob authenticate <<<"$P" >/dev/null 2>&1 && echo grant || echo deny); echo "$w/$r"
}
check() { # LABEL BEFORE FILE SERVICE
  local r
  eq "$1: judged before" "$2" "$(judge "$3")"; r=$(real "$4"); [[ -z $r ]] || eq "$1: libpam agrees" "$2" "$r"
  [[ $1 == *none* ]] || run --audit; [[ $1 == *none* ]] || eq "$1: audit names it" 1 "$(grep -c "WOULD CHANGE.*${3##*/}.*password" "$T/out")"
  run; eq "$1: judged after" "deny/grant" "$(judge "$3")"; r=$(real "$4"); [[ -z $r ]] || eq "$1: libpam after" "deny/grant" "$r"
  run; eq "$1: second run" "" "$(grep -E '(CHANGED|ERROR).*(pam_permit|pam_deny|wrong password)' "$T/out")"
}
base() { cp -a "$T/pam.d/." /etc/pam.d/; sed -i 's/ nullok/ nodelay/' $CA; sed -i '/pam_cap/d' $CA; [[ ${1:-} == cap ]] && printf 'auth\toptional\tpam_cap.so\n' >>$CA; return 0; }
L=$(find /lib /usr/lib -name pam_permit.so 2>/dev/null | head -1)
for c in cap none; do
  base $c; sed -i 's/^\(auth.*requisite.*\)pam_deny.so/\1pam_permit.so/' $CA; check "pam_deny turned into pam_permit ($c)" grant/grant $CA sudo
  base $c; sed -i 's/^\(auth.*pam_deny.so\)/# \1/' $CA; check "pam_deny commented out ($c)" "$([[ $c == cap ]] && echo grant/grant || echo grant/deny)" $CA sudo
  base $c; sed -i 's/^auth.*requisite.*pam_deny.so/auth sufficient pam_permit.so/' $CA; check "pam_deny replaced ($c)" grant/grant $CA sudo
  base $c; sed -i "0,/^auth/s//auth [success=2 default=ignore] pam_permit.so\nauth/" $CA; check "a jump over pam_unix ($c)" "$(judge $CA)" $CA sudo
  base $c; sed -i "0,/^auth/s||auth sufficient $L\nauth|" $CA; check "a path before the module ($c)" grant/grant $CA sudo
  base $c; sed -i "0,/^auth/s//-auth sufficient pam_permit.so\nauth/" $CA; check "a dash before auth ($c)" grant/grant $CA sudo
  base $c; sed -i 's/success=1 default=ignore/success=1 default=1/' $CA; check "a failed pam_unix jumps on ($c)" grant/grant $CA sudo
  base $c; sed -i 's/success=1 default=ignore/success=2 default=ignore/; s/^auth.*requisite.*pam_deny.so/auth sufficient pam_permit.so\n&/' $CA; check "a line put in, the jump raised ($c)" grant/grant $CA sudo
done
base; sed -i "/pam_rootok/d; 0,/^@include/s||auth sufficient $L\n@include|" /etc/pam.d/su; check "su with a path" grant/grant /etc/pam.d/su su
base; sed -i "/pam_rootok/d; 0,/^@include/s||AUTH Sufficient pam_permit.so\n@include|" /etc/pam.d/su; check "su, in capitals" grant/grant /etc/pam.d/su su
base; run; eq "the stock files are fine" "1 0" "$(grep -c 'OK\] no auth stack accepts' "$T/out") $(grep -cE '(CHANGED|REPORT).*(wrong password|lets everyone|without a password)' "$T/out")"

if [[ -f /etc/security/faillock.conf ]]; then
  F=/etc/security/faillock.conf; sed -i 's/^ENABLE_LOCKOUT="no"/ENABLE_LOCKOUT="yes"/; s/ENABLE_LOCKOUT="no"/ENABLE_LOCKOUT="yes"/' "$W/config.conf"
  locks() { # "yes" when the right password is refused after LOCKOUT_DENY wrong ones, "" without pamtester
    command -v pamtester >/dev/null || return; local i; faillock --user qabob --reset 2>/dev/null
    for i in 1 2 3 4 5; do pamtester sudo qabob authenticate <<<'not-it' >/dev/null 2>&1; done
    if pamtester sudo qabob authenticate <<<"$P" >/dev/null 2>&1; then echo no; else echo yes; fi; faillock --user qabob --reset 2>/dev/null; }
  put() { sed 's/pam_unix.so/& nodelay/; s/pam_faillock.so [a-z]*/& nodelay/' <<<"$1" >$CA; cp "$T/flc" $F; }
  lk() { local r; eq "$1: stack" "deny/grant" "$(judge $CA)"; eq "$1: both lines" "1 1" "$(grep -c '^auth.*preauth' $CA) $(grep -c '^auth.*authfail' $CA)"; r=$(locks); [[ -z $r ]] || eq "$1: locks" yes "$r"; run; eq "$1: second run" "" "$(grep -E '\[LOCKOUT\] \[(CHANGED|ERROR)' "$T/out")"; }
  put "$LOCK"; echo 'fail_interval = 1' >>$F; run; eq "fail_interval raised" "fail_interval = 900" "$(grep '^fail_interval' $F)"; lk "fail_interval = 1"
  put "$LOCK"; sed -i 's/preauth nodelay/& deny=100 fail_interval=5/; s/authfail nodelay/& deny=3 unlock_time=1/' $CA; run
  eq "each line for itself" "deny=3 fail_interval=900|deny=3 unlock_time=900" "$(sed -n 's/.*preauth nodelay //p' $CA)|$(sed -n 's/.*authfail nodelay //p' $CA)"; lk "deny=100 before deny=3"
  put "$LOCK"; sed -i 's/authfail/authfail deny=4/' $CA; run; eq "a number on one line only: the file gets it too" "deny = 4" "$(grep '^deny' $F)"; lk "deny=4 on authfail only"
  echo 'deny = 1000' >"$T/other.conf"; put "$LOCK"; sed -i "s#\(preauth\|authfail\)#& conf=$T/other.conf#" $CA; run; eq "conf= gone" 0 "$(grep -c conf= $CA)"; lk "conf="
  put "$(grep -v authfail <<<"$LOCK" | grep -v authsucc | sed 's/success=3/success=1/')"; run; lk "only preauth"
  put "$(grep -v preauth <<<"$LOCK")"; run; lk "only authfail"
fi

# nullok and blank passwords
cp -a "$T/pam.d/." /etc/pam.d/; grep -q nullok $CA || sed -i 's/pam_unix.so/& nullok/' $CA
passwd -d qaboss >/dev/null; passwd -d qaann >/dev/null; rm -f "$CP_STATE_DIR"/cp-warn*; run
eq "nullok stays while one's own password is blank, and the summary says so" "1 1" "$(grep -c '^auth.*nullok' $CA) $(cat "$CP_STATE_DIR"/cp-warn* | grep -c 'BLANK password')"
eq "a blank administrator is locked and named (WEAK_FIX=no)" "! 1" "$(getent shadow qaann | cut -d: -f2 | cut -c1) $(cat "$CP_STATE_DIR"/cp-warn* | grep -c 'qaann is an administrator with a blank password')"
sed -i 's/WEAK_FIX="no"/WEAK_FIX="yes"/' "$W/config.conf"; passwd -d qaann >/dev/null; run
eq "... or gets a password that is written down" "\$6 1" "$(getent shadow qaann | cut -d: -f2 | cut -c1-2) $(grep -c ' qaann:' "$CP_STATE_DIR/cp-state/generated-passwords.txt")"
echo "qaboss:$P" | chpasswd; run; eq "nullok goes once a password is set" 0 "$(grep -c '^auth.*nullok' $CA)"
cp -a "$T/pam.d/." /etc/pam.d/; [[ -f $T/flc ]] && cp "$T/flc" /etc/security/faillock.conf
for u in qaboss qabob qaann; do userdel -r $u 2>/dev/null; done
echo "pam-auth-stack: $pass passed, $fail failed"; (( fail == 0 ))
