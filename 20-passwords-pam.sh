#!/usr/bin/env bash
# 20-passwords-pam.sh - account lockout, null passwords, password length/history, ageing, password changes.
# Catalog: "Passwords & PAM", "Login / lockout policy".
# Order matters: pam-auth-update runs before any hand edit of /etc/pam.d/common-*.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "PAM" "$@"

CA=/etc/pam.d/common-auth
CPW=/etc/pam.d/common-password

# ---------- account lockout (pam_faillock via pam-auth-update) ----------
CP_CAT="LOCKOUT"
section "Account lockout"
write_profile() { # name, content
  local f=/usr/share/pam-configs/$1
  if [[ -e $f ]]; then echo "$f already exists, left as it is"; return 0; fi
  printf '%b' "$2" >"$f"
}
install_faillock() {
  local profiles=(faillock faillock_notify) f
  for f in /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session; do backup_file "$f"; done
  if (( IS_MINT )); then
    # Recipe from the Mint 21 training keys (three profiles).
    write_profile faillock 'Name: Lockout on failed logins\nDefault: no\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n' || return 1
    write_profile faillock_reset 'Name: Reset lockout on success\nDefault: no\nPriority: 0\nAuth-Type: Additional\nAuth:\n\trequired\tpam_faillock.so authsucc\n' || return 1
    write_profile faillock_notify 'Name: Notify on account lockout\nDefault: no\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\n' || return 1
    profiles+=(faillock_reset)
  else
    # Recipe from the Ubuntu 22 Training Round 2 key (two profiles).
    write_profile faillock 'Name: Enforce failed login attempt counter\nDefault: no\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n\tsufficient\tpam_faillock.so authsucc\n' || return 1
    write_profile faillock_notify 'Name: Notify on failed login attempts\nDefault: no\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\n' || return 1
  fi
  DEBIAN_FRONTEND=noninteractive pam-auth-update --enable "${profiles[@]}" || return 1
  if ! grep -q 'pam_faillock\.so' "$CA" || ! pam_sane "$CA"; then
    echo "pam-auth-update did not produce a usable common-auth; restoring the backup"
    cp -a "$CP_BACKUP$CA" "$CA"
    return 1
  fi
}
if grep -Eq '^[^#]*pam_faillock\.so' "$CA"; then
  ok "pam_faillock is in $CA"
elif [[ -z $(find /lib /usr/lib -name pam_faillock.so 2>/dev/null | head -1) ]]; then
  report "pam_faillock.so is not on this system - no lockout policy can be set this way"
elif [[ ${ENABLE_LOCKOUT,,} == no ]]; then
  skip "lockout policy not configured (ENABLE_LOCKOUT=no)"
elif ! is_apply; then
  would "add pam_faillock profiles in /usr/share/pam-configs and enable them with pam-auth-update (asks first; test on a snapshot)"
elif [[ ${ENABLE_LOCKOUT,,} == yes ]] || confirm_strict "Enable account lockout (pam_faillock)? A mistake here can block every login. Is a second root shell open?"; then
  fix "enable pam_faillock lockout via pam-auth-update" install_faillock
  info "locked out by accident?  faillock --user NAME --reset"
fi

# /etc/security/faillock.conf (read by pam_faillock): lock after LOCKOUT_DENY failures, for 15 minutes. Only made
# stricter; written whether or not the PAM profile is on yet, since scoring checks read the file.
FLC=/etc/security/faillock.conf
if [[ -f $FLC ]]; then
  flc_get() { awk -F= -v k="$1" '{ sub(/#.*/,"") } { gsub(/[[:space:]]/,"",$1); gsub(/[[:space:]]/,"",$2) } $1==k {v=$2} END{print v}' "$FLC"; }
  flc_set() { backup_file "$FLC"  # every active line (the last one counts); else the first commented one; else appended
    if grep -Eq "^[[:space:]]*$1[[:space:]]*=" "$FLC"; then sed -E -i "s/^[[:space:]]*$1[[:space:]]*=.*/$1 = $2/" "$FLC"
    elif grep -Eq "^[[:space:]]*#[[:space:]]*$1[[:space:]]*=" "$FLC"; then sed -E -i "0,/^[[:space:]]*#[[:space:]]*$1[[:space:]]*=.*/s//$1 = $2/" "$FLC"
    else nl_end "$FLC"; printf '%s = %s\n' "$1" "$2" >>"$FLC"; fi; }
  cur=$(flc_get deny)
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= LOCKOUT_DENY )); then ok "$FLC: deny = $cur"
  else fix "$FLC: deny = $LOCKOUT_DENY (was ${cur:-unset})" flc_set deny "$LOCKOUT_DENY"; fi
  # unlock_time: LOCKOUT_UNLOCK seconds (900 unless the README asks for longer); 0 (an admin must unlock) is kept.
  ul=${LOCKOUT_UNLOCK:-900}; [[ $ul =~ ^[0-9]+$ ]] || ul=900
  cur=$(flc_get unlock_time)
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur == 0 || cur >= ul )); then ok "$FLC: unlock_time = $cur"
  else fix "$FLC: unlock_time = $ul (was ${cur:-unset})" flc_set unlock_time "$ul"; fi
fi
# deny= on a pam_faillock.so line wins over faillock.conf: one larger than LOCKOUT_DENY is lowered.
for f in "$CA" /etc/pam.d/common-account; do
  [[ -f $f ]] || continue
  cur=$(awk '/^[[:space:]]*#/ {next} /pam_faillock\.so/ {for (i=1;i<=NF;i++) if ($i ~ /^deny=/) v=substr($i,6)} END{print v}' "$f")
  [[ $cur =~ ^[0-9]+$ ]] && (( cur > LOCKOUT_DENY || cur == 0 )) &&
    fix "$f: deny=$LOCKOUT_DENY on pam_faillock.so (was $cur)" safe_sed "$f" pam_sane "/^[^#]*pam_faillock\.so/ s/deny=[0-9]+/deny=$LOCKOUT_DENY/"
  # unlock_time= on the line wins over faillock.conf too: a shorter lock is raised to LOCKOUT_UNLOCK.
  ul=${LOCKOUT_UNLOCK:-900}; [[ $ul =~ ^[0-9]+$ ]] || ul=900
  cur=$(awk '/^[[:space:]]*#/ {next} /pam_faillock\.so/ {for (i=1;i<=NF;i++) if ($i ~ /^unlock_time=/) v=substr($i,13)} END{print v}' "$f")
  [[ $cur =~ ^[0-9]+$ ]] && (( cur != 0 && cur < ul )) &&
    fix "$f: unlock_time=$ul on pam_faillock.so (was $cur)" safe_sed "$f" pam_sane "/^[^#]*pam_faillock\.so/ s/unlock_time=[0-9]+/unlock_time=$ul/"
done

# ---------- null passwords ----------
CP_CAT="PAM"
section "Authentication that lets anyone in (pam_permit)"
# "auth sufficient pam_permit.so" ends the auth stack with success: su/sudo/login without a password. Stock stacks only
# use pam_permit as "required" after pam_deny. Scored on practice images (su). Commented out, pam_sane-checked.
npp=0
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do
    npp=$((npp+1))
    if [[ ${PAM_PERMIT_FIX,,} == no ]]; then report "$f lets authentication through without a password: $l"; continue; fi
    fix "$f: comment out '$l' (authentication succeeds without a password)" safe_sed "$f" pam_sane \
      's/^([[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+pam_permit\.so.*)$/# disabled by cp scripts: \1/'
  done < <(grep -E '^[[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+pam_permit\.so' "$f")
done
# pam_listfile "sense=allow" marked sufficient: every user named in the list signs in with ANY password.
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do
    npp=$((npp+1))
    if [[ ${PAM_PERMIT_FIX,,} == no ]]; then report "$f lets listed users in without a password: $l"; continue; fi
    fix "$f: comment out '$l' (users in its list sign in with any password)" safe_sed "$f" pam_sane \
      's/^([[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+pam_listfile\.so.*sense=allow.*)$/# disabled by cp scripts: \1/'
  done < <(grep -E '^[[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+pam_listfile\.so.*sense=allow' "$f")
done
# "auth sufficient pam_wheel.so trust" (su): members of the group (wheel, or group=NAME) become root with no password at
# all (pam_wheel(8) "trust"). Commented out; the plain "auth required pam_wheel.so" that limits su to a group stays.
pwt_ere='^[[:space:]]*auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+pam_wheel\.so([[:space:]].*)?[[:space:]]trust([[:space:]]|$)'
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do
    npp=$((npp+1))
    if [[ ${PAM_PERMIT_FIX,,} == no ]]; then report "$f lets a group become root without a password: $l"; continue; fi
    fix "$f: comment out '$l' (pam_wheel trust: a group gets root with no password)" safe_sed "$f" pam_sane \
      "s/^(${pwt_ere#^}.*)$/# disabled by cp scripts: \\1/"
  done < <(grep -E "$pwt_ere" "$f")
done
(( npp )) || ok "no auth stack ends with pam_permit"
# "auth sufficient pam_succeed_if.so ... user ingroup NAME" lets that group in with any password.
for f in /etc/pam.d/*; do
  [[ -f $f ]] || continue
  while IFS= read -r l; do
    npp=$((npp+1))
    if [[ ${PAM_PERMIT_FIX,,} == no ]]; then report "$f lets a group in without a password: $l"; continue; fi
    fix "$f: comment out '$l' (a group signs in with any password)" safe_sed "$f" pam_sane \
      's/^([[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_succeed_if\.so.*)$/# disabled by cp scripts: \1/'
  done < <(grep -E '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_succeed_if\.so' "$f")
done

section "Null passwords, minimum length, history"
if grep -Eq '^[^#]*pam_unix\.so.*\bnullok' "$CA"; then
  fix "remove nullok from pam_unix.so in $CA" safe_sed "$CA" pam_sane '/^[^#]*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?\b//g'
else
  ok "no nullok on pam_unix.so in $CA"
fi

# ---------- minimum length (pam_pwquality if present, and pam_unix) and history ----------
set_pam_opt() { # module-regex label key value
  local cur
  cur=$(pam_opt_min "$CPW" "$1" "$3")
  if [[ -z $cur ]]; then return 1; fi
  if (( cur >= $4 )); then ok "$2 has $3=$cur in $CPW"
  else fix "set $3=$4 on $2 in $CPW (was ${cur/#0/unset})" safe_sed "$CPW" pam_sane "$(pam_opt_script "$1" "$3" "$4")"; fi
}
# Without libpam-pwquality only pam_unix checks passwords (length, nothing about character classes). It is installed
# here: its package runs pam-auth-update, which puts pam_pwquality.so into common-password. Option PWQUALITY_INSTALL.
if command -v apt-get >/dev/null && ! grep -Eq '^[^#]*pam_pwquality\.so' "$CPW" && [[ ${PWQUALITY_INSTALL,,} != no ]]; then
  pwq_install() { DEBIAN_FRONTEND=noninteractive apt-get install -y -q libpam-pwquality && grep -Eq '^[^#]*pam_pwquality\.so' "$CPW" && pam_sane "$CPW"; }
  fix "install libpam-pwquality (password quality checks; adds pam_pwquality.so to $CPW through pam-auth-update)" pwq_install
fi
# /etc/security/pwquality.conf is read by pam_pwquality and is what scoring checks look at, whether or not the
# PAM module is in use yet (a planted minlen = 6 / ucredit = 0 there scored on a practice image).
PWQ=/etc/security/pwquality.conf
# credit_want ucredit|lcredit|dcredit|ocredit: the credit for "at least N" of that class: -N from PASS_MIN_UPPER,
# PASS_MIN_LOWER, PASS_MIN_DIGITS, PASS_MIN_OTHER (README "at least two digits" = PASS_MIN_DIGITS=2), default 1.
credit_want() {
  local n
  case $1 in ucredit) n=${PASS_MIN_UPPER:-1} ;; lcredit) n=${PASS_MIN_LOWER:-1} ;; dcredit) n=${PASS_MIN_DIGITS:-1} ;; *) n=${PASS_MIN_OTHER:-1} ;; esac
  [[ $n =~ ^[1-9]$ ]] || n=1
  echo "-$n"
}
if [[ -f $PWQ ]]; then
  pwq_get() { awk -F= -v k="$1" '{ sub(/#.*/,"") } { gsub(/[[:space:]]/,"",$1); gsub(/[[:space:]]/,"",$2) } $1==k {v=$2} END{print v}' "$PWQ"; }
  # enforce_for_root is a flag to libpwquality, which also takes "enforce_for_root = 1"; checkers that read the file
  # as key = value see a bare flag as empty, so the last line must be "enforce_for_root = 1" (a later "= 0" or a bare
  # flag is rewritten).
  pwq_root_on() { awk '{ sub(/#.*/,"") } /^[[:space:]]*enforce_for_root[[:space:]]*(=[[:space:]]*[0-9]*)?[[:space:]]*$/ { v = ($0 ~ /=[[:space:]]*0*1[[:space:]]*$/) ? 1 : 0 } END { exit !v }' "$PWQ"; }
  pwq_root_set() { backup_file "$PWQ"; sed -i -E '/^[[:space:]]*enforce_for_root([[:space:]]*=.*)?[[:space:]]*$/d' "$PWQ"; nl_end "$PWQ"; echo "enforce_for_root = 1" >>"$PWQ"; }
  pwq_set() { # key value: replace an active or commented line, or append
    backup_file "$PWQ"
    if grep -Eq "^[[:space:]]*#?[[:space:]]*$1[[:space:]]*=" "$PWQ"; then
      sed -E -i "0,/^[[:space:]]*#?[[:space:]]*$1[[:space:]]*=.*/s//$1 = $2/" "$PWQ"
      sed -E -i "1,/^$1 = $2\$/!{/^[[:space:]]*$1[[:space:]]*=/d}" "$PWQ"   # drop later active duplicates
    else nl_end "$PWQ"; printf '%s = %s\n' "$1" "$2" >>"$PWQ"; fi
  }
  cur=$(pwq_get minlen)
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= PASS_MINLEN )); then ok "$PWQ: minlen = $cur"
  else fix "$PWQ: minlen = $PASS_MINLEN (was ${cur:-unset})" pwq_set minlen "$PASS_MINLEN"; fi
  if [[ ${PASS_CLASSES,,} != no ]]; then
    for k in ucredit lcredit dcredit ocredit; do
      cur=$(pwq_get $k); want=$(credit_want $k)
      if [[ $cur =~ ^-[1-9]$ ]] && (( cur <= want )); then ok "$PWQ: $k = $cur"
      else fix "$PWQ: $k = $want (was ${cur:-unset}): at least ${want#-} of that character class" pwq_set $k "$want"; fi
    done
    cur=$(pwq_get minclass); mc=${PASS_MIN_CLASS:-3}; [[ $mc =~ ^[1-4]$ ]] || mc=3
    if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= mc )); then ok "$PWQ: minclass = $cur"
    else fix "$PWQ: minclass = $mc (was ${cur:-unset}): at least $mc character classes" pwq_set minclass "$mc"; fi
  fi
  # difok: characters that must differ from the old password (README "differ in at least N"). Raised only.
  cur=$(pwq_get difok)
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= PASS_DIFOK )); then ok "$PWQ: difok = $cur"
  else fix "$PWQ: difok = $PASS_DIFOK (was ${cur:-unset}): new passwords differ from the old one in that many characters" pwq_set difok "$PASS_DIFOK"; fi
  # maxrepeat: no character more than PASS_MAXREPEAT times in a row (CIS: 3); 0 or unset means no limit.
  cur=$(pwq_get maxrepeat)
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= PASS_MAXREPEAT )); then ok "$PWQ: maxrepeat = $cur"
  else fix "$PWQ: maxrepeat = $PASS_MAXREPEAT (was ${cur:-unset}): no character repeated more than that many times in a row" pwq_set maxrepeat "$PASS_MAXREPEAT"; fi
  for kv in "dictcheck 1" "usercheck 1" "enforce_for_root 1"; do
    set -- $kv; cur=$(pwq_get "$1")
    if [[ $1 == enforce_for_root ]]; then pwq_root_on && { ok "$PWQ: enforce_for_root"; continue; }
      fix "$PWQ: enforce_for_root (the rules apply to root too)" pwq_root_set; continue; fi
    [[ $cur == 0 ]] && fix "$PWQ: $1 = 1 (was 0)" pwq_set "$1" 1
  done
fi
set_pam_opt 'pam_pwquality\.so' pam_pwquality.so minlen "$PASS_MINLEN" \
  || info "pam_pwquality is not in use (libpam-pwquality not installed); length is set on pam_unix.so only"
set_pam_opt 'pam_unix\.so' pam_unix.so minlen "$PASS_MINLEN" || err "no pam_unix.so line in $CPW"
set_pam_opt 'pam_unix\.so' pam_unix.so remember "$PASS_REMEMBER"
# Character classes: credit=-1 means "at least one". Scored on a State-round Mint image (with minlen).
if grep -Eq '^[^#]*pam_pwquality\.so' "$CPW" && [[ ${PASS_CLASSES,,} != no ]]; then
  for k in ucredit lcredit dcredit ocredit; do
    cur=$(awk -v k="$k" '/^[[:space:]]*#/ {next} /pam_pwquality\.so/ {for (i=1;i<=NF;i++) if (index($i,k"=")==1) v=substr($i,length(k)+2)} END{print v}' "$CPW")
    want=$(credit_want $k)
    if [[ $cur =~ ^-[1-9]$ ]] && (( cur <= want )); then ok "pam_pwquality.so has $k=$cur"
    else fix "set $k=$want on pam_pwquality.so in $CPW (was ${cur:-unset}): at least ${want#-} of that character class" safe_sed "$CPW" pam_sane "$(pam_opt_script 'pam_pwquality\.so' "$k" "$want")"; fi
  done
fi
# md5, des, bigcrypt and sha256 store new passwords in a form that is quick to crack.
if grep -Eq '^[^#]*pam_unix\.so.*[[:space:]](md5|des|bigcrypt|sha256)([[:space:]]|$)' "$CPW"; then
  fix "$CPW: pam_unix.so stores new passwords with yescrypt (was $(grep -oE '^[^#]*pam_unix\.so.*' "$CPW" | grep -owE 'md5|des|bigcrypt|sha256' | head -1))" safe_sed "$CPW" pam_sane '/^[^#]*pam_unix\.so/ { s/[[:space:]](md5|des|bigcrypt|sha256)([[:space:]]|$)/ yescrypt\2/; s/(yescrypt.*)[[:space:]](md5|des|bigcrypt|sha256|sha512|yescrypt)([[:space:]]|$)/\1\3/ }'
fi
# obscure: pam_unix's own check against palindromes, case-only and rotated changes of the old password.
if grep -Eq '^[^#]*pam_unix\.so' "$CPW"; then
  if grep -Eq '^[^#]*pam_unix\.so.*[[:space:]]obscure\b' "$CPW"; then ok "pam_unix.so has obscure"
  else fix "add obscure to pam_unix.so in $CPW" safe_sed "$CPW" pam_sane '/^[^#]*pam_unix\.so/ { /[[:space:]]obscure([[:space:]]|$)/! s/[[:space:]]*$/ obscure/ }'; fi
fi

# ---------- login.defs ----------
CP_CAT="PASSWORDS"
section "Password ageing defaults (/etc/login.defs)"
LD=/etc/login.defs
# PASS_MIN_LEN: read by useradd-era tools (login.defs(5)); the same minimum as pam_pwquality.
cur=$(kv_space_get $LD PASS_MIN_LEN)
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= PASS_MINLEN )); then ok "PASS_MIN_LEN $cur"
else fix "PASS_MIN_LEN $PASS_MINLEN (was ${cur:-unset})" kv_space_set $LD PASS_MIN_LEN "$PASS_MINLEN"; fi
cur=$(kv_space_get $LD PASS_MAX_DAYS)
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= PASS_MAX_DAYS )); then ok "PASS_MAX_DAYS $cur"
else fix "PASS_MAX_DAYS $PASS_MAX_DAYS (was ${cur:-unset})" kv_space_set $LD PASS_MAX_DAYS "$PASS_MAX_DAYS"; fi
cur=$(kv_space_get $LD PASS_MIN_DAYS)
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= 7 )); then ok "PASS_MIN_DAYS $cur"
else fix "PASS_MIN_DAYS $PASS_MIN_DAYS (was ${cur:-unset})" kv_space_set $LD PASS_MIN_DAYS "$PASS_MIN_DAYS"; fi
cur=$(kv_space_get $LD PASS_WARN_AGE); wa=${PASS_WARN_AGE:-7}
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= wa )); then ok "PASS_WARN_AGE $cur"
else fix "PASS_WARN_AGE $wa (was ${cur:-unset})" kv_space_set $LD PASS_WARN_AGE "$wa"; fi
# New home folders: HOME_MODE in login.defs (useradd) and DIR_MODE in adduser.conf (adduser) no wider than
# HOME_DIR_MODE (default 0750: other users cannot read a new home; CIS 6.2.x). Only made tighter.
hm=${HOME_DIR_MODE:-0750}
mode_wider() { [[ ! $1 =~ ^0?[0-7]{3}$ ]] || (( (8#$1 & ~8#$2) != 0 )); }
cur=$(kv_space_get $LD HOME_MODE)
if [[ -n $cur ]] && ! mode_wider "$cur" "$hm"; then ok "HOME_MODE $cur in $LD"
else fix "HOME_MODE $hm in $LD (was ${cur:-unset}: new homes readable by other users)" kv_space_set $LD HOME_MODE "$hm"; fi
if [[ -f /etc/adduser.conf ]]; then
  cur=$(kv_eq_get /etc/adduser.conf DIR_MODE); cur=${cur//[\"\']/}
  if [[ -n $cur ]] && ! mode_wider "$cur" "$hm"; then ok "DIR_MODE $cur in /etc/adduser.conf"
  else fix "DIR_MODE=$hm in /etc/adduser.conf (was ${cur:-unset}: new homes readable by other users)" kv_eq_set /etc/adduser.conf DIR_MODE "$hm"; fi
fi
# UMASK: files new users create must not be writable by others (a planted 000 makes everything 666). Option UMASK_FIX.
cur=$(kv_space_get $LD UMASK)
# 027 or stricter: a README asked for "not more open than 027", and 022 lets everyone read new files.
if [[ $cur =~ ^0?[0-7]{3}$ ]] && (( (8#$cur & 8#027) == 8#027 )); then ok "UMASK $cur"
elif [[ ${UMASK_FIX,,} == no ]]; then report "UMASK ${cur:-unset} in $LD lets group/others write new files (UMASK_FIX=no)"
else fix "UMASK 027 in $LD (was ${cur:-unset}: new files writable by group/others)" kv_space_set $LD UMASK 027; fi
# A umask line in a start-up file wins over login.defs. One that lets others write new files (or the group: 002, 000)
# becomes 027.
umask_stream() {
  awk '
    /^[ \t]*umask[ \t]+0*[0-7]*[ \t]*(#.*|;.*)?$/ {
      v = $2; sub(/[^0-7].*/, "", v); while (length(v) < 3) v = "0" v
      g = substr(v, length(v) - 1, 1); o = substr(v, length(v), 1)
      if (o == 7) { print; next }                  # 007, 077: others get nothing already
      if (!(int(g / 2) % 2) || !(int(o / 2) % 2)) sub(/umask[ \t]+[0-7]+/, "umask 027")
    }
    { print }' "$1"
}
for f in /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh /etc/skel/.[!.]* /root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.zshrc; do
  [[ -f $f ]] && [[ -n $(umask_stream "$f" | diff - "$f") ]] || continue
  l=$(umask_stream "$f" | diff - "$f" | sed -n 's/^> *//p' | tr '\n' ';')
  if [[ ${UMASK_FIX,,} == no ]]; then report "$f sets a weak umask: $l (UMASK_FIX=no)"
  else fix "$f: umask 027 (was $l new files could be changed by others)" edit_file_with "$f" umask_stream "$f"; fi
done
# LOGIN_RETRIES: wrong passwords login(1) allows before it gives up (Debian ships 5).
cur=$(kv_space_get $LD LOGIN_RETRIES)
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= LOGIN_RETRIES_MAX )); then ok "LOGIN_RETRIES $cur"
else fix "LOGIN_RETRIES $LOGIN_RETRIES_MAX in $LD (was ${cur:-unset})" kv_space_set $LD LOGIN_RETRIES "$LOGIN_RETRIES_MAX"; fi
cur=$(kv_space_get $LD ENCRYPT_METHOD)
case ${cur^^} in SHA512|YESCRYPT) ok "ENCRYPT_METHOD $cur" ;;
  *) fix "ENCRYPT_METHOD SHA512 (was ${cur:-unset}; new passwords are hashed with it)" kv_space_set $LD ENCRYPT_METHOD SHA512 ;; esac

# INACTIVE: a new account whose password ran out is locked after 30 days (CIS: 45 or less). Only the default for new
# accounts: on an existing one with an old password it would lock the account at once.
cur=$(useradd -D 2>/dev/null | sed -n 's/^INACTIVE=//p')
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= 45 )); then ok "new accounts: locked $cur days after the password ran out"
elif [[ ${LOGIN_FIX,,} == no ]]; then report "new accounts are never locked after their password ran out (INACTIVE=${cur:-unset}; LOGIN_FIX=no)"
else backup_file /etc/default/useradd; fix "useradd -D -f 30: new accounts are locked 30 days after their password ran out (was ${cur:-unset}) [CIS]" useradd -D -f 30; fi
# TMOUT: a log-in shell left alone closes after SHELL_TMOUT seconds (CIS, STIG: 900). 0 leaves it off.
if [[ ! ${SHELL_TMOUT:-0} =~ ^[1-9][0-9]*$ ]]; then info "no time limit for idle shells (SHELL_TMOUT=${SHELL_TMOUT:-})"
else
  TF=/etc/profile.d/cp-idle-shell.sh
  tm_other=$(grep -lE '^[^#]*\bTMOUT=' /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh 2>/dev/null | grep -vx "$TF" | head -1)
  tmout_write() { printf '# cp-linux-hardening: an idle log-in shell closes after this many seconds (SHELL_TMOUT)\n[ -n "$%s" ] || { TMOUT=%s; readonly TMOUT; }\n' TMOUT "$SHELL_TMOUT" >"$TF" && chmod 644 "$TF"; }
  if [[ -n $tm_other ]]; then
    v=$(sed -nE 's/^[^#]*\bTMOUT=([0-9]+).*/\1/p' "$tm_other" | tail -1)
    if [[ $v =~ ^[0-9]+$ ]] && (( v >= 1 && v <= 900 )); then ok "idle shells close after $v seconds ($tm_other)"; else report "$tm_other sets TMOUT=${v:-?}: idle shells stay open for long (CIS: 900 or less)"; fi
  elif [[ -f $TF ]] && grep -q "TMOUT=$SHELL_TMOUT;" "$TF"; then ok "idle shells close after $SHELL_TMOUT seconds"
  else fix "idle log-in shells close after $SHELL_TMOUT seconds ($TF) [CIS, STIG; SHELL_TMOUT]" tmout_write; fi
fi

# ---------- passwords from the config ----------
section "Passwords listed in SET_PASSWORDS"
# Set by hash (chpasswd -e): the password quality rules this script turns on (usercheck, dictcheck) must not
# refuse a password the config chose on purpose. Falls back to plain chpasswd without openssl.
set_pw() {
  local h
  if h=$(printf '%s' "$2" | openssl passwd -6 -stdin 2>/dev/null) && [[ $h == \$6\$* ]]; then
    printf '%s:%s\n' "$1" "$h" | chpasswd -e || return 1
  else printf '%s:%s\n' "$1" "$2" | chpasswd || return 1; fi
  # A new password resets the last-change date, which undoes FORCE_PW_CHANGE's expiry (a README task scored on a
  # practice image): expire it again.
  if in_list "$1" "${FORCE_PW_CHANGE[@]}"; then chage -d 0 "$1"; fi
  return 0
}
if ! have_userlists; then
  (( ${#SET_PASSWORDS[@]} )) && report "user lists are empty in the config - no passwords will be changed"
else
  for e in "${SET_PASSWORDS[@]}"; do
    u=${e%%:*}; p=${e#*:}
    if ! id "$u" >/dev/null 2>&1; then report "SET_PASSWORDS: no such user $u"; continue; fi
    if ! is_authorized "$u"; then report "SET_PASSWORDS: $u is not an authorized user - skipped"; continue; fi
    if is_self "$u"; then skip "$u is your own account - the README says its password need not change; not touched"; continue; fi
    (( ${#p} < PASS_MINLEN )) && report "SET_PASSWORDS: the password for $u is shorter than PASS_MINLEN=$PASS_MINLEN"
    [[ ${p,,} == *"${u,,}"* ]] && report "SET_PASSWORDS: the password for $u contains the user name - pick another (password checks refuse it when users change it)"
    pw_matches "$u" "$p"; rc=$?
    if (( rc == 0 )); then ok "$u already has the configured password"; continue; fi
    backup_file /etc/shadow
    fix "set the configured password for $u" set_pw "$u" "$p"
  done
fi
for u in "${FORCE_PW_CHANGE[@]}"; do
  id "$u" >/dev/null 2>&1 || { report "FORCE_PW_CHANGE: no such user $u"; continue; }
  is_self "$u" && { skip "FORCE_PW_CHANGE: $u is you"; continue; }
  if [[ $(getent shadow "$u" | cut -d: -f3) == 0 ]]; then ok "$u must change password at next login"
  else backup_file /etc/shadow; fix "expire the password of $u so it must be changed at next login" passwd -e "$u"; fi
done

# ---------- passwords outside /etc/shadow ----------
section "Passwords in /etc/passwd and /etc/group"
# Everyone can read /etc/passwd and /etc/group. A hash there can be cracked, and an empty second field means no password
# at all, whatever /etc/shadow says. pwconv/grpconv move them to the shadow files (the password itself stays the same).
pwx=$(awk -F: '$1 !~ /^[+-]/ && $2 != "x" && $2 != "*" && $2 !~ /^!/ {print $1}' /etc/passwd | tr '\n' ' ')
if [[ -z $pwx ]]; then ok "every password is in /etc/shadow"
else backup_file /etc/passwd; backup_file /etc/shadow; fix "pwconv: move the password of ${pwx}from /etc/passwd to /etc/shadow" pwconv; fi
grx=$(awk -F: '$1 !~ /^[+-]/ && $2 != "x" && $2 != "*" && $2 !~ /^!/ && $2 != "" {print $1}' /etc/group | tr '\n' ' ')
if [[ -z $grx ]]; then ok "no group password in /etc/group"
else backup_file /etc/group; backup_file /etc/gshadow; fix "grpconv: move the group password of ${grx}from /etc/group to /etc/gshadow" grpconv; fi
# A group password lets anyone who knows it join with newgrp.
while IFS=: read -r g h _; do
  [[ $h == \$* ]] || continue
  if [[ ${LOGIN_FIX,,} == no ]]; then report "group $g has a password: anyone who knows it can join with newgrp"
  else backup_file /etc/gshadow; fix "remove the password of group $g (anyone who knows it could join with newgrp)" gpasswd -r "$g"; fi
done < <(cat /etc/gshadow 2>/dev/null)

# ---------- root and empty passwords ----------
section "Root account and empty passwords"
rh=$(getent shadow root | cut -d: -f2)
if ! getent shadow root >/dev/null; then
  err "cannot read the shadow entry for root"
elif [[ -z $rh ]]; then
  backup_file /etc/shadow
  fix "lock root: its password is blank (passwd -l root)" passwd -l root
elif [[ $rh == \$* ]]; then
  report "root has a usable password. If the README says nobody logs in as root, lock it: passwd -l root"
else
  ok "root password is locked"
fi
while IFS=: read -r u h _; do
  [[ $u == root ]] && continue
  [[ -z $h ]] || continue
  if is_self "$u"; then info "$u (you) has an EMPTY password - the README says you need not change it"; continue; fi
  # A blank shadow field is a password of nothing. Locking it is the fix; reporting it left an easy image short of full marks.
  backup_file /etc/shadow
  fix "lock $u: its password is blank (passwd -l $u)" passwd -l "$u"
done </etc/shadow

# ---------- per-user maximum age ----------
section "Minimum age and warning per user"
# login.defs only applies to accounts created later. A State-round Mint image scored "user X has a minimum password
# age" separately, which reads that user's own shadow field.
while read -r u; do
  IFS=: read -r _ _ _ min _ warn _ < <(getent shadow "$u")
  todo=()
  [[ $min =~ ^[0-9]+$ ]] && (( min >= 1 )) || todo+=(-m "$PASS_MIN_DAYS")
  [[ $warn =~ ^[0-9]+$ ]] && (( warn >= 7 )) || todo+=(-W 7)
  if (( ${#todo[@]} )); then backup_file /etc/shadow; fix "chage ${todo[*]} $u (min ${min:-unset}, warn ${warn:-unset})" chage "${todo[@]}" "$u"
  else ok "$u: minimum age $min, warning $warn days"; fi
done < <(human_users)

section "Maximum password age per user"
today=$(( $(date +%s) / 86400 ))
while read -r u; do
  IFS=: read -r _ h last _ max _ < <(getent shadow "$u")
  [[ $max =~ ^[0-9]+$ ]] && (( max >= 1 && max <= PASS_MAX_DAYS )) && { ok "$u: maximum age $max days"; continue; }
  if [[ $h == \$* && $last =~ ^[0-9]+$ ]] && (( last > 0 && last + PASS_MAX_DAYS <= today )); then
    # The password is already older than the limit, so setting the limit alone would expire it at once
    # (and lock you out of sudo). Marking it as changed today avoids that. UNTESTED for score.
    backup_file /etc/shadow
    fix "chage -M $PASS_MAX_DAYS $u, and mark the password as changed today so it does not expire at once (it is $((today-last)) days old)" chage -d "$(date +%F)" -M "$PASS_MAX_DAYS" "$u"
    continue
  fi
  backup_file /etc/shadow
  fix "chage -M $PASS_MAX_DAYS $u (was ${max:-unset})" chage -M "$PASS_MAX_DAYS" "$u"
done < <(human_users)

# ---------- weak password check ----------
# An obvious guess is changed, not only reported. SET_PASSWORDS wins when that user is listed.
# A practice image can plant a weak password that is none of the obvious guesses, and the
# README still says every account other than yours needs a strong password. Administrators
# keep the password the README lists; other accounts get a new one. Option WEAK_FIX.
# The account you are logged in as is left alone.
# By hash (set_pw): plain chpasswd goes through PAM, and the quality rules set above (a symbol required, minclass)
# refused the generated passwords. The new passwords are kept, root-only, so the team can hand them out.
chpasswd_user() {
  set_pw "$1" "$2" || return 1
  install -d -m 700 "$CP_STATE_DIR/cp-state" 2>/dev/null
  ( umask 077; printf '%s %s:%s\n' "$(date +%F_%T)" "$1" "$2" >>"$CP_STATE_DIR/cp-state/generated-passwords.txt" )
}
listed_password() { local e; for e in "${SET_PASSWORDS[@]}"; do [[ ${e%%:*} == "$1" ]] && return 0; done; return 1; }
set_strong_pw() { # user reason
  local u=$1 why=$2 np=""
  if is_self "$u"; then info "$u (you) $why - the README says you need not change it"; return 0; fi
  if [[ ${WEAK_FIX,,} == no ]]; then report "$u $why - add a strong one to SET_PASSWORDS"; return 0; fi
  if ! is_apply; then would "set a strong password for $u ($why)"; return 0; fi
  forensics_gate "change the password of $u" || return 0
  listed_password "$u" && return 0
  # every character class, so the password passes any minclass/credit rule if PAM is used after all
  np="$(tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 16)Aa7#"
  backup_file /etc/shadow
  fix "set a strong password for $u ($why)" chpasswd_user "$u" "$np"
}
generated_password() { sed -nE "s/^[^ ]+ $1://p" "$CP_STATE_DIR/cp-state/generated-passwords.txt" 2>/dev/null | tail -1; }
section "Weak passwords"
while read -r u; do
  listed_password "$u" && continue
  # A second run keeps the password the first one made: the team may have handed it out already.
  gp=$(generated_password "$u")
  if [[ -n $gp ]] && pw_matches "$u" "$gp"; then ok "$u still has the strong password an earlier run set"; continue; fi
  weak=""
  for guess in "$u" "${u}123" "${u}1" password Password1 password1 123456 12345678 123456789 changeme letmein qwerty abc123 admin welcome; do
    if pw_matches "$u" "$guess"; then weak="has an obvious password"; break; fi
  done
  if [[ -n $weak ]]; then
    set_strong_pw "$u" "$weak"
  elif have_userlists && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && ! is_self "$u"; then
    # Not an administrator and the README did not give a password to keep.
    set_strong_pw "$u" "is not an administrator and the README asks for a strong password"
  fi
done < <(human_users)

# An NSS module that no package installed can answer user lookups in place of the real accounts.
section "Name service modules"
NSS_OK=' files compat systemd dns nis db ldap sss winbind mdns mdns4 mdns_minimal mdns4_minimal myhostname resolve lwres wins nisplus hesiod cache '
if [[ -f /etc/nsswitch.conf ]]; then
  nss_bad=()
  while read -r db rest; do
    [[ $db == passwd: || $db == group: || $db == shadow: || $db == initgroups: ]] || continue
    for tok in $rest; do
      tok=${tok%%[*}; tok=${tok#\[}; [[ -z $tok || $tok == *=* ]] && continue
      [[ $NSS_OK == *" $tok "* ]] && continue
      nss_bad+=("$tok")
    done
  done < <(grep -Ev '^[[:space:]]*(#|$)' /etc/nsswitch.conf)
  if (( ${#nss_bad[@]} == 0 )); then ok "nsswitch.conf uses only known modules"
  else
    report "nsswitch.conf names a module that is not a stock NSS source: ${nss_bad[*]}"
    nss_fix() {
      local t tok; t=$(mktemp) || return 1; backup_file /etc/nsswitch.conf
      cp /etc/nsswitch.conf "$t"
      for tok in "$@"; do sed -E -i "s/[[:space:]]+$tok\\b//g" "$t"; done
      put_back "$t" /etc/nsswitch.conf
    }
    if ! is_apply; then would "remove unknown NSS module(s) from nsswitch.conf: ${nss_bad[*]}"
    else fix "remove unknown NSS module(s) from nsswitch.conf: ${nss_bad[*]}" nss_fix "${nss_bad[@]}"; fi
  fi
fi

if (( N_CHANGED )); then
  printf '%s\n' "${C_RED}${C_BLD}PAM or passwords changed. In ANOTHER terminal test now:  sudo -k; sudo true   and   su - $SELF_USER${C_RST}"
  info "to undo a PAM edit: cp -a $CP_BACKUP/etc/pam.d/. /etc/pam.d/"
fi
cp_done
