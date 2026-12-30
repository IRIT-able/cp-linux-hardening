#!/usr/bin/env bash
# freebsd/20-passwords-pam.sh - password policy: /etc/login.conf (passwd_format, minpasswordlen, passwordtime, then
# cap_mkdb), pam_passwdqc for passwd, console and SSH logins, nullok, password expiry per user, README passwords, empty and
# guessable passwords. FreeBSD has no pam_faillock and no password history: those are reported, not set.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/pam.sh"
cp_init "PASSWORDS" "$@"
on() { [[ ${!1,,} != no ]]; }

LC=/etc/login.conf
PP=/etc/pam.d/passwd
NOW=$(date +%s)
MAXSEC=$(( PASS_MAX_DAYS * 86400 ))
# As in 10-users.sh: without the user lists, or without knowing which account is the student's own, no password changes.
PW_WHY=$(user_changes_why)
mapfile -t HUMANS < <(human_users)

# ---------- login.conf ----------
section "login.conf default class ($LC)"
if [[ ! -f $LC ]]; then err "$LC is missing"
else
  cur=$(logincap_get "$LC" default passwd_format)
  if [[ $cur == sha512 ]]; then ok "passwd_format=sha512"
  elif on LOGIN_CONF_FIX; then fix "login.conf: passwd_format=sha512 (was ${cur:-unset}) and cap_mkdb" logincap_set "$LC" default passwd_format sha512
  else report "login.conf passwd_format is ${cur:-unset}, not sha512"; fi
  cur=$(logincap_get "$LC" default minpasswordlen)
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= PASS_MINLEN )); then ok "minpasswordlen=$cur"
  elif on LOGIN_CONF_FIX; then fix "login.conf: minpasswordlen=$PASS_MINLEN (was ${cur:-unset}) and cap_mkdb" logincap_set "$LC" default minpasswordlen "$PASS_MINLEN"
  else report "login.conf minpasswordlen is ${cur:-unset}"; fi
  cur=$(logincap_get "$LC" default passwordtime); d=$(logincap_days "$cur")
  if [[ -n $d ]] && (( d >= 1 && d <= PASS_MAX_DAYS )); then ok "passwordtime=$cur"
  elif on LOGIN_CONF_FIX; then fix "login.conf: passwordtime=${PASS_MAX_DAYS}d (was ${cur:-unset}) and cap_mkdb" logincap_set "$LC" default passwordtime "${PASS_MAX_DAYS}d"
  else report "login.conf passwordtime is ${cur:-unset}"; fi
  # warnpassword: how long before a password expires users are warned (login.conf(5)); 0 or unset warns nobody.
  cur=$(logincap_get "$LC" default warnpassword); d=$(logincap_days "$cur"); wa=${PASS_WARN_AGE:-7}
  if [[ -n $d ]] && (( d >= wa )); then ok "warnpassword=$cur"
  elif on LOGIN_CONF_FIX; then fix "login.conf: warnpassword=${wa}d (was ${cur:-unset}) and cap_mkdb" logincap_set "$LC" default warnpassword "${wa}d"
  else report "login.conf warnpassword is ${cur:-unset}"; fi
  # nologin: the file whose presence stops ordinary logins (login.conf(5), the stock default class is /var/run/nologin,
  # which shutdown(8) and admins create for maintenance). Pointed anywhere else, that switch no longer works.
  cur=$(logincap_get "$LC" default nologin)
  if [[ -z $cur || $cur == /var/run/nologin ]]; then ok "nologin=${cur:-unset (/var/run/nologin)}"
  elif on LOGIN_CONF_FIX; then fix "login.conf: nologin=/var/run/nologin (was $cur) and cap_mkdb" logincap_set "$LC" default nologin /var/run/nologin
  else report "login.conf nologin is $cur, not /var/run/nologin"; fi
  # login-retries: failed tries before login(1) disconnects (login.conf(5); unset means 10). A raised value is lowered.
  cur=$(logincap_get "$LC" default login-retries); lr=${LOGIN_RETRIES:-10}
  if [[ -z $cur ]] || { [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= lr )); }; then ok "login-retries=${cur:-unset (10)}"
  elif on LOGIN_CONF_FIX; then fix "login.conf: login-retries=$lr (was $cur) and cap_mkdb" logincap_set "$LC" default login-retries "$lr"
  else report "login.conf login-retries is $cur"; fi
  # login-backoff: failed tries before login(1) starts waiting between prompts (login.conf(5); unset means 3). A raised
  # value lets a password guesser try at full speed; it is lowered to LOGIN_BACKOFF (default 3).
  cur=$(logincap_get "$LC" default login-backoff); lb=${LOGIN_BACKOFF:-3}
  if [[ -z $cur ]] || { [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 1 && cur <= lb )); }; then ok "login-backoff=${cur:-unset (3)}"
  elif on LOGIN_CONF_FIX; then fix "login.conf: login-backoff=$lb (was $cur) and cap_mkdb" logincap_set "$LC" default login-backoff "$lb"
  else report "login.conf login-backoff is $cur"; fi
  # Other classes can override the default with a weaker hash format.
  while read -r c; do
    [[ $c == default ]] && continue
    v=$(logincap_get "$LC" "$c" passwd_format)
    [[ -z $v || $v == sha512 ]] && continue
    if on LOGIN_CONF_FIX; then fix "login.conf class $c: passwd_format=sha512 (was $v)" logincap_set "$LC" "$c" passwd_format sha512
    else report "login.conf class $c uses passwd_format=$v"; fi
  done < <(logincap_classes "$LC")
  # umask: 027 or stricter (no group write, nothing for others; CIS, and a README asked for "not more open than
  # 027"). A planted umask=000 makes new files 666; an unset default means 022. Stricter values (077) are kept.
  # Option UMASK_FIX.
  while read -r c; do
    v=$(logincap_get "$LC" "$c" umask)
    [[ -z $v && $c != default ]] && continue
    if [[ $v =~ ^0?[0-7]{3}$ ]] && (( (8#$v & 8#027) == 8#027 )); then ok "login class $c: umask=$v"
    elif on UMASK_FIX; then fix "login.conf class $c: umask=027 (was ${v:-unset, so 022}) and cap_mkdb" logincap_set "$LC" "$c" umask 027
    else report "login.conf class $c: umask=${v:-unset (022)} is more open than 027"; fi
  done < <(logincap_classes "$LC")
  # setenv with loader variables (LD_LIBRARY_PATH/LD_PRELOAD) makes every login load libraries from that path.
  while read -r c; do
    v=$(logincap_get "$LC" "$c" setenv)
    [[ $v =~ (^|,)LD_[A-Z0-9_]*= ]] || continue
    nv=$(tr ',' '\n' <<<"$v" | grep -Ev '^LD_[A-Z0-9_]*=' | paste -sd, -)
    if on LOGIN_CONF_FIX; then fix "login.conf class $c: setenv=${nv:-BLOCKSIZE=K} (was $v: loader variables for every login) and cap_mkdb" logincap_set "$LC" "$c" setenv "${nv:-BLOCKSIZE=K}"
    else report "login.conf class $c sets loader variables: setenv=$v"; fi
  done < <(logincap_classes "$LC")
  # path= is where every login looks for commands first: a temp or other-writable directory there (a planted
  # /var/tmp/.x/bin before /sbin) runs an attacker's "ls" or "su". Those entries are dropped.
  while read -r c; do
    v=$(logincap_get "$LC" "$c" path)
    [[ -n $v ]] || continue
    nv=$(login_path_clean "$v")
    [[ $nv == "$v" ]] && continue
    [[ -n $nv ]] || nv="/sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin"
    if on LOGIN_CONF_FIX; then fix "login.conf class $c: path=$nv (was $v) and cap_mkdb" logincap_set "$LC" "$c" path "$nv"
    else report "login.conf class $c searches unsafe directories for commands: path=$v"; fi
  done < <(logincap_classes "$LC")
  [[ -f /etc/login.conf.db ]] && [[ $(file_mtime "$LC") -gt $(file_mtime /etc/login.conf.db) ]] &&
    fix "rebuild /etc/login.conf.db (login.conf is newer than its database)" cap_mkdb "$LC"
  # A user's ~/.login_conf (login_conf(5), record "me") overrides the class for that user's logins: a loader variable
  # there makes every program the user starts load that library, so it is taken out of setenv (no cap_mkdb: the
  # user file is read directly). Anything else in it is reported.
  user_lc_fix() { # file record value
    local t; t=$(mktemp) || return 1; backup_file "$1"
    logincap_set_stream "$1" "$2" setenv "$3" >"$t" || { rm -f "$t"; return 1; }
    [[ $(logincap_get "$t" "$2" setenv) == "$3" ]] || { rm -f "$t"; echo "edit did not take; $1 left unchanged"; return 1; }
    put_back "$t" "$1"
  }
  for f in /home/*/.login_conf /usr/home/*/.login_conf /root/.login_conf; do
    [[ -f $f ]] || continue
    while read -r c; do
      v=$(logincap_get "$f" "$c" setenv)
      [[ $v =~ (^|,)LD_[A-Z0-9_]*= ]] || continue
      nv=$(tr ',' '\n' <<<"$v" | grep -Ev '^LD_[A-Z0-9_]*=' | paste -sd, -)
      if on LOGIN_CONF_FIX; then fix "$f ($c): setenv=${nv} (was $v: a loader variable for every program this user starts)" user_lc_fix "$f" "$c" "$nv"
      else report "$f ($c) sets loader variables for this user: setenv=$v"; fi
    done < <(logincap_classes "$f")
    o=$(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr -s '\t\n' '  ')
    [[ -n ${o// /} ]] && report "per-user login class overrides in $f: $o"
  done
fi

# ---------- pam_passwdqc ----------
CP_CAT="PAM"
# /etc/pam.d/passwd is passwd(1); system (console logins) and sshd have their own password lines, used when a password has
# expired and is changed at the login.
section "Password quality (pam_passwdqc in $PP, system and sshd)"
want=$(passwdqc_line "$PASS_MINLEN" "$PASS_CLASSES")
install_passwdqc() { # file
  local t; t=$(mktemp) || return 1
  passwdqc_stream "$1" "$want" >"$t"
  if ! pam_sane "$t"; then rm -f "$t"; echo "edited $1 failed the structure check; left unchanged"; return 1; fi
  backup_file "$(readlink -f "$1")"; put_back "$t" "$1"
}
if [[ ! -f $PP ]]; then err "$PP is missing"
elif ! ls /usr/lib/pam_passwdqc.so* >/dev/null 2>&1; then
  report "pam_passwdqc.so is not in /usr/lib - password quality cannot be enforced this way"
else
  w=$(awk '{$1=$1; print}' <<<"$want")
  for f in "$PP" /etc/pam.d/system /etc/pam.d/sshd; do
    [[ $f == "$PP" ]] || grep -Eqs '^[[:space:]]*password[[:space:]].*pam_unix\.so' "$f" || continue
    cur=$(passwdqc_current "$f")
    if [[ $cur == "$w" ]]; then ok "$f: pam_passwdqc is active: $cur"
    elif on PASSWDQC_ENABLE; then fix "$f: '$w' (was: ${cur:-not active})" install_passwdqc "$f"
    else report "pam_passwdqc is not active as wanted in $f (now: ${cur:-none})"; fi
  done
fi

section "Null passwords (nullok on pam_unix.so)"
# An account that keeps its empty password could not log in, use sudo or even run passwd without nullok (pam_unix refuses
# the empty old password), so nullok waits until those have one: the student's own, or anyone's when none is changed here.
empty_kept=()
for u in "${HUMANS[@]}"; do
  [[ -z $(user_hash "$u") ]] || continue
  if is_self "$u" || [[ -n $PW_WHY ]]; then empty_kept+=("$u")
  elif is_authorized "$u" && ! on WEAK_PW_FIX && ! printf '%s\n' "${SET_PASSWORDS[@]%%:*}" | grep -qxF -- "$u"; then empty_kept+=("$u"); fi
done
n=0
while IFS= read -r f; do
  grep -Eq '^[^#]*pam_unix\.so.*[[:space:]]nullok' "$f" || continue
  n=1
  if (( ${#empty_kept[@]} )); then report "$f: pam_unix.so allows empty passwords (nullok), left for now"
  elif on NULLOK_FIX; then fix "remove nullok from pam_unix.so in $f" safe_sed "$f" pam_sane "$NULLOK_SED"
  else report "$f: pam_unix.so allows empty passwords (nullok)"; fi
done < <(pam_files)
if (( ! n )); then ok "no pam_unix.so line has nullok"
elif (( ${#empty_kept[@]} )); then end_warn "${empty_kept[*]}: EMPTY password. Without nullok that account could not log in or use sudo any more, so nullok stays: set a password (passwd ${empty_kept[0]}), then run 20-passwords-pam.sh again"; fi
pam_permit_off() { # file: comment out "auth ... pam_permit.so" lines
  # When no line that has to succeed is left, the stock password check of /etc/pam.d/system takes their place (pam_unix),
  # so the service asks for the account's real password instead of failing every login.
  local f=$1 t; t=$(mktemp) || return 1
  awk '/^[ \t]*-?auth[ \t]+[a-z]+[ \t]+(\/[^ \t]*\/)?pam_permit(\.so(\.[0-9]+)?)?([ \t]|$)/ { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" || { rm -f "$t"; return 1; }
  grep -qE '^[[:space:]]*-?auth[[:space:]]+(required|requisite|binding|include)[[:space:]]' "$t" || printf 'auth\t\trequired\tpam_unix.so\t\tno_warn try_first_pass\n' >>"$t"
  backup_file "$f"; put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
while IFS= read -r f; do
  while IFS= read -r l; do
    prog=$(exec_program "${l#*pam_exec.so}")
    [[ -n $prog ]] || { report "$f runs a program at login: $l"; continue; }
    is_pkg_file "$prog" && continue
    report "$f runs $prog through pam_exec (belongs to no package): $l"
    if [[ ${PERSIST_FIX,,} == no ]]; then continue; fi
    if ! is_apply; then would "$f: comment out the pam_exec line for $prog"
    elif forensics_gate "edit $f"; then
      fix "$f: comment out the pam_exec line for $prog" safe_sed "$f" pam_sane "\\|^[^#]*pam_exec\\.so.*$(sed 's/[][\.|*^$/]/\\&/g' <<<"$prog")| s|^|# disabled by cp scripts: |"
    fi
  done < <(grep -E '^[^#]*pam_exec\.so' "$f")
  # A display manager's greeter and automatic login have no password by design (110-apps-desktop.sh looks at autologin).
  # FRR's vtysh has none either: the group of its socket decides who may use it, and FRR loads its own settings through vtysh.
  case ${f##*/} in *-greeter|*-autologin|*-launch-environment|frr) continue ;; esac
  l=$(pam_permit_open "$f" | paste -sd'|' -)
  if [[ -n $l ]]; then
    # Certain for "sufficient" and for the system's own services; another program's "required" line may be meant so.
    if [[ ${PAM_PERMIT_FIX,,} == no ]] || { [[ $f == /usr/local/* && ! $l =~ auth[[:space:]]+(sufficient|binding) ]] && ! in_list "${f##*/}" sudo doas su; }; then report "$f lets authentication through: $l"
    else fix "$f: comment out '${l#*:}' (authentication succeeds without a password)" pam_permit_off "$f"; fi
  fi
  [[ ${f##*/} == su ]] || while IFS= read -r l; do report "$f lets authentication through: $l"
  done < <(grep -nE '^[[:space:]]*-?auth[[:space:]]+(sufficient|binding)[[:space:]]+(/[^[:space:]]*/)?pam_rootok\.so' "$f")
done < <(pam_files)
# The one-file form (pam.conf(5): the service name comes first) is read too, but no such file is shipped.
for f in /etc/pam.conf /usr/local/etc/pam.conf; do
  [[ -f $f ]] && while IFS= read -r l; do report "$f: read this line by hand: $l"
  done < <(grep -nE '^[^#]*(pam_exec|pam_permit\.so|pam_unix\.so.*nullok)' "$f" | grep -vE '[[:space:]](account|session)[[:space:]].*pam_permit')
done
report "FreeBSD has no pam_faillock: an account lockout policy cannot be set (ENABLE_LOCKOUT does not apply)"

# ---------- passwords from the config ----------
CP_CAT="PASSWORDS"
section "Passwords listed in SET_PASSWORDS"
SETPW_USERS=()
if [[ -n $PW_WHY ]]; then
  (( ${#SET_PASSWORDS[@]} )) && report "$PW_WHY; no password from SET_PASSWORDS is set"
else
  for e in "${SET_PASSWORDS[@]}"; do
    u=${e%%:*}; p=${e#*:}
    SETPW_USERS+=("$u")
    if ! user_exists "$u"; then report "SET_PASSWORDS: no such user $u"; continue; fi
    if ! is_authorized "$u"; then report "SET_PASSWORDS: $u is not an authorized user - skipped"; continue; fi
    if is_self "$u"; then skip "$u is your own account - the README says its password need not change; not touched"; continue; fi
    (( ${#p} < PASS_MINLEN )) && report "SET_PASSWORDS: the password for $u is shorter than PASS_MINLEN=$PASS_MINLEN"
    pw_matches "$u" "$p" && { ok "$u already has the configured password"; continue; }
    backup_accounts
    fix "set the configured password for $u" set_password "$u" "$p"
  done
fi
for u in "${FORCE_PW_CHANGE[@]}"; do
  user_exists "$u" || { report "FORCE_PW_CHANGE: no such user $u"; continue; }
  is_self "$u" && { skip "FORCE_PW_CHANGE: $u is you"; continue; }
  [[ -n $PW_WHY ]] && { report "FORCE_PW_CHANGE: $u is left alone: $PW_WHY"; continue; }
  ch=$(awk -F: -v u="$u" '$1==u {print $6}' "$MASTER_PASSWD")
  if [[ $ch =~ ^[0-9]+$ ]] && (( ch > 0 && ch <= NOW )); then ok "$u must change password at next login"
  else backup_accounts; fix "make $u change the password at next login (pw usermod -p 1)" pw usermod -n "$u" -p 1; fi
done

# ---------- empty and guessable passwords ----------
section "Empty and obviously weak passwords"
weak_fix() { # user reason
  local u=$1 why=$2 p
  if is_self "$u"; then info "$u (you) $why - the README says you need not change it"; return; fi
  in_list "$u" "${SETPW_USERS[@]}" && return          # handled above
  [[ -n $PW_WHY ]] && { report "$u $why - no password is changed: $PW_WHY"; return; }
  if ! on WEAK_PW_FIX; then report "$u $why - add a strong one to SET_PASSWORDS"; return; fi
  if ! is_apply; then would "give $u a generated strong password ($why); it is saved in $GEN_PW_FILE"; return; fi
  p=$(gen_password)
  backup_accounts
  fix "give $u a generated strong password ($why); saved in $GEN_PW_FILE" set_password "$u" "$p" && record_password "$u" "$p"
}
for u in "${HUMANS[@]}"; do
  h=$(user_hash "$u")
  if [[ -z $h ]]; then weak_fix "$u" "has an EMPTY password"; continue; fi
  hash_login "$h" || continue
  # A second run keeps the password the first one made: the team may have handed it out already.
  gp=$(generated_password "$u")
  if [[ -n $gp ]] && pw_matches "$u" "$gp"; then ok "$u still has the strong password an earlier run set"; continue; fi
  case $h in \$6\$*) ;; \$2*) info "$u: bcrypt hash - the weak-password guesses cannot be checked" ;;
    \$*) report "$u: password stored with an old hash format (${h:0:3}) - it is rehashed with sha512 when next set" ;;
    *) report "$u: password stored as a DES hash (only its first 8 characters count) - it is rehashed with sha512 when next set" ;; esac
  weak=""
  for guess in "$u" password 123456 changeme Password1 letmein qwerty; do
    pw_matches "$u" "$guess"
    if (( $? == 0 )); then weak="has the password '$guess'"; break; fi
  done
  if [[ -n $weak ]]; then weak_fix "$u" "$weak"
  elif have_userlists && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && ! is_self "$u"; then
    # As on Linux: a practice image can plant a weak password that is none of the guesses, and the README asks
    # for strong passwords on every account but yours. Administrators keep the password the README lists.
    weak_fix "$u" "is not an administrator and the README asks for a strong password"
  fi
done

# ---------- expiry ----------
section "Password expiry per user (master.passwd change field)"
if on PASSWORD_EXPIRY_FIX; then
  for u in "${HUMANS[@]}"; do
    ch=$(awk -F: -v u="$u" '$1==u {print $6}' "$MASTER_PASSWD")
    [[ $ch =~ ^[0-9]+$ ]] || ch=0
    if (( ch > 0 && ch <= NOW + MAXSEC )); then ok "$u: password must be changed by $(date -r "$ch" '+%F')"; continue; fi
    in_list "$u" "${FORCE_PW_CHANGE[@]}" && continue
    t=$(( NOW + MAXSEC ))
    backup_accounts
    fix "$u: password expires in $PASS_MAX_DAYS days ($(date -r "$t" '+%F'); was $( ((ch)) && date -r "$ch" '+%F' || echo never))" pw usermod -n "$u" -p "$t"
  done
else
  skip "per-user expiry not set (PASSWORD_EXPIRY_FIX=no)"
fi

if (( N_CHANGED )); then
  printf '%s\n' "${C_RED}${C_BLD}PAM or passwords changed. In ANOTHER terminal test now:  sudo -k; sudo true   and   su - $SELF_USER${C_RST}"
  info "to undo a PAM edit: cp $CP_BACKUP/etc/pam.d/NAME /etc/pam.d/NAME (a file at a time; also under $CP_BACKUP/usr/local/etc/pam.d)"
fi
cp_done
