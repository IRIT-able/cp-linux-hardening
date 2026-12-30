#!/usr/bin/env bash
# 20-passwords-pam.sh - account lockout, null passwords, password length/history, ageing, password changes.
# Catalog: "Passwords & PAM", "Login / lockout policy".
# Order matters: pam-auth-update runs before any hand edit of /etc/pam.d/common-*.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "PAM" "$@"

CA=/etc/pam.d/common-auth
CPW=/etc/pam.d/common-password

# ---------- what an auth stack does ----------
# pam_auth_sim FILE wrong|right: "grant" or "deny", what libpam's rules make of the file's auth lines when the password is
# wrong or right (pam.conf(5): jumps, done, die). @include common-auth counts as one line that checks the password.
# Required modules that check no password (pam_env, pam_nologin ...) are taken as passed, as sufficient ones as not passed.
# Any other module (pam_userdb, pam_mysql, pam_radius ...) is taken to check the password itself: a virtual user's log-in.
pam_auth_sim() {
  awk -v right="$([[ $2 == right ]] && echo 1)" '
    function act(c, ret,   a, k, i, d) {
      if (c == "sufficient") return ret == "success" ? "done" : "ignore"
      if (c == "optional") return ret == "success" ? "ok" : "ignore"
      if (c == "required" || c == "requisite") return ret == "success" ? "ok" : ret == "ignore" ? "ignore" : c == "required" ? "bad" : "die"
      d = "bad"; k = split(c, a, /[ \t]+/)
      for (i = 1; i <= k; i++) { if (index(a[i], ret "=") == 1 || (ret == "fail" && a[i] ~ /^(auth_err|user_unknown)=/)) { sub(/^[^=]*=/, "", a[i]); return a[i] }
        if (a[i] ~ /^default=/) d = substr(a[i], 9) }
      return d
    }
    BEGIN { PASS = "^pam_(env|nologin|faildelay|securetty|shells|group|cap|gnome_keyring|kwallet5?|ecryptfs|fscrypt|mount|listfile|succeed_if|localuser|access|time|limits|tally2?|exec|echo|warn|debug|issue|motd|lastlog|mail|umask|selinux|sepermit|systemd|loginuid|keyinit|xauth|namespace|mkhomedir|tmpdir|ck_connector)\\.so$" }
    /^[ \t]*(#|$)/ { next }
    /^[ \t]*@include[ \t]+common-auth/ { C[++n] = "requisite"; M[n] = "common-auth"; next }
    { l = tolower($0); if (l !~ /^[ \t]*-?auth[ \t]/) next
      sub(/^[ \t]*-?auth[ \t]+/, "", l); n++
      if (substr(l, 1, 1) == "[") { i = index(l, "]"); C[n] = substr(l, 2, i - 2); l = substr(l, i + 1) } else { C[n] = l; sub(/[ \t].*/, "", C[n]); sub(/^[^ \t]+/, "", l) }
      sub(/^[ \t]+/, "", l); A[n] = l; sub(/[ \t].*/, "", l); sub(/.*\//, "", l); M[n] = l
      if (C[n] == "include" || C[n] == "substack") { C[n] = "requisite"; M[n] = "common-auth" } }
    END {
      if (!n) { print right ? "grant" : "deny"; exit }   # libpam uses /etc/pam.d/other
      for (i = 1; i <= n; i++) {
        if (M[i] == "pam_unix.so" || M[i] == "common-auth") ret = right ? "success" : "fail"
        else if (M[i] == "pam_permit.so") ret = "success"
        else if (M[i] == "pam_faillock.so") ret = A[i] ~ /authfail/ ? "ignore" : "success"
        else if (M[i] ~ /^pam_(deny|rootok|sss|winbind|krb5|ldap|fprintd|u2f|wheel)\.so$/) ret = "fail"
        else if (C[i] !~ /^(required|requisite|optional)$/) ret = "fail"
        else ret = (right || (M[i] ~ PASS && A[i] !~ /expose_authtok/)) ? "success" : "fail"
        x = act(C[i], ret)
        if (x == "ok" || x == "done") { if ((imp == "" || (imp == "+" && st)) && ret != "ignore") { imp = "+"; st = (ret == "success") }; if (x == "done" && imp == "+") break }
        else if (x == "bad" || x == "die") { imp = "-"; if (x == "die") break }
        else if (x == "reset") imp = ""
        else if (x ~ /^[0-9]+$/) { i += x; if (i > n) { imp = "-"; break } }
      }
      print (imp == "+" && st) ? "grant" : "deny"
    }' "$1"
}
# pam_auth_rebuild FILE: the auth part as pam-auth-update writes it. A pam_permit line other than the stock "required" one
# goes, "requisite pam_deny" stands before that one, and a correct password jumps from its module to the required
# pam_permit whatever lines are in between.
pam_auth_rebuild() {
  awk '
    function put(t, a) { O[++o] = t; ON[o] = a }
    { L[NR] = $0; l = tolower($0); if (l !~ /^[ \t]*-?auth[ \t]/) next
      sub(/^[ \t]*-?auth[ \t]+/, "", l); if (substr(l, 1, 1) == "[") { c = "["; sub(/^[^]]*\][ \t]*/, "", l) } else { c = l; sub(/[ \t].*/, "", c); sub(/^[^ \t]+[ \t]+/, "", l) }
      sub(/[ \t].*/, "", l); sub(/.*\//, "", l); A[NR] = 1
      if (l == "pam_permit.so") { if (c == "required") { if (last && !P) P = NR } else A[NR] = 2 }
      else if (l ~ /^pam_(unix|sss|winbind|krb5|ldap|fprintd)\.so$/) { last = NR; W[NR] = 1; P = deny = 0; tail = NR }
      else if (l == "pam_faillock.so" && last && !P) tail = NR
      else if (l == "pam_deny.so" && last && !P && c ~ /^requi/) { deny = NR; tail = NR } }
    END {
      if (!last) { for (i = 1; i <= NR; i++) print L[i]; exit }
      for (i = 1; i <= NR; i++) {
        if (i == P && !deny) put("auth\trequisite\t\t\tpam_deny.so", 1)
        if (i == P) end = o + 1
        if (A[i] == 2) put("# disabled by cp scripts: " L[i], 0); else put(L[i], A[i])
        if (W[i]) J[o] = 1
        if (!P && i == tail) { if (!deny) put("auth\trequisite\t\t\tpam_deny.so", 1); put("auth\trequired\t\t\tpam_permit.so", 1); end = o }
      }
      for (i = o; i > 0; i--) {
        if (J[i] && i < end) { if (O[i] ~ /success=[0-9]/) sub(/success=[0-9]+/, "success=" (k + 0), O[i]); sub(/default=[0-9]+/, "default=ignore", O[i]) }
        if (i < end && ON[i]) k++
      }
      for (i = 1; i <= o; i++) print O[i]
    }' "$1"
}
# pam_auth_edit FILE COMMAND ARGS...: COMMAND prints the new text. A wrong password must be refused by the result, and a
# right one accepted if it was before. If the jump counts no longer fit, the auth part is rebuilt; if that does not help
# either, FILE is left as it is (a wrong one may still work only when it did before, for another reason).
pam_auth_edit() {
  local f=$1 t was open; shift
  t=$(mktemp) || return 1; was=$(pam_auth_sim "$f" right); open=$(pam_auth_sim "$f" wrong)
  PAM_OWN=0; pam_sane "$f" || PAM_OWN=1   # a service's own stack without pam_unix (virtual users): the lines are checked
  "$@" >"$t" || { rm -f "$t"; return 1; }
  if ! pam_auth_good "$t" "$was" && grep -Eq '^[[:space:]]*-?auth[[:space:]].*pam_unix\.so' "$t"; then pam_auth_rebuild "$t" >"$t.n" && cat "$t.n" >"$t"; rm -f "$t.n"; fi
  if ! pam_auth_good "$t" "$was" "$open"; then rm -f "$t"; echo "$f: no safe edit found (a right password must work, a wrong one must not); left unchanged"; return 1; fi
  backup_file "$f"; put_back "$t" "$f"
}
pam_auth_good() { # FILE RIGHT_BEFORE [WRONG_BEFORE]
  { pam_sane "$1" || { (( ${PAM_OWN:-0} )) && pam_sane_lines "$1"; }; } && { [[ ${3:-} == grant ]] || [[ $(pam_auth_sim "$1" wrong) == deny ]]; } &&
    { [[ $2 != grant ]] || [[ $(pam_auth_sim "$1" right) == grant ]]; }
}
pam_comment_out() { sed -E "s/^(${2#^}.*)\$/# disabled by cp scripts: \\1/I" "$1"; }   # FILE ERE (libpam takes "AUTH Sufficient" too)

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
  if ! fl_has preauth || ! fl_has authfail || ! pam_sane "$CA" || [[ $(pam_auth_sim "$CA" right) != grant ]]; then
    echo "pam-auth-update did not produce a usable common-auth; restoring the backup"
    cat "$CP_BACKUP$CA" >"$CA"
    return 1
  fi
}
# It locks only with two lines: "authfail" counts the wrong passwords, "preauth" refuses the locked account.
fl_has() { grep -Eq "^[[:space:]]*-?auth[[:space:]].*pam_faillock\.so([[:space:]].*)?[[:space:]]$1([[:space:]]|\$)" "$CA"; }
fl_complete() { # the missing line of the two, around the modules that check the password
  local t; t=$(mktemp) || return 1
  awk -v pre="$(fl_has preauth || echo 1)" -v af="$(fl_has authfail || echo 1)" '
    { L[NR] = $0 } /^[ \t]*-?auth[ \t].*pam_(unix|sss|winbind|krb5|ldap|fprintd)\.so/ { if (!first) first = NR; last = NR }
    END { for (i = 1; i <= NR; i++) {
      if (pre && i == first) print "auth\trequisite\t\t\tpam_faillock.so preauth"
      print L[i]
      if (af && i == last) print "auth\t[default=die]\t\t\tpam_faillock.so authfail" } }' "$CA" >"$t" && pam_auth_rebuild "$t"
  rm -f "$t"
}
fl_complete_set() { pam_auth_edit "$CA" fl_complete && fl_has preauth && fl_has authfail; }
if fl_has preauth && fl_has authfail; then
  ok "pam_faillock is in $CA (preauth and authfail)"
elif grep -Eq '^[^#]*pam_faillock\.so' "$CA"; then
  flm="$CA has only one of the two pam_faillock lines (preauth and authfail), so no account is ever locked"
  if [[ ${ENABLE_LOCKOUT,,} == no ]]; then report "$flm (ENABLE_LOCKOUT=no)"
  elif ! is_apply || [[ ${ENABLE_LOCKOUT,,} == yes ]] || confirm_strict "$flm. Add the missing line? A mistake here can block every login. Is a second root shell open?"; then fix "$flm: add the missing line" fl_complete_set; fi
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
  # fail_interval: the seconds within which the failures are counted (900 when unset). A short one never adds up.
  cur=$(flc_get fail_interval)
  [[ -n $cur ]] && { [[ $cur =~ ^[0-9]+$ ]] && (( cur >= 900 )) || fix "$FLC: fail_interval = 900 (was $cur)" flc_set fail_interval 900; }
fi
# Options on a pam_faillock.so line win over faillock.conf, on each line for itself: a deny= larger than LOCKOUT_DENY (or 0)
# is lowered, a shorter unlock_time= or fail_interval= raised, and conf= (another file) goes. authfail stops counting at its
# own number, so with a larger one on preauth no account is ever locked: every line gets the smallest.
fl_opts() { grep -E '^[^#]*pam_faillock\.so' "$1" | grep -oE "[[:space:]]$2=[0-9]+" | cut -d= -f2 | sort -un; }
fl_opt_set() { # FILE KEY NEW BAD...
  local f=$1 k=$2 n=$3 v e=""; shift 3
  for v in "$@"; do e+="/^[^#]*pam_faillock\.so/ s/([[:space:]])$k=$v([[:space:]]|\$)/\1$k=$n\2/;"; done
  safe_sed "$f" pam_sane "$e"
}
for f in "$CA" /etc/pam.d/common-account; do
  [[ -f $f ]] || continue
  grep -Eq '^[^#]*pam_faillock\.so.*[[:space:]]conf=' "$f" &&
    fix "$f: conf= off pam_faillock.so ($FLC applies)" safe_sed "$f" pam_sane '/^[^#]*pam_faillock\.so/ s/[[:space:]]+conf=[^[:space:]]+//g'
  dn=$LOCKOUT_DENY; for v in $(fl_opts "$f" deny); do (( 10#$v >= 1 && 10#$v < dn )) && dn=$((10#$v)); done
  if [[ -n $(fl_opts "$f" deny) && -f $FLC ]] && grep -E '^[[:space:]]*-?auth[[:space:]].*pam_faillock\.so' "$f" | grep -qv 'deny='; then   # that line reads the file
    v=$(flc_get deny)
    if [[ $v =~ ^[0-9]+$ ]] && (( 10#$v >= 1 && 10#$v < dn )); then dn=$((10#$v))
    elif [[ $v != "$dn" ]]; then fix "$FLC: deny = $dn (as on the pam_faillock.so line that has its own number)" flc_set deny "$dn"; fi
  fi
  bad=(); for v in $(fl_opts "$f" deny); do (( 10#$v != dn )) && bad+=("$v"); done
  (( ${#bad[@]} )) && fix "$f: deny=$dn on pam_faillock.so (was ${bad[*]})" fl_opt_set "$f" deny "$dn" "${bad[@]}"
  ul=${LOCKOUT_UNLOCK:-900}; [[ $ul =~ ^[0-9]+$ ]] || ul=900
  bad=(); for v in $(fl_opts "$f" unlock_time); do (( 10#$v != 0 && 10#$v < ul )) && bad+=("$v"); done
  (( ${#bad[@]} )) && fix "$f: unlock_time=$ul on pam_faillock.so (was ${bad[*]})" fl_opt_set "$f" unlock_time "$ul" "${bad[@]}"
  bad=(); for v in $(fl_opts "$f" fail_interval); do (( 10#$v < 900 )) && bad+=("$v"); done
  (( ${#bad[@]} )) && fix "$f: fail_interval=900 on pam_faillock.so (was ${bad[*]})" fl_opt_set "$f" fail_interval 900 "${bad[@]}"
done

# ---------- null passwords ----------
CP_CAT="PAM"
section "Authentication that lets anyone in (pam_permit)"
# "auth sufficient pam_permit.so" ends the auth stack with success: su/sudo/login without a password. Stock stacks only
# use pam_permit as "required" after pam_deny. Scored on practice images (su). Commented out; pam_auth_edit checks what
# the stack does afterwards. Also when pam_deny is missing or was turned into pam_permit, or a failed pam_unix jumps on.
npp=0
pam_any='([^[:space:]]*[^[:alnum:]_])?'   # an optional path before the module
pam_ends="^[[:space:]]*-?auth[[:space:]]+(sufficient|\\[[^]]*success=(done|ok)[^]]*\\])[[:space:]]+$pam_any"
ppm_ere="^[[:space:]]*-?auth[[:space:]]+(sufficient|\\[[^]]*success=(done|ok|[0-9]+)[^]]*\\])[[:space:]]+${pam_any}pam_permit\\.so"
# "auth sufficient pam_listfile.so ... sense=allow": every user named in the list signs in with ANY password.
plf_ere="${pam_ends}pam_listfile\\.so.*sense=allow"
# "auth sufficient pam_wheel.so trust" (su): members of the group (wheel, or group=NAME) become root with no password at
# all (pam_wheel(8) "trust"). Commented out; the plain "auth required pam_wheel.so" that limits su to a group stays.
pwt_ere='^[[:space:]]*-?auth[[:space:]]+(sufficient|\[[^]]*success=(done|ok)[^]]*\])[[:space:]]+([^[:space:]]*[^[:alnum:]_])?pam_wheel\.so([[:space:]].*)?[[:space:]]trust([[:space:]]|$)'
# "auth sufficient pam_succeed_if.so ... user ingroup NAME" lets that group in with any password.
psi_ere="^[[:space:]]*-?auth[[:space:]]+sufficient[[:space:]]+${pam_any}pam_succeed_if\\.so"
pam_open_lines() { # FILE ERE WHAT
  local l; l=$(grep -Ei "$2" "$1" | paste -sd';'); [[ -n $l ]] || return 1
  npp=$((npp+1))
  if [[ ${PAM_PERMIT_FIX,,} == no ]]; then report "$1: $3: $l"
  else fix "$1: comment out '$l' ($3)" pam_auth_edit "$1" pam_comment_out "$1" "$2"; fi
}
# pam_as_shipped FILE: the file is, byte for byte, what its package installed. FRR ships "auth sufficient pam_permit.so" for vtysh
# (who may use it is decided by the group of its socket, frrvty), and loads its own settings through vtysh: without that line
# every daemon starts with no settings at all.
pam_as_shipped() {
  local s; s=$(md5sum <"$1" | cut -d' ' -f1)
  dpkg-query -W -f='${Conffiles}\n' 2>/dev/null | awk -v f="$1" -v s="$s" '$1 == f && $2 == s { ok = 1 } END { exit !ok }'
}
for f in "$CA" /etc/pam.d/*; do   # common-auth first: the other files include it
  [[ -f $f ]] || continue
  [[ $f == "$CA" ]] && { (( ${ca_done:-0} )) && continue; ca_done=1; }
  if grep -Eiq "$ppm_ere" "$f" && pam_as_shipped "$f"; then info "$f: pam_permit stays, the file is as its package ships it"; continue; fi
  n=$npp
  pam_open_lines "$f" "$ppm_ere" "authentication succeeds without a password"
  pam_open_lines "$f" "$plf_ere" "users in its list sign in with any password"
  pam_open_lines "$f" "$pwt_ere" "pam_wheel trust: a group gets root with no password"
  pam_open_lines "$f" "$psi_ere" "a group signs in with any password"
  if (( npp > n )) && { ! is_apply || [[ ${PAM_PERMIT_FIX,,} == no ]]; }; then continue; fi   # named above
  [[ $(pam_auth_sim "$f" wrong) == grant ]] || continue
  if grep -Eiq '^[[:space:]]*-?auth[[:space:]].*pam_unix\.so' "$f"; then
    npp=$((npp+1))
    if [[ ${PAM_PERMIT_FIX,,} == no ]]; then report "$f accepts a wrong password: no pam_deny stops it after pam_unix"
    else fix "$f accepts a wrong password: put 'auth requisite pam_deny.so' back after pam_unix" pam_auth_edit "$f" pam_auth_rebuild "$f"; fi
  elif grep -Eiq '^[[:space:]]*-?auth[[:space:]].*pam_permit\.so' "$f"; then
    case $f in *autologin*|*greeter*|*launch-environment*) ;;   # their stock files ask no password
      *) npp=$((npp+1)); report "$f lets everyone in (pam_permit, and nothing checks the password) - compare it with the package's file" ;; esac
  fi
done
(( npp )) || ok "no auth stack accepts a wrong password (pam_permit, pam_listfile, pam_wheel, pam_succeed_if)"

section "Null passwords, minimum length, history"
# Without nullok an account with a blank password cannot sign in or use sudo any more. When that is your own account
# it stays until you have set a password.
self_blank=""
for u in "$SELF_USER" "$INVOKER"; do [[ $u != root ]] && getent shadow "$u" | grep -q '^[^:]*::' && self_blank=$u; done
if grep -Eq '^[^#]*pam_unix\.so.*\bnullok' "$CA" && [[ -n $self_blank ]]; then
  end_warn "nullok stays in $CA: your account $self_blank has a BLANK password and could not use sudo without it. Set one (passwd $self_blank), then run this module again"
elif grep -Eq '^[^#]*pam_unix\.so.*\bnullok' "$CA"; then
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
  # enforcing = 0 only prints a warning and takes the bad password. A file in pwquality.conf.d counts when this one is silent.
  for kv in "enforcing 1" "dictcheck 1" "usercheck 1" "enforce_for_root 1"; do
    set -- $kv; cur=$(pwq_get "$1")
    if [[ $1 == enforce_for_root ]]; then pwq_root_on && { ok "$PWQ: enforce_for_root"; continue; }
      fix "$PWQ: enforce_for_root (the rules apply to root too)" pwq_root_set; continue; fi
    [[ -z $cur ]] && cur=$(cat "$PWQ".d/*.conf 2>/dev/null | sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p" | tail -1)
    [[ $cur == 0 ]] && fix "$PWQ: $1 = 1 (was 0)" pwq_set "$1" 1
  done
fi
# Options on the pam_pwquality.so line win over pwquality.conf: the ones that switch a check off, or are weaker than the
# config, are taken out so that the file applies.
pwq_weak=()
for o in $(grep -E '^[^#]*pam_pwquality\.so' "$CPW" | grep -oE '(enforcing|dictcheck|usercheck|minclass|difok|maxrepeat)=[0-9]+' | sort -u); do
  v=$((10#${o#*=}))
  case ${o%%=*} in
    enforcing|dictcheck|usercheck) (( v == 0 )) ;;
    minclass) mc=${PASS_MIN_CLASS:-3}; [[ $mc =~ ^[1-4]$ ]] || mc=3; [[ ${PASS_CLASSES,,} != no ]] && (( v < mc )) ;;
    difok) (( v < PASS_DIFOK )) ;;
    maxrepeat) (( v == 0 || v > PASS_MAXREPEAT )) ;;
  esac && pwq_weak+=("$o")
done
e=""; for o in "${pwq_weak[@]}"; do e+="/^[^#]*pam_pwquality\.so/ s/[[:space:]]+$o([[:space:]]|\$)/\1/g;"; done
[[ -n $e ]] && fix "$CPW: ${pwq_weak[*]} off pam_pwquality.so ($PWQ applies)" safe_sed "$CPW" pam_sane "$e"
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
# The minimum age stays below the maximum, or nobody could change a password in time.
(( PASS_MIN_DAYS < PASS_MAX_DAYS )) || { report "PASS_MIN_DAYS=$PASS_MIN_DAYS is not below PASS_MAX_DAYS=$PASS_MAX_DAYS - using $((PASS_MAX_DAYS-1))"; PASS_MIN_DAYS=$((PASS_MAX_DAYS-1)); }
cur=$(kv_space_get $LD PASS_MIN_DAYS)
if [[ $cur =~ ^[0-9]+$ ]] && (( cur >= PASS_MIN_DAYS && (cur <= 7 || cur == PASS_MIN_DAYS) )); then ok "PASS_MIN_DAYS $cur"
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

# ---------- a generated password ----------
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

# ---------- root and empty passwords ----------
section "Root account and empty passwords"
rh=$(getent shadow root | cut -d: -f2)
if ! getent shadow root >/dev/null; then
  err "cannot read the shadow entry for root"
elif [[ -z $rh ]]; then
  backup_file /etc/shadow
  fix "lock root: its password is blank (passwd -l root)" passwd -l root
elif [[ $rh != '!'* && $rh != '*'* ]]; then   # $id$ hashes and the old DES ones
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
  # The weak-password step below gives other accounts a new password, but keeps out of the administrators' ones: a locked
  # administrator could not sign in at all.
  if in_list "$u" "${AUTHORIZED_ADMINS[@]}" && ! listed_password "$u"; then
    if [[ ${WEAK_FIX,,} != no && ${FORENSICS_DONE,,} == yes ]]; then set_strong_pw "$u" "is an administrator with a BLANK password"; continue; fi
    end_warn "$u is an administrator with a blank password: it is locked. Give it one: passwd $u, or SET_PASSWORDS"
  fi
  fix "lock $u: its password is blank (passwd -l $u)" passwd -l "$u"
done </etc/shadow

# ---------- per-user maximum age ----------
section "Minimum age and warning per user"
# login.defs only applies to accounts created later. A State-round Mint image scored "user X has a minimum password
# age" separately, which reads that user's own shadow field.
while read -r u; do
  IFS=: read -r _ _ _ min _ warn _ < <(getent shadow "$u")
  todo=()
  [[ $min =~ ^[0-9]+$ ]] && (( min >= PASS_MIN_DAYS && (min < PASS_MAX_DAYS || min == PASS_MIN_DAYS) )) || todo+=(-m "$PASS_MIN_DAYS")
  [[ $warn =~ ^[0-9]+$ ]] && (( warn >= wa )) || todo+=(-W "$wa")
  if (( ${#todo[@]} )); then backup_file /etc/shadow; fix "chage ${todo[*]} $u (min ${min:-unset}, warn ${warn:-unset})" chage "${todo[@]}" "$u"
  else ok "$u: minimum age $min, warning $warn days"; fi
done < <(human_users)

section "Maximum password age per user"
today=$(( $(date +%s) / 86400 ))
while read -r u; do
  IFS=: read -r _ h last _ max _ < <(getent shadow "$u")
  if [[ -z $last && -n $h && $h != '!'* && $h != '*'* ]]; then
    # An empty last-change date switches ageing off for the account, whatever the maximum says.
    backup_file /etc/shadow
    [[ $max =~ ^[0-9]+$ ]] && (( max >= 1 && max <= PASS_MAX_DAYS )) || max=$PASS_MAX_DAYS
    fix "chage -M $max $u, and mark the password as changed today (no date was set, so it never expired)" chage -d "$(date +%F)" -M "$max" "$u"
    continue
  fi
  [[ $max =~ ^[0-9]+$ ]] && (( max >= 1 && max <= PASS_MAX_DAYS )) && { ok "$u: maximum age $max days"; continue; }
  # Also for a locked password: key log-ins, cron and sudo of an expired account are refused too.
  if [[ $last =~ ^[0-9]+$ ]] && (( last > 0 && last + PASS_MAX_DAYS <= today )); then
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
generated_password() { awk -v u="$1" '{ l = $0; sub(/^[^ ]+ /, "", l) } index(l, u ":") == 1 { p = substr(l, length(u) + 2) } END { if (p != "") print p }' "$CP_STATE_DIR/cp-state/generated-passwords.txt" 2>/dev/null; }
section "Weak passwords"
while read -r u; do
  listed_password "$u" && continue
  # A daemon's account with a person's UID (vmail 5000): no shell, no password, not in the README. It gets none.
  IFS=: read -r _ _ _ _ _ _ sh < <(getent passwd "$u")
  ! is_authorized "$u" && [[ $sh == */nologin || $sh == */false ]] && getent shadow "$u" | grep -q '^[^:]*:[!*]' && continue
  # A second run keeps the password the first one made: the team may have handed it out already.
  gp=$(generated_password "$u")
  if [[ -n $gp ]] && pw_matches "$u" "$gp"; then ok "$u still has the strong password an earlier run set"; continue; fi
  weak=""
  for guess in "$u" "${u}123" "${u}1" password Password1 password1 123456 12345678 123456789 changeme letmein qwerty abc123 admin welcome; do
    if pw_matches "$u" "$guess"; then weak="has an obvious password"; break; fi
  done
  if [[ -n $weak ]]; then
    set_strong_pw "$u" "$weak"
  elif have_userlists && ! in_list "${u,,}" "${AUTHORIZED_ADMINS[@],,}" && ! is_self "$u"; then
    # Not an administrator and the README did not give a password to keep.
    set_strong_pw "$u" "is not an administrator and the README asks for a strong password"
  fi
done < <(human_users)

CP_CAT="PAM"
section "Groups and capabilities handed out at sign-in (pam_group, pam_cap)"
# /etc/security/group.conf (pam_group) adds groups to an account for the time it is signed in: a line that gives a powerful
# group (sudo, adm, shadow, disk, docker ...) to anybody but the authorized administrators makes them administrator at the
# console. /etc/security/capability.conf (pam_cap) hands capabilities to an account at sign-in (cap_dac_read_search reads
# every file); only "none *" is stock. Such lines are commented out; PAM_GRANTS_FIX=no only reports them.
pam_grant_off() { sed -E "s|^${2}\$|# disabled by cp scripts: &|" "$1" >"$1.cp.$$" && cat "$1.cp.$$" >"$1"; rm -f "$1.cp.$$"; }
pam_grant_line() { # FILE LINE WHY
  if [[ ${PAM_GRANTS_FIX,,} == no ]]; then report "$1: $3: $2"
  else fix "$1: comment out '$2' ($3)" pam_grant_off "$1" "$(sed -E 's/[][\\.*^$|/+?(){}]/\\&/g' <<<"$2")"; fi
}
ng=0
GC=/etc/security/group.conf
if [[ -f $GC ]]; then
  while IFS= read -r l; do
    [[ $l =~ ^[[:space:]]*(#|$) ]] && continue
    IFS=';' read -r _ _ us _ gs <<<"$l"
    us=${us//[[:space:]]/}; gs=${gs//,/ }; hit=""
    for g in $gs; do case $g in sudo|admin|wheel|root|adm|shadow|disk|lxd|docker|lpadmin|libvirt) hit+="$g " ;; esac; done
    [[ -n $hit ]] || continue
    others=""
    if [[ $us == '*' || $us == *'*'* || $us == '!'* || $us == *'%'* || $us == *'&'* || $us == *'|'* ]]; then others="$us"
    else in_list "$us" "${AUTHORIZED_ADMINS[@]}" || is_self "$us" || others=$us; fi
    [[ -n $others ]] || continue
    ng=$((ng+1)); pam_grant_line "$GC" "$l" "gives ${hit% } to $others at sign-in"
  done < <(cat "$GC")
fi
CC=/etc/security/capability.conf
if [[ -f $CC ]]; then
  while IFS= read -r l; do
    [[ $l =~ ^[[:space:]]*(#|$) ]] && continue
    read -r caps who _ <<<"$l"
    [[ ${caps,,} == none ]] && continue
    ng=$((ng+1)); pam_grant_line "$CC" "$l" "hands ${caps} to ${who:-?} at sign-in"
  done < <(cat "$CC")
fi
(( ng )) || ok "pam_group and pam_cap hand out no powerful group or capability"

CP_CAT="PASSWORDS"
# An NSS module that no package installed can answer user lookups in place of the real accounts. A packaged one that is
# not a usual source (extrausers, a database) may hold real accounts: only reported.
section "Name service modules"
NSS_OK=' files compat systemd dns nis db ldap sss winbind mdns mdns4 mdns_minimal mdns4_minimal myhostname resolve lwres wins nisplus hesiod cache '
nss_file() { find /lib /usr/lib /usr/local/lib -maxdepth 2 -name "libnss_$1.so.2" 2>/dev/null | head -1; }
nss_drop_stream() { # NAME...: without these sources (and the [action] after them) on the account lines; comments stay
  local n e="" l c
  for n in "$@"; do e+="s/[[:space:]]+${n//./\\.}([[:space:]]*\\[[^]]*\\])*([[:space:]]|\$)/\\2/g;"; done
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*(passwd|group|shadow|initgroups): ]]; then
      c=""; [[ $l == *'#'* ]] && { c="#${l#*#}"; l=${l%%#*}; }
      l=$(sed -E "$e" <<<"$l"); [[ $l =~ :[[:space:]]*$ ]] && l="${l%%:*}: files"   # never a line without a source
      l+=$c
    fi
    printf '%s\n' "$l"
  done </etc/nsswitch.conf
}
if [[ -f /etc/nsswitch.conf ]]; then
  nss_bad=(); nss_n=0
  while read -r db rest; do
    [[ $db == passwd: || $db == group: || $db == shadow: || $db == initgroups: ]] || continue
    rest=$(sed -E 's/#.*//; s/\[[^]]*\]/ /g' <<<"$rest")
    for tok in $rest; do
      [[ $NSS_OK == *" $tok "* ]] || in_list "$tok" "${nss_bad[@]}" && continue
      [[ $tok =~ ^[A-Za-z0-9_.-]+$ ]] || continue
      nss_n=$((nss_n+1)); nf=$(nss_file "$tok")
      if [[ -z $nf ]]; then report "nsswitch.conf ($db) names $tok, but there is no libnss_$tok.so.2 - take the word out by hand"
      elif is_pkg_file "$nf"; then report "nsswitch.conf ($db) asks $tok ($nf, from a package): accounts can come from there too - see getent ${db%:}"
      else nss_bad+=("$tok"); fi
    done
  done < <(grep -Ev '^[[:space:]]*(#|$)' /etc/nsswitch.conf)
  if (( nss_n == 0 )); then ok "nsswitch.conf uses only known modules"
  elif (( ${#nss_bad[@]} )) && forensics_gate "remove NSS modules from nsswitch.conf"; then
    fix "remove NSS module(s) no package installed from nsswitch.conf: ${nss_bad[*]}" edit_file_with /etc/nsswitch.conf nss_drop_stream "${nss_bad[@]}"
  fi
fi

if (( N_CHANGED )); then
  printf '%s\n' "${C_RED}${C_BLD}PAM or passwords changed. In ANOTHER terminal test now:  sudo -k; sudo true   and   su - $SELF_USER${C_RST}"
  info "to undo a PAM edit: cp -a $CP_BACKUP/etc/pam.d/. /etc/pam.d/"
fi
cp_done
