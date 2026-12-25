#!/usr/bin/env bash
# freebsd/10-users.sh - accounts, groups, wheel/operator, hidden and UID 0 accounts, sudoers and doas.conf.
# Accounts live in /etc/master.passwd (pw(8) edits it and runs pwd_mkdb). Administrators are the members of wheel
# (su, and the %wheel rule in sudoers / ":wheel" in doas.conf).
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "USERS" "$@"

ADMIN_GROUP=wheel
del_user() { pkill -KILL -u "$1" 2>/dev/null; sleep 1; pw userdel -n "$1" -r; }
make_user() { pw useradd -n "$1" -m -s /bin/sh; }
on() { [[ ${!1,,} != no ]]; }   # option switch: on unless "no"

USER_CHANGES_OK=1
if ! have_userlists; then
  USER_CHANGES_OK=0
  report "AUTHORIZED_ADMINS and AUTHORIZED_USERS are empty - no user will be added, removed or changed"
elif [[ -z $SELF_USER || $SELF_USER == root ]]; then
  USER_CHANGES_OK=0
  report "cannot tell which account is yours - set CURRENT_USER in config.conf; no user changes will be made"
elif ! in_list "$SELF_USER" "${AUTHORIZED_ADMINS[@]}"; then
  USER_CHANGES_OK=0
  report "your account '$SELF_USER' is not in AUTHORIZED_ADMINS - the config looks wrong, so no user changes will be made"
fi

# ---------- requested groups and new accounts ----------
section "README requests: groups and new accounts"
if (( USER_CHANGES_OK )); then
  for g in "${GROUPS_CREATE[@]}"; do
    if group_exists "$g"; then ok "group $g exists"
    else backup_accounts; fix "create group $g" pw groupadd -n "$g"; fi
  done
  for e in "${NEW_USERS[@]}"; do
    u=${e%%:*}; role=${e#*:}
    is_authorized "$u" || { err "NEW_USERS: $u is not authorized (the config did not load?)"; continue; }
    if user_exists "$u"; then ok "user $u exists"
    else
      backup_accounts
      fix "create user $u with a home directory (no password yet - put one in SET_PASSWORDS and run 20-passwords-pam.sh)" make_user "$u"
    fi
    [[ $role == admin ]] && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && err "NEW_USERS: $u is marked admin but is not in AUTHORIZED_ADMINS"
  done
  for e in "${GROUP_ADD[@]}"; do
    u=${e%%:*}; g=${e#*:}
    if ! group_exists "$g"; then
      in_list "$g" "${GROUPS_CREATE[@]}" && ! is_apply && { would "add $u to group $g (after the group is created)"; continue; }
      report "GROUP_ADD: group $g does not exist (add it to GROUPS_CREATE if the README asks for it)"; continue
    fi
    if ! user_exists "$u"; then report "GROUP_ADD: user $u does not exist"; continue; fi
    if in_group "$u" "$g"; then ok "$u is in group $g"
    else backup_accounts; fix "add $u to group $g" pw groupmod -n "$g" -m "$u"; fi
  done
fi

# ---------- unauthorized and missing accounts ----------
section "Accounts compared with the README lists"
mapfile -t HUMANS < <(human_users)
if (( USER_CHANGES_OK )); then
  to_delete=()
  for u in "${HUMANS[@]}"; do
    is_authorized "$u" && continue
    if is_self "$u"; then err "$u is the account you are using but is not authorized - never deleted"; continue; fi
    to_delete+=("$u")
  done
  for u in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do
    user_exists "$u" || report "authorized user $u has no account (check spelling in config.conf; create it only if the README says to)"
  done
  n_auth_present=0
  for u in "${HUMANS[@]}"; do is_authorized "$u" && n_auth_present=$((n_auth_present+1)); done
  if (( ${#to_delete[@]} == 0 )); then
    ok "no unauthorized accounts with UID >= $UID_MIN"
  elif (( ${#to_delete[@]} >= n_auth_present )); then
    err "config would delete ${#to_delete[@]} accounts and keep $n_auth_present - that looks like a wrong config; nothing deleted: ${to_delete[*]}"
  else
    for u in "${to_delete[@]}"; do
      if ! on USER_DELETE; then report "unauthorized user $u (USER_DELETE=no) - delete by hand: pw userdel -n $u -r"; continue; fi
      if ! is_apply; then would "delete unauthorized user $u and its home directory (pw userdel -r)"; continue; fi
      forensics_gate "delete user $u" || continue
      backup_accounts
      fix "delete unauthorized user $u and its home directory" del_user "$u"
    done
  fi
else
  info "human accounts (UID >= $UID_MIN): ${HUMANS[*]}"
fi

# ---------- hidden accounts ----------
section "Hidden login accounts (UID 1-$((UID_MIN-1)))"
found_hidden=0
while IFS=: read -r u hash uid _ _ _ _ _ home shell; do
  [[ -z $u || $u == \#* ]] && continue
  [[ $uid =~ ^[0-9]+$ ]] || continue
  (( uid >= 1 && uid < UID_MIN )) || continue
  reasons=()
  hash_usable "$hash" && reasons+=("has a usable password")
  [[ -z $hash ]] && reasons+=("has an EMPTY password")
  [[ $home == /home/* || $home == /usr/home/* ]] && [[ -d $home ]] && reasons+=("home directory $home exists")
  [[ -n $shell ]] && grep -qxF "$shell" /etc/shells 2>/dev/null && reasons+=("login shell $shell")
  (( ${#reasons[@]} )) || continue
  found_hidden=1
  if is_authorized "$u"; then info "$u (UID $uid) is authorized but has a system UID: ${reasons[*]}"; continue; fi
  # A usable (or empty) password on a system UID is a hidden person's account; stock service accounts have "*".
  if { hash_usable "$hash" || [[ -z $hash ]]; } && (( USER_CHANGES_OK )) && on HIDDEN_USER_FIX && ! is_self "$u"; then
    if ! is_apply; then would "delete hidden user $u (UID $uid: ${reasons[*]}) - you will be asked first"; continue; fi
    forensics_gate "delete hidden user $u" || continue
    confirm "Delete hidden user $u (UID $uid: ${reasons[*]})?" || continue
    backup_accounts
    fix "delete hidden user $u" del_user "$u"
  elif on SYSTEM_SHELL_FIX && [[ ${reasons[*]} == "login shell $shell" && $u != toor ]] && (( USER_CHANGES_OK )); then
    # A stock service account (games, news, uucp...) given a real login shell and nothing else: back to nologin,
    # as on Linux. The account itself stays. Option SYSTEM_SHELL_FIX.
    if ! is_apply; then would "$u (UID $uid): login shell $shell -> /usr/sbin/nologin (a system account needs no interactive login)"; continue; fi
    backup_accounts
    fix "$u (UID $uid): login shell $shell -> /usr/sbin/nologin (a system account needs no interactive login)" pw usermod -n "$u" -s /usr/sbin/nologin
  else
    report "$u (UID $uid): ${reasons[*]} - service accounts can be legitimate; check the README"
  fi
done <"$MASTER_PASSWD"
(( found_hidden )) || ok "no system-UID account has a password, a /home directory or a login shell"

# ---------- UID 0 ----------
section "UID 0 accounts (root and the stock toor only)"
uid0_found=0
while IFS=: read -r u hash uid _; do
  [[ -z $u || $u == \#* ]] && continue
  [[ $uid == 0 && $u != root ]] || continue
  if [[ $u == toor ]]; then
    # FreeBSD ships toor (UID 0, "*" password = no login). A usable password makes it a second root.
    if hash_locked "$hash"; then ok "toor is the stock disabled account (password field '${hash:0:8}')"
    elif on TOOR_LOCK; then backup_accounts; fix "toor (UID 0) has a usable or empty password - set it back to '*'" master_passwd_sethash toor '*'
    else report "toor (UID 0) has a usable or empty password - set it to '*' with: vipw"; fi
    continue
  fi
  uid0_found=1
  if (( USER_CHANGES_OK )) && on UID0_FIX && ! is_authorized "$u" && ! is_self "$u"; then
    home=$(awk -F: -v u="$u" '$1==u {print $9}' "$MASTER_PASSWD")
    if ! is_apply; then would "delete UID 0 account $u (root under another name; master.passwd line removed, pwd_mkdb; home $home kept)"; continue; fi
    forensics_gate "delete UID 0 account $u" || continue
    fix "delete UID 0 account $u (root under another name)" master_passwd_drop "$u" &&
      [[ -n $home && $home != / && $home != /root && -d $home ]] && report "home of the deleted UID 0 account is still there: $home - read it, then remove by hand"
  else
    report "UID 0 account other than root: $u - remove its line with vipw (pw refuses UID 0 accounts)"
  fi
done <"$MASTER_PASSWD"
(( uid0_found )) || ok "no UID 0 account besides root and toor"
gid0=$(awk -F: '$4==0 && $1!="root" && $1!="toor" && $1 !~ /^#/ {print $1}' /etc/passwd | tr '\n' ' ')
[[ -n $gid0 ]] && report "accounts whose primary group is wheel (GID 0): $gid0"
dups=$(awk -F: '$1 !~ /^#/ {print $3}' /etc/passwd | sort | uniq -d | grep -vx 0 | tr '\n' ' ')
[[ -n $dups ]] && report "duplicate UIDs in /etc/passwd: $dups"
dupn=$(awk -F: '$1 !~ /^#/ {print $1}' /etc/passwd | sort | uniq -d | tr '\n' ' ')
[[ -n $dupn ]] && report "duplicate user names in /etc/passwd: $dupn"

# ---------- administrator rights ----------
section "Administrator rights (group $ADMIN_GROUP)"
if (( USER_CHANGES_OK )) && on ADMIN_GROUP_FIX; then
  while read -r u; do
    [[ -z $u || $u == root ]] && continue
    in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
    if is_self "$u"; then err "$u is you; not removing from $ADMIN_GROUP"; continue; fi
    user_exists "$u" || continue
    [[ $(id -g "$u" 2>/dev/null) == 0 ]] && { report "$u has wheel as primary group - change by hand: pw usermod -n $u -g $u"; continue; }
    backup_accounts
    fix "remove $u from group $ADMIN_GROUP (not an authorized administrator)" pw groupmod -n "$ADMIN_GROUP" -d "$u"
  done < <(group_members "$ADMIN_GROUP")
  for u in "${AUTHORIZED_ADMINS[@]}"; do
    user_exists "$u" || continue
    if in_group "$u" "$ADMIN_GROUP"; then ok "administrator $u is in $ADMIN_GROUP"
    else backup_accounts; fix "add authorized administrator $u to group $ADMIN_GROUP" pw groupmod -n "$ADMIN_GROUP" -m "$u"; fi
  done
  for g in "${ADMIN_ONLY_GROUPS[@]}"; do
    group_exists "$g" || continue
    while read -r u; do
      [[ -z $u || $u == root ]] && continue
      in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
      is_self "$u" && continue
      user_exists "$u" || continue
      backup_accounts
      fix "remove $u from group $g (admin-only group; not an authorized administrator)" pw groupmod -n "$g" -d "$u"
    done < <(getent group "$g" | cut -d: -f4 | tr ',' '\n')
  done
else
  info "members of $ADMIN_GROUP: $(group_members "$ADMIN_GROUP" | tr '\n' ' ')"
  for g in "${ADMIN_ONLY_GROUPS[@]}"; do group_exists "$g" && info "members of $g: $(group_members "$g" | tr '\n' ' ')"; done
fi
for g in kmem tty operator network dialer; do
  group_exists "$g" || continue
  extra=()
  while read -r u; do
    [[ -z $u || $u == root ]] && continue
    in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
    extra+=("$u")
  done < <(getent group "$g" | cut -d: -f4 | tr ',' '\n')
  (( ${#extra[@]} )) && report "non-administrators in privileged group $g: ${extra[*]} (remove with: pw groupmod -n $g -d NAME, unless the README explains it)"
done

# ---------- root ----------
section "root account"
rh=$(user_hash root)
if [[ -z $rh ]] && grep -q '^root:' "$MASTER_PASSWD"; then
  if on ROOT_EMPTY_LOCK; then fix "root has an EMPTY password - set it to '*' (admins use sudo/doas)" master_passwd_sethash root '*'
  else report "root has an EMPTY password - set one with: passwd root"; fi
elif hash_locked "$rh"; then ok "root's password is locked"
else info "root has a password set (if the README says never log in as root, lock it by hand: pw lock root)"; fi

section "Login shells"
while IFS=: read -r u _ uid _ _ _ shell; do
  [[ $u == \#* ]] && continue
  [[ $uid =~ ^[0-9]+$ ]] || continue
  (( uid >= UID_MIN && uid < 60000 )) || [[ $u == root ]] || continue
  case $shell in
    /bin/sh|/bin/csh|/bin/tcsh|/usr/local/bin/bash|/usr/local/bin/zsh|/usr/local/bin/fish) ;;
    /usr/sbin/nologin|/sbin/nologin) info "$u cannot log in (shell $shell)" ;;
    *) report "$u has an unusual shell: '$shell'" ;;
  esac
done </etc/passwd

# ---------- sudoers ----------
CP_CAT="SUDOERS"
section "Sudoers (/usr/local/etc/sudoers)"
SUDOERS=/usr/local/etc/sudoers
VISUDO=$(command -v visudo || echo /usr/local/sbin/visudo)
sudoers_comment() { # file line: comment out that exact active line
  local f=$1 l=$2 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  awk -v l="$l" '$0 == l && !d { print "# disabled by cp scripts: " $0; d=1; next } {print}' "$f" >"$t"
  if [[ -s $t ]] && "$VISUDO" -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_strip() { # file: drop NOPASSWD:, SETENV: and !authenticate from active lines
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  awk '/^[ \t]*#/ { print; next } { gsub(/NOPASSWD:[ \t]*/, ""); while (match($0, /(^|[ \t:=,)])SETENV:[ \t]*/)) { c = substr($0, RSTART, 1); $0 = substr($0, 1, RSTART - 1) (c ~ /[ \t:=,)]/ ? c : "") substr($0, RSTART + RLENGTH) } gsub(/(,[ \t]*)?!authenticate/, ""); if ($0 ~ /^Defaults[ \t]*$/) $0 = ""; print }' "$f" >"$t"
  if [[ -s $t ]] && "$VISUDO" -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_drop_mailer() { # file program: only that mailerpath option out of its Defaults line (the rest stays)
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  sudo_drop_default_stream "$f" "$(sudo_mailer_ere "$2")" >"$t"
  if grep -E '^[[:space:]]*Defaults' "$t" | grep -Eq "$(sudo_mailer_ere "$2")"; then echo "mailerpath=$2 is written in a way these scripts cannot take out of $f; left unchanged"; rm -f "$t"; return 1; fi
  if [[ -s $t ]] && "$VISUDO" -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_drop_default() { # file: weak options out of its Defaults lines
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  sudo_drop_default_stream "$f" >"$t"
  if [[ -s $t ]] && "$VISUDO" -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
if [[ ! -f $SUDOERS ]]; then
  info "sudo is not installed (no $SUDOERS)"
else
  if "$VISUDO" -c >>"$CP_LOG" 2>&1; then ok "visudo -c: syntax is valid"; else err "visudo -c reports a syntax error - fix with visudo before anything else"; fi
  for f in "$SUDOERS" /usr/local/etc/sudoers.d/*; do
    [[ -f $f ]] || continue
    case $(basename "$f") in README|*.sample|*.dist) continue ;; esac
    while IFS= read -r line; do
      who=${line%%[[:space:]]*}
      if [[ ${SUDOERS_FIX,,} != no ]] && (( USER_CHANGES_OK )) && [[ $who != %* && $who != Defaults* && $who != *_Alias && $who != root && $who != @* && $who != '#'* ]] &&
         user_exists "$who" && ! in_list "$who" "${AUTHORIZED_ADMINS[@]}" && ! is_self "$who"; then
        fix "$f: comment out the rule for non-administrator $who: $line" sudoers_comment "$f" "$line"
        continue
      fi
      # A shell-escape command given to everyone or to a non-admin group (Linux lib/common.sh helpers).
      if esc=$(sudo_rule_escape "$line"); then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that gives $esc (it has a shell escape) to $who: $line" sudoers_comment "$f" "$line"
        else report "$f: $esc (shell escape) for $who: $line"; fi
        continue
      fi
      if ev=$(sudo_env_keep_risky "$line"); then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that passes $ev to commands run as root: $line" sudoers_comment "$f" "$line"
        else report "$f: passes $ev to commands run as root: $line"; fi
        continue
      fi
      if mp=$(sudo_mailer_unknown "$line"); then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: take mailerpath=$mp out of its Defaults line (a program no package installed; sudo runs its mailer as root): $line" sudoers_drop_mailer "$f" "$mp" || continue
        else report "$f: sudo mails through $mp, which no package installed: $line"; fi
        # the line's other options are looked at too, in the line as it is now
        line=$(sudo_drop_default_stream <(printf '%s\n' "$line") "$(sudo_mailer_ere "$mp")"); [[ $line == '#'* ]] && continue
      fi
      if wd=$(sudo_weak_default "$line") && [[ -n $wd ]]; then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: take $wd out of: $line" sudoers_drop_default "$f" || continue
        else report "$f: weakened default: $line"; fi
        line=$(sudo_drop_default_stream <(printf '%s\n' "$line")); [[ $line == '#'* ]] && continue
      fi
      case $line in
        *NOPASSWD*|*'!authenticate'*|*[[:space:]:=,\)]SETENV:*)
          if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: require a password and a clean environment again (remove NOPASSWD/SETENV/!authenticate): $line" sudoers_strip "$f"
          else report "$f: no-password rule: $line"; fi ;;
        Defaults*env_keep*LD_*|Defaults*env_keep*PYTHONPATH*|Defaults*env_keep*PERL5LIB*|Defaults*'!env_reset'*|Defaults*setenv*)
          if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out '$line' (passes loader/interpreter variables to root)" sudoers_comment "$f" "$line"
          else report "$f: weakened default: $line"; fi ;;
        *'!requiretty'*) report "$f: weakened default: $line" ;;
        Defaults*|root*|%wheel*|%admin*|@include*|'#include'*) ;;
        %*) report "$f: rule for a group other than wheel (who is in it?): $line" ;;
        *) report "$f: extra rule (who is this for?): $line" ;;
      esac
    done < <(grep -Ev '^[[:space:]]*(#($|[^i])|$)' "$f")
  done
  info "edit sudoers only with: visudo   or   visudo -f /usr/local/etc/sudoers.d/<file>"
fi

# ---------- doas ----------
CP_CAT="DOAS"
section "doas ($DOAS_CONF)"
# doas_rule_fix file: drops nopass/keepenv from every permit rule and comments out rules whose identity is a user who
# is not an authorized administrator, or a group other than wheel. Result checked with doas -C before it is used.
doas_edit_stream() { # file admins(space separated) -> stdout
  awk -v admins=" $2 " '
    /^[ \t]*(#|$)/ { print; next }
    $1 == "permit" {
      line = $0; sub(/[ \t]*#.*$/, "", line)
      n = split(line, w, /[ \t]+/); id = ""; out = ""
      skipenv = 0
      for (i = 1; i <= n; i++) {
        if (w[i] == "") continue
        # setenv { ... }: a loader or interpreter variable passed to root (LD_PRELOAD runs any code as root) is dropped;
        # "-VAR" (remove it) stays; an empty block goes with its setenv.
        if (skipenv) {
          x = w[i]; gsub(/[{}]/, "", x); y = x; sub(/^-/, "", y); sub(/=.*/, "", y)
          if (x != "" && (x ~ /^-/ || y !~ /^(LD_[A-Z_]*|PYTHONPATH|PYTHONHOME|PERL5LIB|PERL5OPT|RUBYLIB|RUBYOPT|BASH_ENV|ENV|NODE_OPTIONS)$/)) env = env " " x
          if (w[i] ~ /}/) { skipenv = 0; if (env != "") out = out " setenv {" env " }"; env = "" }
          continue }
        if (w[i] == "setenv") { skipenv = 1; env = ""; if (w[i+1] !~ /^{/) skipenv = 0; else continue }
        if (w[i] == "nopass" || w[i] == "keepenv") continue
        if (id == "" && i > 1 && w[i] != "persist" && w[i] != "nolog" && w[i] !~ /^[{}]/) id = w[i]
        out = out (out == "" ? "" : " ") w[i]
      }
      if (id ~ /^:/) { if (id != ":wheel") { print "# disabled by cp scripts: " $0; next } }
      else if (id != "root" && index(admins, " " id " ") == 0) { print "# disabled by cp scripts: " $0; next }
      print out; next
    }
    { print }' "$1"
}
doas_fix() {
  local t; t=$(mktemp /root/.cp-doas.XXXXXX) || return 1
  doas_edit_stream "$DOAS_CONF" "${AUTHORIZED_ADMINS[*]}" >"$t"
  if doas_check "$t"; then backup_file "$DOAS_CONF"; put_back "$t" "$DOAS_CONF"; chmod 600 "$DOAS_CONF"; rm -f "$t"
  else echo "doas -C rejects the edited $DOAS_CONF; left unchanged"; rm -f "$t"; return 1; fi
}
if [[ ! -f $DOAS_CONF ]]; then
  ok "no $DOAS_CONF (doas not configured)"
else
  grep -Ev '^[[:space:]]*(#|$)' "$DOAS_CONF" | sed 's/^/      /' | tee -a "$CP_LOG"
  if (( USER_CHANGES_OK )); then
    want=$(doas_edit_stream "$DOAS_CONF" "${AUTHORIZED_ADMINS[*]}")
    if [[ $want == "$(cat "$DOAS_CONF")" ]]; then ok "doas.conf has no nopass/keepenv rule and no rule for a non-administrator"
    elif on DOAS_FIX; then
      diff <(cat "$DOAS_CONF") <(printf '%s\n' "$want") | sed 's/^/      /' | tee -a "$CP_LOG"
      fix "doas.conf: remove nopass/keepenv and comment out rules for non-administrators (doas -C checked)" doas_fix
    else report "doas.conf has nopass/keepenv or non-administrator rules (DOAS_FIX=no)"; fi
  else
    grep -nE '^[^#]*[[:space:]](nopass|keepenv)([[:space:]]|$)' "$DOAS_CONF" | while IFS= read -r l; do report "$DOAS_CONF: $l"; done
  fi
fi

cp_done
