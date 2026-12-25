#!/usr/bin/env bash
# 10-users.sh - user accounts, groups, administrator rights, sudoers (report only).
# Catalog: "User accounts & groups", "Sudoers".
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "USERS" "$@"

ADMIN_GROUPS=(sudo)
getent group admin >/dev/null && ADMIN_GROUPS+=(admin)
getent group wheel >/dev/null && ADMIN_GROUPS+=(wheel)

group_members() { # supplementary members plus users whose primary group it is
  local g=$1 gid
  gid=$(getent group "$g" | cut -d: -f3) || return 0
  { getent group "$g" | cut -d: -f4 | tr ',' '\n'; awk -F: -v g="$gid" '$4==g {print $1}' /etc/passwd; } | sed '/^$/d' | sort -u
}
in_group() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }
backup_accounts() { local f; for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do backup_file "$f"; done; }

del_user() { pkill -KILL -u "$1" 2>/dev/null; sleep 1; deluser --remove-home "$1"; }
make_user() { adduser --disabled-password --gecos "" "$1"; }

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

# ---------- unchangeable files ----------
# chattr +i (or +a) on /etc/passwd, a crontab or a start-up file makes every later fix fail, for root too. Cleared before
# anything else runs. /etc/resolv.conf is only reported: administrators lock it to keep their name servers.
section "Files made unchangeable (chattr +i / +a)"
if ! command -v lsattr >/dev/null; then report "lsattr is not installed - unchangeable files not checked"
else
  nimm=0
  while read -r a f; do
    [[ $f == /* && $a =~ ^[-a-zA-Z]+$ && $a == *[ia]* ]] || continue
    is_protected_path "$f" && continue
    in_list "$f" "${IMMUTABLE_KEEP[@]}" && { info "$f stays unchangeable (IMMUTABLE_KEEP)"; continue; }
    nimm=$((nimm+1))
    if [[ $f == /etc/resolv.conf || ${IMMUTABLE_FIX,,} == no ]]; then report "$f is unchangeable ($a); clear it with: chattr -i -a $f"; continue; fi
    fix "chattr -i -a $f (it was locked against changes: $a)" chattr -i -a "$f"
  done < <({ lsattr -Ra /etc /var/spool/cron /usr/local/bin /usr/local/sbin; lsattr -d /etc /root /home/* /root/.[!.]* /home/*/.[!.]* /home/*/.ssh/* /root/.ssh/*; } 2>/dev/null | sort -u)
  (( nimm )) || ok "no locked file under /etc, in the crontabs or among the homes' start-up files"
fi

# ---------- requested groups and new accounts (from the README) ----------
section "README requests: groups and new accounts"
if (( USER_CHANGES_OK )); then
  for g in "${GROUPS_CREATE[@]}"; do
    if getent group "$g" >/dev/null; then ok "group $g exists"
    else backup_accounts; fix "create group $g" addgroup "$g"; fi
  done
  for e in "${NEW_USERS[@]}"; do
    u=${e%%:*}; role=${e#*:}
    is_authorized "$u" || { err "NEW_USERS: $u is not authorized (the config did not load?)"; continue; }
    if id "$u" >/dev/null 2>&1; then ok "user $u exists"
    else
      backup_accounts
      fix "create user $u (no password yet - put one in SET_PASSWORDS and run 20-passwords-pam.sh)" make_user "$u"
    fi
    [[ $role == admin ]] && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && err "NEW_USERS: $u is marked admin but is not in AUTHORIZED_ADMINS"
  done
  for e in "${GROUP_ADD[@]}"; do
    u=${e%%:*}; g=${e#*:}
    if ! getent group "$g" >/dev/null; then
      in_list "$g" "${GROUPS_CREATE[@]}" && ! is_apply && { would "add $u to group $g (after the group is created)"; continue; }
      report "GROUP_ADD: group $g does not exist (add it to GROUPS_CREATE if the README asks for it)"; continue
    fi
    if ! id "$u" >/dev/null 2>&1; then report "GROUP_ADD: user $u does not exist"; continue; fi
    if in_group "$u" "$g"; then ok "$u is in group $g"
    else backup_accounts; fix "add $u to group $g" gpasswd -a "$u" "$g"; fi
  done
fi

# ---------- unauthorized and missing accounts ----------
section "Accounts compared with the README lists"
mapfile -t HUMANS < <(human_users)
if (( USER_CHANGES_OK )); then
  to_delete=()
  for u in "${HUMANS[@]}"; do
    if is_authorized "$u"; then continue; fi
    if is_self "$u"; then err "$u is the account you are using but is not authorized - never deleted"; continue; fi
    to_delete+=("$u")
  done
  for u in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do
    id "$u" >/dev/null 2>&1 || report "authorized user $u has no account (check spelling in config.conf; create it only if the README says to)"
  done
  n_auth_present=0
  for u in "${HUMANS[@]}"; do is_authorized "$u" && n_auth_present=$((n_auth_present+1)); done
  if (( ${#to_delete[@]} == 0 )); then
    ok "no unauthorized accounts with UID >= $UID_MIN"
  elif (( ${#to_delete[@]} >= n_auth_present )); then
    err "config would delete ${#to_delete[@]} accounts and keep $n_auth_present - that looks like a wrong config; nothing deleted: ${to_delete[*]}"
  else
    for u in "${to_delete[@]}"; do
      if ! is_apply; then would "delete unauthorized user $u and its home directory"; continue; fi
      forensics_gate "delete user $u" || continue
      backup_accounts
      fix "delete unauthorized user $u and its home directory" del_user "$u"
    done
  fi
else
  info "human accounts (UID >= $UID_MIN): ${HUMANS[*]}"
fi

# ---------- hidden accounts: UID below UID_MIN that look like a person's login ----------
section "Hidden login accounts (UID 1-$((UID_MIN-1)))"
found_hidden=0
# svc_login_keys USER HOME: true when USER runs a required service and HOME/.ssh/authorized_keys has a key line.
svc_login_keys() {
  in_list "$1" "${REQUIRED_SERVICES[@]}" || is_protected_service "$1" || return 1
  [[ -s $2/.ssh/authorized_keys ]] && grep -qvE '^[[:space:]]*(#|$)' "$2/.ssh/authorized_keys" 2>/dev/null
}
while IFS=: read -r u _ uid _ _ home shell; do
  (( uid >= 1 && uid < UID_MIN )) || continue
  reasons=()
  hash=$(getent shadow "$u" | cut -d: -f2)
  [[ $hash == \$* ]] && reasons+=("has a usable password")
  [[ $home == /home/* && -d $home ]] && reasons+=("home directory $home exists")
  grep -qxF "$shell" /etc/shells 2>/dev/null && reasons+=("login shell $shell")
  (( ${#reasons[@]} )) || continue
  found_hidden=1
  if is_authorized "$u"; then info "$u (UID $uid) is authorized but has a system UID: ${reasons[*]}"; continue; fi
  # A usable password on a system UID is the sign of a hidden person's account (the Mint training images did this).
  # Stock service accounts (syslog, cups-pk-helper, ...) have no password, so they are never offered for deletion.
  if [[ $hash == \$* ]] && (( USER_CHANGES_OK )) && ! is_self "$u"; then
    if ! is_apply; then would "delete hidden user $u (UID $uid: ${reasons[*]}) - you will be asked first"; continue; fi
    forensics_gate "delete hidden user $u" || continue
    confirm "Delete hidden user $u (UID $uid: ${reasons[*]})?" || continue
    backup_accounts
    fix "delete hidden user $u" del_user "$u"
  elif [[ ${SYSTEM_SHELL_FIX,,} != no ]] && grep -qxF "$shell" /etc/shells 2>/dev/null && [[ $shell != */nologin && $shell != */false ]] &&
       ! in_list "$u" "${SYSTEM_SHELL_KEEP[@]}" && ! svc_login_keys "$u" "$home"; then
    # A required service's account (dnsmasq, mysql, ...) runs the daemon; nobody logs in as it, so it loses the shell
    # too. SYSTEM_SHELL_KEEP lists the accounts that need one (postgres; git over SSH; backuppc, jenkins and nagios
    # log in to other hosts or are logged in to by them). A required service's account with SSH keys in its home is
    # used for logins, so it is only reported (svc_login_keys).
    # A stock service account (news, games, lp, ...) given a real login shell: back to nologin. The account itself
    # stays, so whatever owns files under it keeps working. Scored on a practice image.
    fix "$u (UID $uid): login shell $shell -> /usr/sbin/nologin (a system account needs no interactive login)" usermod -s /usr/sbin/nologin "$u"
  elif [[ ${SYSTEM_SHELL_FIX,,} != no ]] && svc_login_keys "$u" "$home"; then
    report "$u (UID $uid): login shell $shell kept - it runs a required service and $home/.ssh/authorized_keys is not empty (logins use it)"
  else
    report "$u (UID $uid): ${reasons[*]} - service accounts such as postgres can be legitimate; check the README"
  fi
done </etc/passwd
(( found_hidden )) || ok "no system-UID account has a password, a /home directory or a login shell"

# ---------- administrator rights ----------
section "Administrator rights (groups: ${ADMIN_GROUPS[*]})"
if (( USER_CHANGES_OK )); then
  for g in "${ADMIN_GROUPS[@]}"; do
    while read -r u; do
      [[ -z $u ]] && continue
      if in_list "$u" "${AUTHORIZED_ADMINS[@]}"; then continue; fi
      if is_self "$u"; then err "$u is you; not removing from $g"; continue; fi
      id "$u" >/dev/null 2>&1 || continue
      backup_accounts
      fix "remove $u from group $g (not an authorized administrator)" gpasswd -d "$u" "$g"
    done < <(group_members "$g")
  done
  for u in "${AUTHORIZED_ADMINS[@]}"; do
    id "$u" >/dev/null 2>&1 || continue
    if in_group "$u" sudo; then ok "administrator $u is in sudo"
    else backup_accounts; fix "add authorized administrator $u to group sudo" gpasswd -a "$u" sudo; fi
  done
else
  for g in "${ADMIN_GROUPS[@]}"; do info "members of $g: $(group_members "$g" | tr '\n' ' ')"; done
fi
# Groups that give admin-like rights without sudo: adm reads every log, lpadmin manages printers (and is what Debian
# and Mint put the installer's user in with sudo). Non-administrators are taken out when the user lists are known.
# On a State-round Debian image the "not an administrator" checks needed sudo, adm AND lpadmin cleared.
if (( USER_CHANGES_OK )); then
  for g in "${ADMIN_ONLY_GROUPS[@]}"; do
    getent group "$g" >/dev/null || continue
    gid=$(getent group "$g" | cut -d: -f3)
    while read -r u; do
      [[ -z $u || $u == root || $u == syslog ]] && continue
      in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
      is_self "$u" && continue
      in_list "$u:$g" "${GROUP_ADD[@]}" && continue
      id "$u" >/dev/null 2>&1 || continue
      case $g in adm|lpadmin) ;; *) (( $(id -u "$u") >= UID_MIN )) || continue ;; esac   # a service's own account: reported below
      [[ $(id -g "$u") == "$gid" ]] && { report "$u has $g as primary group - change by hand"; continue; }
      backup_accounts
      fix "remove $u from group $g (admin-only group; not an authorized administrator)" gpasswd -d "$u" "$g"
    done < <(getent group "$g" | cut -d: -f4 | tr ',' '\n')
  done
fi
for g in root adm shadow disk lxd docker; do
  getent group "$g" >/dev/null || continue
  extra=()
  while read -r u; do
    [[ -z $u || $u == root || $u == syslog ]] && continue
    in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
    extra+=("$u")
  done < <(group_members "$g")
  (( ${#extra[@]} )) && report "non-administrators in privileged group $g: ${extra[*]} (remove each with: gpasswd -d NAME $g, unless the README explains it)"
done

# Members of nopasswdlogin sign in at the login screen without a password (LightDM and GDM ask nothing).
if getent group nopasswdlogin >/dev/null; then
  while read -r u; do
    if is_self "$u" || [[ ${AUTOLOGIN_OTHERS_FIX,,} == no ]]; then report "$u signs in at the login screen without a password (group nopasswdlogin; gpasswd -d $u nopasswdlogin)"; continue; fi
    backup_accounts; fix "remove $u from group nopasswdlogin (signed in at the login screen without a password)" gpasswd -d "$u" nopasswdlogin
  done < <(group_members nopasswdlogin)
fi

# ---------- root ----------
section "root account"
rh=$(getent shadow root | cut -d: -f2)
if [[ -z $rh ]]; then
  # An empty hash means "root logs in with no password" everywhere PAM allows nullok. Locking it keeps sudo working.
  fix "root has an EMPTY password - lock it (passwd -l root); admins use sudo" passwd -l root
elif [[ $rh == '!'* || $rh == '*'* ]]; then ok "root's password is locked"
else info "root has a password set (the README usually says never log in as root; lock it by hand with passwd -l root if so)"; fi

# ---------- hunting ----------
section "Hunting: UID 0, duplicate IDs, shells"
uid0=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' ')
if [[ -z $uid0 ]]; then ok "root is the only UID 0 account"
else
  for u in $uid0; do
    # A second UID 0 account is root under another name. It is deleted when the user lists are known and it is not
    # listed; userdel needs -f because every root process "uses" UID 0. Its home is kept and reported.
    if (( USER_CHANGES_OK )) && ! is_authorized "$u" && ! is_self "$u"; then
      home=$(getent passwd "$u" | cut -d: -f6)
      if ! is_apply; then would "delete UID 0 account $u (root under another name; home $home kept)"; continue; fi
      forensics_gate "delete UID 0 account $u" || continue
      backup_accounts
      fix "delete UID 0 account $u (root under another name)" userdel -f "$u" && [[ -n $home && $home != / && -d $home ]] && report "home of the deleted UID 0 account is still there: $home - read it, then remove by hand"
    else
      report "UID 0 account other than root: $u - remove the account or give it a normal UID by hand"
    fi
  done
fi
gid0=$(awk -F: '$4==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' ')
[[ -n $gid0 ]] && report "accounts whose primary group is root (GID 0): $gid0"
dups=$(cut -d: -f3 /etc/passwd | sort | uniq -d | tr '\n' ' ')
[[ -n $dups ]] && report "duplicate UIDs in /etc/passwd: $dups"
dupn=$(cut -d: -f1 /etc/passwd | sort | uniq -d | tr '\n' ' ')
[[ -n $dupn ]] && report "duplicate user names in /etc/passwd: $dupn"
while IFS=: read -r u _ uid _ _ _ shell; do
  (( uid >= UID_MIN && uid < 60000 )) || [[ $u == root ]] || continue
  case $shell in
    /bin/bash|/usr/bin/bash|/bin/sh|/usr/bin/sh|/bin/dash|/usr/bin/dash|/bin/zsh|/usr/bin/zsh) ;;
    /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) info "$u cannot log in (shell $shell)" ;;
    *) report "$u has an unusual shell: '$shell'" ;;
  esac
done </etc/passwd

# ---------- sudoers ----------
# NOPASSWD / !authenticate on a rule that is not a package's single-command rule is taken out (the rule stays and
# asks for a password). Every edited file is checked with visudo -cf before it replaces the original. A NOPASSWD
# removal scored on a State-round Mint image. Option SUDOERS_FIX.
CP_CAT="SUDOERS"
section "Sudoers"
sudoers_comment() { # file line: comment out that exact active line
  local f=$1 l=$2 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  awk -v l="$l" '$0 == l && !d { print "# disabled by cp scripts: " $0; d=1; next } {print}' "$f" >"$t"
  if [[ -s $t ]] && visudo -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_strip() { # file: drop NOPASSWD:, SETENV: and !authenticate from active lines
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  sed -E '/^[[:space:]]*#/! { s/NOPASSWD:[[:space:]]*//g; s/(^|[[:space:]:=,)])SETENV:[[:space:]]*/\1/g; s/(,[[:space:]]*)?!authenticate//g; s/Defaults[[:space:]]*$//; }' "$f" >"$t"
  if [[ -s $t ]] && visudo -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_secure_path() { # file line: the stock secure_path in place of that line
  local f=$1 l=$2 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  awk -v l="$l" -v n='Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"' \
    '$0 == l && !d { print "# disabled by cp scripts: " $0; print n; d=1; next } {print}' "$f" >"$t"
  if [[ -s $t ]] && visudo -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_drop_mailer() { # file program: only that mailerpath option out of its Defaults line (the rest stays)
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  sudo_drop_default_stream "$f" "$(sudo_mailer_ere "$2")" >"$t"
  if grep -E '^[[:space:]]*Defaults' "$t" | grep -Eq "$(sudo_mailer_ere "$2")"; then echo "mailerpath=$2 is written in a way these scripts cannot take out of $f; left unchanged"; rm -f "$t"; return 1; fi
  if [[ -s $t ]] && visudo -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_drop_default() { # file: weak options out of its Defaults lines
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  sudo_drop_default_stream "$f" >"$t"
  if [[ -s $t ]] && visudo -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
# sudo skips a file in sudoers.d that others can write or that root does not own, and whoever can write it is root.
for f in /etc/sudoers /etc/sudoers.d /etc/sudoers.d/*; do
  [[ -e $f && ! -L $f ]] || continue
  is_protected_path "$f" && continue
  m=$(stat -c %a "$f"); lim=337; [[ -d $f ]] && lim=022
  (( 8#$m & 8#$lim )) && { if [[ -d $f ]]; then fix "chmod go-w $f (was $m)" chmod go-w "$f"; else fix "chmod 440 $f (was $m)" chmod 440 "$f"; fi; }
  [[ $(stat -c %u:%g "$f") == 0:0 ]] || fix "chown root:root $f (was $(stat -c %U:%G "$f"))" chown root:root "$f"
done
if visudo -c >>"$CP_LOG" 2>&1; then ok "visudo -c: syntax is valid"; else err "visudo -c reports a syntax error - fix with visudo before anything else"; fi
for f in /etc/sudoers /etc/sudoers.d/*; do
  [[ -f $f ]] || continue
  [[ $(basename "$f") == README ]] && continue
  while IFS= read -r line; do
    # A rule for one user who is not an authorized administrator goes first, whatever else it says: it gives admin
    # rights outside the sudo group (taking NOPASSWD out alone would leave them).
    who=${line%%[[:space:]]*}
    if [[ ${SUDOERS_FIX,,} != no ]] && (( USER_CHANGES_OK )) && [[ $who != %* && $who != Defaults* && $who != *_Alias && $who != root && $who != @* && $who != '#'* ]] &&
       id "$who" >/dev/null 2>&1 && ! in_list "$who" "${AUTHORIZED_ADMINS[@]}" && ! is_self "$who" && ! is_pkg_file "$f"; then
      fix "$f: comment out the rule for non-administrator $who: $line" sudoers_comment "$f" "$line"
      continue
    fi
    # A shell-escape command given to everyone or to a non-admin group is a root shell for each of them.
    if esc=$(sudo_rule_escape "$line") && ! is_pkg_file "$f"; then
      if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that gives $esc (it has a shell escape) to ${line%%[[:space:]]*}: $line" sudoers_comment "$f" "$line"
      else report "$f: $esc (shell escape) for ${line%%[[:space:]]*}: $line"; fi
      continue
    fi
    # Every command for everyone, or for a group that has members who are not administrators. SUDO_GROUPS_KEEP names
    # groups the README gives sudo rights to.
    if [[ ( $who == ALL || $who == %* ) && $who != %\#* && $who != %sudo && $who != %admin && $who != %wheel ]] && (( USER_CHANGES_OK )) && sudo_rule_all "$line" &&
       ! in_list "${who#%}" "${SUDO_GROUPS_KEEP[@]}" && ! is_pkg_file "$f"; then
      others=""; [[ $who == ALL ]] && others="everyone "
      [[ $who == %* ]] && while read -r u; do [[ -n $u ]] && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && others+="$u "; done < <(group_members "${who#%}")
      if [[ -n $others && ${SUDOERS_FIX,,} != no ]]; then
        fix "$f: comment out the rule that makes ${who/#ALL/every user} administrator (not authorized: $others; SUDO_GROUPS_KEEP keeps it): $line" sudoers_comment "$f" "$line"; continue
      fi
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
        if [[ $f == /etc/sudoers.d/* && ! $line =~ NOPASSWD:[[:space:]]*ALL ]] && is_pkg_file "$f"; then
          info "$f (shipped by a package): no-password rule for one command: $line"
        elif [[ ${SUDOERS_FIX,,} != no ]]; then
          fix "$f: require a password and a clean environment again (remove NOPASSWD/SETENV/!authenticate): $line" sudoers_strip "$f"
        else report "$f: no-password rule: $line"; fi ;;
      Defaults*env_keep*LD_*|Defaults*env_keep*PYTHONPATH*|Defaults*env_keep*PERL5LIB*|Defaults*'!env_reset'*|Defaults*setenv*)
        # Loader/interpreter variables passed through to root (LD_PRELOAD = run any code as root). Commented
        # out (visudo-checked) with SUDOERS_FIX.
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that passes environment variables to root: $line" sudoers_comment "$f" "$line"
        else report "$f: passes environment variables to root: $line"; fi ;;
      Defaults*secure_path*)
        # The directories sudo searches for the commands it runs as root. One anyone can write to (/var/tmp/x, a home)
        # lets them plant "apt" or "ls" there and have it run as root.
        sp=$(sed -nE 's/.*secure_path[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\1/p' <<<"$line")
        bad=$(secure_path_bad "$sp")
        if [[ -z $bad ]]; then :
        elif [[ ${SUDOERS_FIX,,} == no ]]; then report "$f: secure_path searches directories others can write to: $bad"
        elif [[ $f == /etc/sudoers ]]; then
          fix "$f: secure_path without the writable directories ($bad)" sudoers_secure_path "$f" "$line"
        else fix "$f: comment out secure_path that searches writable directories first ($bad); /etc/sudoers keeps its own" sudoers_comment "$f" "$line"; fi ;;
      *'!requiretty'*) report "$f: weakened default: $line" ;;
      Defaults*|root*|%sudo*|%admin*|@include*|'#include'*) ;;
      *)
        # A rule for one user or a group other than sudo/admin. When the user lists are known, a rule for someone who
        # is not an authorized administrator is commented out (it gives admin rights outside the sudo group).
        report "$f: extra rule (who is this for?): $line" ;;
    esac
  done < <(grep -Ev '^[[:space:]]*(#($|[^i])|$)' "$f")
done
info "edit sudoers only with: visudo   or   visudo -f /etc/sudoers.d/<file>"

cp_done
