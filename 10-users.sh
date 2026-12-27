#!/usr/bin/env bash
# 10-users.sh - user accounts, groups, administrator rights, sudoers (report only).
# Catalog: "User accounts & groups", "Sudoers".
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "USERS" "$@"
# A UID_MIN below 1000 in login.defs puts packages' own accounts among the people's: never used for deletions.
[[ $UID_MIN =~ ^[0-9]+$ ]] && (( UID_MIN >= 1000 )) || UID_MIN=1000

ADMIN_GROUPS=(sudo)
getent group admin >/dev/null && ADMIN_GROUPS+=(admin)
getent group wheel >/dev/null && ADMIN_GROUPS+=(wheel)

group_members() { # supplementary members plus users whose primary group it is
  local g=$1 gid
  gid=$(getent group "$g" | cut -d: -f3); [[ -n $gid ]] || return 0
  { getent group "$g" | cut -d: -f4 | tr ',' '\n'; awk -F: -v g="$gid" '$4==g {print $1}' /etc/passwd; } | sed '/^$/d' | sort -u
}
in_group() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }
backup_accounts() { local f; for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do backup_file "$f"; done; }

pw_hash() { getent shadow "$1" | cut -d: -f2; }
pw_usable() { [[ $1 =~ ^(\$|_[./0-9A-Za-z]{19}$|[./0-9A-Za-z]{13}) ]]; }   # $id$..., BSDi and old DES hashes
login_shell() { [[ ! ${1##*/} =~ ^(nologin|false|true|null|sync|shutdown|halt|poweroff|reboot|git-shell)$ ]]; }   # an empty field is /bin/sh

# The accounts the required services run as: named like the service, or User= of its unit. The scoring engine's too.
REQ_ACCOUNTS=()
for s in "${REQUIRED_SERVICES[@]}"; do
  u=$(systemctl show -p User --value "$(svc_key "$s").service" 2>/dev/null)
  [[ -n $u && $u != root ]] && REQ_ACCOUNTS+=("$u")
done
required_account() { [[ $1 != root ]] && { is_protected_service "$1" || in_list "$1" "${REQ_ACCOUNTS[@]}"; }; }
# package_account NAME: an account the base system, a sysusers.d file or a package's install script creates.
package_account() {
  grep -qs "^$1:" /usr/share/base-passwd/passwd.master && return 0
  grep -qsE "^u!?[[:space:]]+\"?${1//./\\.}\"?[[:space:]]" /usr/lib/sysusers.d/*.conf && return 0
  grep -lsE '(adduser|useradd)' /var/lib/dpkg/info/*.postinst | tr '\n' '\0' |
    xargs -0r grep -qsE "((adduser|useradd)[^#;|]*[[:space:]\"']|^[[:space:]]+[\"']?)${1//./\\.}[\"']?[[:space:]]*([;|&>)]|[0-9]>|\$)"
}
# service_account USER: a daemon's account that happens to have a person's UID (vmail 5000): a required service runs as
# it, or it has no login shell, no password and no home under /home.
service_account() {
  local h home shell
  required_account "$1" && return 0
  IFS=: read -r _ _ _ _ _ home shell < <(getent passwd "$1")
  h=$(getent shadow "$1") && { h=${h#*:}; h=${h%%:*}; [[ -z $h ]] && return 1; } || h='*'
  ! login_shell "$shell" && ! pw_usable "$h" && [[ $home != /home/* ]]
}
# home_is_own USER: its home is a real folder directly under /home that belongs to it and that no other account uses.
home_is_own() {
  local uid home
  IFS=: read -r _ _ uid _ _ home _ < <(getent passwd "$1"); home=${home%/}
  [[ $home =~ ^/home/[^/]+$ && $home != */. && $home != */.. && -d $home && ! -L $home && $(stat -c %u "$home") == "$uid" ]] || return 1
  uid_shared "$uid" && return 1
  awk -F: -v u="$1" -v h="$home" '$1 != u { x = $6 "/"; gsub(/\/+/, "/", x); if (index(x, h "/") == 1) f = 1 } END { exit f }' /etc/passwd
}
uid_shared() { (( $(awk -F: -v i="$1" '$3==i' /etc/passwd | wc -l) > 1 )); }
# other_capitals USER NAME...: USER is one of the names but for the capitals, and the name as listed has no account.
other_capitals() {
  local u=$1 n; shift
  for n in "$@"; do [[ $n != "$u" && ${n,,} == "${u,,}" ]] && ! id "$n" >/dev/null 2>&1 && return 0; done
  return 1
}
home_words() { # USER: what the deletion does with its home, for the message
  local home; home=$(getent passwd "$1" | cut -d: -f6)
  if home_is_own "$1"; then echo "and its home directory $home"
  elif [[ -d $home ]]; then echo "(its home $home is not a folder of its own under /home and is kept)"
  else echo "(no home directory)"; fi
}
# del_user: processes are killed by UID, so never when another account (you, a daemon) has the same UID.
del_user() {
  local uid own=0; uid=$(id -u "$1") || return 1
  home_is_own "$1" && own=1
  command -v crontab >/dev/null && crontab -r -u "$1" 2>/dev/null
  uid_shared "$uid" && { del_user_f "$1"; return; }
  pkill -KILL -u "$1" 2>/dev/null; sleep 1
  if (( own )); then deluser --remove-home "$1"; else userdel "$1" || del_user_f "$1"; fi
}
# userdel -f also deletes the group with the user's name, even when it is another account's primary group: it comes back.
del_user_f() {
  local g rc; g=$(getent group "$1")
  userdel -f "$1"; rc=$?
  if [[ -n $g ]] && ! getent group "$1" >/dev/null && awk -F: -v i="$(cut -d: -f3 <<<"$g")" '$4==i { f = 1 } END { exit !f }' /etc/passwd; then
    groupadd -o -g "$(cut -d: -f3 <<<"$g")" "$1" || rc=1
  fi
  return $rc
}
# adduser and addgroup refuse names with a dot or a capital letter; useradd and groupadd take them.
make_user() { adduser --disabled-password --gecos "" "$1" || { ! id "$1" >/dev/null 2>&1 && useradd -m -s /bin/bash "$1"; }; }
make_group() { addgroup "$1" || { ! getent group "$1" >/dev/null && groupadd "$1"; }; }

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
    else backup_accounts; fix "create group $g" make_group "$g"; fi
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
    if other_capitals "$u" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; then
      end_warn "$u is not deleted: the lists have the same name in other capitals - write it in config.conf as the account is spelled"; continue
    fi
    if service_account "$u"; then
      end_warn "$u (UID $(id -u "$u")) is not in the README lists but looks like a service's account (home $(getent passwd "$u" | cut -d: -f6)) - not deleted; if no service needs it: userdel $u"; continue
    fi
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
      hw=$(home_words "$u")
      if ! is_apply; then would "delete unauthorized user $u $hw"; continue; fi
      forensics_gate "delete user $u" || continue
      backup_accounts
      fix "delete unauthorized user $u $hw" del_user "$u"
    done
  fi
else
  info "human accounts (UID >= $UID_MIN): ${HUMANS[*]}"
fi

# ---------- hidden accounts: UID below UID_MIN, or 60000 and up, that look like a person's login ----------
section "Hidden login accounts (UID 1-$((UID_MIN-1)), 60000 and up)"
found_hidden=0
# svc_login_keys USER HOME: true when USER runs a required service and HOME/.ssh/authorized_keys has a key line.
svc_login_keys() {
  in_list "$1" "${REQUIRED_SERVICES[@]}" || is_protected_service "$1" || return 1
  [[ -s $2/.ssh/authorized_keys ]] && grep -qvE '^[[:space:]]*(#|$)' "$2/.ssh/authorized_keys" 2>/dev/null
}
while IFS=: read -r u _ uid _ _ home shell; do
  (( (uid >= 1 && uid < UID_MIN) || uid >= 60000 )) || continue
  reasons=(); has_pw=0; has_shell=0
  pw_usable "$(pw_hash "$u")" && { has_pw=1; reasons+=("has a usable password"); }
  [[ $home == /home/* && -d $home ]] && reasons+=("home directory $home exists")
  login_shell "$shell" && { has_shell=1; reasons+=("login shell ${shell:-/bin/sh (empty field)}"); }
  (( ${#reasons[@]} )) || continue
  found_hidden=1
  if is_authorized "$u"; then info "$u (UID $uid) is authorized but its UID is outside the range for people: ${reasons[*]}"; continue; fi
  # A usable password on a system UID is the sign of a hidden person's account (the Mint training images did this).
  # Stock service accounts (syslog, cups-pk-helper, ...) have no password, so they are never offered for deletion.
  # Someone can have put a password on one, though (passwd postgres): an account a required service or a package needs,
  # or whose home is not under /home, only loses the password.
  if (( has_pw && USER_CHANGES_OK )) && ! is_self "$u"; then
    if required_account "$u" || in_list "$u" "${SYSTEM_SHELL_KEEP[@]}" || [[ $home != /home/* ]] || package_account "$u"; then
      backup_accounts
      fix "$u (UID $uid): lock its password (a service account needs none; the account and $home stay)" passwd -l "$u"
      required_account "$u" || in_list "$u" "${SYSTEM_SHELL_KEEP[@]}" || package_account "$u" ||
        end_warn "$u (UID $uid, home $home) had a password, and no package or required service explains the account. If it is a hidden person's: userdel $u"
    else
      hw=$(home_words "$u")
      if ! is_apply; then would "delete hidden user $u $hw (UID $uid: ${reasons[*]}) - you will be asked first"; continue; fi
      forensics_gate "delete hidden user $u" || continue
      confirm "Delete hidden user $u $hw (UID $uid: ${reasons[*]})?" || continue
      backup_accounts
      fix "delete hidden user $u $hw" del_user "$u"
      continue
    fi
  fi
  if [[ ${SYSTEM_SHELL_FIX,,} != no ]] && (( has_shell )) && { ! required_account "$u" || grep -qxF "${shell:-/bin/sh}" /etc/shells; } &&
       ! in_list "$u" "${SYSTEM_SHELL_KEEP[@]}" && ! svc_login_keys "$u" "$home"; then
    # A required service's account (dnsmasq, mysql, ...) runs the daemon; nobody logs in as it, so it loses the shell
    # too. SYSTEM_SHELL_KEEP lists the accounts that need one (postgres; git over SSH; backuppc, jenkins and nagios
    # log in to other hosts or are logged in to by them). A required service's account with SSH keys in its home is
    # used for logins, so it is only reported (svc_login_keys).
    # A stock service account (news, games, lp, ...) given a real login shell: back to nologin. The account itself
    # stays, so whatever owns files under it keeps working. Scored on a practice image.
    fix "$u (UID $uid): login shell ${shell:-/bin/sh (empty field)} -> /usr/sbin/nologin (a system account needs no interactive login)" usermod -s /usr/sbin/nologin "$u"
  elif [[ ${SYSTEM_SHELL_FIX,,} != no ]] && svc_login_keys "$u" "$home"; then
    report "$u (UID $uid): login shell $shell kept - it runs a required service and $home/.ssh/authorized_keys is not empty (logins use it)"
  elif (( has_shell )) || [[ $home == /home/* && -d $home ]] || (( has_pw && ! USER_CHANGES_OK )); then
    report "$u (UID $uid): ${reasons[*]} - service accounts such as postgres can be legitimate; check the README"
  fi
done </etc/passwd
(( found_hidden )) || ok "no system-UID account has a password, a /home directory or a login shell"

# ---------- administrator rights ----------
# A second group with the group ID of sudo (or adm, shadow, ...) gives the same rights under another name.
for g in "${ADMIN_GROUPS[@]}" "${ADMIN_ONLY_GROUPS[@]}"; do
  gid=$(getent group "$g" | cut -d: -f3); [[ -n $gid ]] || continue
  while read -r n; do
    in_list "$n" "${ADMIN_GROUPS[@]}" "${ADMIN_ONLY_GROUPS[@]}" && continue
    report "group $n has the same group ID as $g ($gid): its members have the rights of $g"
    if in_list "$g" "${ADMIN_GROUPS[@]}"; then ADMIN_GROUPS+=("$n"); else ADMIN_ONLY_GROUPS+=("$n"); fi
  done < <(awk -F: -v g="$g" -v i="$gid" '$3==i && $1!=g {print $1}' /etc/group)
done
# leave_group USER GROUP: out of the member list; as the primary group it is replaced by the user's own group.
leave_group() {
  local gid own; gid=$(awk -F: -v g="$2" '$1==g {print $3}' /etc/group)
  if awk -F: -v g="$2" '$1==g {print $4}' /etc/group | tr ',' '\n' | grep -qxF -- "$1"; then gpasswd -d "$1" "$2" || return 1; fi
  [[ $(id -g "$1") == "$gid" ]] || return 0
  getent group "$1" >/dev/null || groupadd "$1" || return 1
  own=$(getent group "$1" | cut -d: -f3)
  [[ $own != "$gid" ]] && usermod -g "$1" "$1"
}
section "Administrator rights (groups: ${ADMIN_GROUPS[*]})"
if (( USER_CHANGES_OK )); then
  for g in "${ADMIN_GROUPS[@]}"; do
    while read -r u; do
      [[ -z $u ]] && continue
      if in_list "$u" "${AUTHORIZED_ADMINS[@]}"; then continue; fi
      if is_self "$u"; then err "$u is you; not removing from $g"; continue; fi
      id "$u" >/dev/null 2>&1 || continue
      other_capitals "$u" "${AUTHORIZED_ADMINS[@]}" && { report "$u stays in $g: AUTHORIZED_ADMINS has the same name in other capitals"; continue; }
      backup_accounts
      fix "remove $u from group $g (not an authorized administrator)" leave_group "$u" "$g"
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
    while read -r u; do
      [[ -z $u || $u == root || $u == syslog ]] && continue
      in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
      other_capitals "$u" "${AUTHORIZED_ADMINS[@]}" && continue
      is_self "$u" && continue
      in_list "$u:$g" "${GROUP_ADD[@]}" && continue
      id "$u" >/dev/null 2>&1 || continue
      # a service's own account (logcheck and netdata read the logs through adm): reported below
      (( $(id -u "$u") < UID_MIN )) || service_account "$u" && continue
      backup_accounts
      fix "remove $u from group $g (admin-only group; not an authorized administrator)" leave_group "$u" "$g"
    done < <(group_members "$g")
  done
  # The administrators of a group (gpasswd -A) can add anyone to it, themselves too, without being root.
  for g in "${ADMIN_GROUPS[@]}" "${ADMIN_ONLY_GROUPS[@]}"; do
    list=$(awk -F: -v g="$g" '$1==g {print $3; exit}' /etc/gshadow 2>/dev/null); [[ -n $list ]] || continue
    keep=(); out=()
    for u in ${list//,/ }; do
      if [[ $u == root ]] || in_list "$u" "${AUTHORIZED_ADMINS[@]}" || is_self "$u"; then id "$u" >/dev/null 2>&1 && keep+=("$u"); else out+=("$u"); fi
    done
    (( ${#out[@]} )) || continue
    backup_accounts
    fix "${out[*]} can no longer add members to group $g (group administrator in /etc/gshadow; not an authorized administrator)" gpasswd -A "$(IFS=,; echo "${keep[*]}")" "$g"
  done
fi
# package_group_member USER GROUP: the package that made this service account puts it into the group itself.
package_group_member() {
  local u=${1//./\\.} g=${2//./\\.}
  grep -qsE "^m[[:space:]]+${u}[[:space:]]+${g}([[:space:]]|\$)" /usr/lib/sysusers.d/*.conf ||
    grep -qsE "^[^#]*(adduser|usermod|useradd|gpasswd)[^#]*[[:space:]\"',](${u}[\"']?[[:space:]](.*[[:space:],])?${g}|${g}[\"']?[[:space:]](.*[[:space:]])?${u})([[:space:]\"',;|&>)]|\$)" /var/lib/dpkg/info/*.postinst
}
for g in root adm lpadmin shadow disk lxd docker; do
  getent group "$g" >/dev/null || continue
  extra=()
  while read -r u; do
    [[ -z $u || $u == root || $u == syslog ]] && continue
    in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
    [[ $u == cups-pk-helper && $g == lpadmin ]] && continue
    if (( $(id -u "$u" 2>/dev/null || echo 0) < UID_MIN )) && { required_account "$u" || package_group_member "$u" "$g"; }; then info "$u is in group $g: its package or a required service uses it"; continue; fi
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
  (( uid >= UID_MIN && uid != 65534 )) || [[ $u == root ]] || continue
  case $shell in
    /bin/bash|/usr/bin/bash|/bin/sh|/usr/bin/sh|/bin/dash|/usr/bin/dash|/bin/zsh|/usr/bin/zsh) ;;
    /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) info "$u cannot log in (shell $shell)" ;;
    *) report "$u has an unusual shell: '$shell'" ;;
  esac
done </etc/passwd

# ---------- sudoers ----------
# Who may use sudo: rules (also by UID, in user lists, through a User_Alias, in included files) for people who are not
# administrators are taken out. NOPASSWD / !authenticate on a rule that is not a package's single-command rule is taken
# out (the rule stays and asks for a password). Every edited file is checked with visudo -cf before it replaces the
# original, and put back when CURRENT_USER would lose full sudo rights by it. A NOPASSWD removal scored on a
# State-round Mint image. Option SUDOERS_FIX.
CP_CAT="SUDOERS"
section "Sudoers"
# Weak defaults besides the list in lib/common.sh: no password for a user, a host or a group, and a password that is
# remembered for more than 15 minutes. sudo allows blanks after "!".
SUDO_WEAK_ERE+='|!authenticate|exempt_group[[:space:]]*=.*|timestamp_timeout[[:space:]]*=[[:space:]]*"?(-.*|0*(1[6-9]|[2-9][0-9]|[1-9][0-9][0-9]+)([.][0-9]*)?"?)'
SUDO_WEAK_ERE=${SUDO_WEAK_ERE//!/![[:space:]]*}
# sudo joins a line that ends in a backslash with the next one, except in a comment. "#" and a digit is a user ID.
SUDO_AWK='
  function note(x) { return x ~ /^[ \t]*#/ && x !~ /^[ \t]*#-?[0-9]/ }
  { p[++n] = $0; x = $0; more = (!(n == 1 && note(x)) && x ~ /\\[ \t]*$/); if (more) sub(/\\[ \t]*$/, "", x); j = j x; if (!more) { one(); n = 0; j = "" } }
  END { if (n) one() }'
sudoers_lines() { awk "$SUDO_AWK"' function one() { if (j !~ /^[ \t]*$/ && !note(j) && j !~ /^[ \t]*@include/) print j }' "$1"; }
sudo_norm() { # LINE: without leading blanks and the comment at its end
  L=$1 awk 'BEGIN { s = ENVIRON["L"]; sub(/^[ \t]+/, "", s)
    for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
      if (c == "\\") { o = o c substr(s, ++i, 1); continue }
      if (c == "\"") q = !q
      if (c == "#" && !q && i > 1 && substr(s, i + 1, 1) !~ /[0-9-]/) break
      o = o c }
    sub(/[ \t]+$/, "", o); print o }'
}
# sudoers_files: every file sudo reads: /etc/sudoers, what its include lines name, and the whole of sudoers.d.
sudoers_files() {
  local q=(/etc/sudoers) f x seen="|" kind path
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}")
    [[ -f $f && $seen != *"|$f|"* ]] || continue
    seen+="$f|"; printf '%s\n' "$f"
    while read -r kind path; do
      path=${path#\"}; path=${path%%\"*}; path=${path//\\ / }; path=${path//%h/$(hostname -s 2>/dev/null)}; [[ $path == /* ]] || path=$(dirname "$f")/$path
      if [[ $kind == *dir ]]; then for x in "${path%/}"/*; do [[ ${x##*/} == *.* || $x == *~ ]] || q+=("$x"); done
      else q+=("$path"); fi
    done < <(sed -nE 's/^[[:space:]]*[@#](include|includedir)[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1 \2/p' "$f")
  done
  for f in /etc/sudoers.d/*; do [[ -f $f && $seen != *"|$f|"* ]] && printf '%s\n' "$f"; done
}
self_root() { sudo -n -l -U "$SELF_USER" 2>/dev/null | grep -qE '^[[:space:]]+\([^)]*\) ([A-Z_]+: )*ALL(,|[[:space:]]|$)'; }
sudoers_put() { # NEW FILE: NEW becomes FILE when it differs, visudo takes it and CURRENT_USER keeps full sudo rights
  local t=$1 f=$2 b=$1.old had=0
  if cmp -s "$t" "$f"; then echo "the line was not found in $f; left unchanged"; rm -f "$t"; return 1; fi
  if [[ ! -s $t ]] || ! visudo -cqf "$t"; then echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
  self_root && had=1
  backup_file "$f"; cp "$f" "$b" && put_back "$t" "$f" || { rm -f "$t" "$b"; return 1; }
  if (( had )) && ! self_root; then cat "$b" >"$f"; rm -f "$b"; echo "$SELF_USER would lose full sudo rights by this edit of $f; put back"; return 1; fi
  rm -f "$b"
}
sudoers_edit() { # FILE LINE [NEW [swap]]: comment out that line (all of it when it is continued) and add NEW; swap: NEW only
  local t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  L=$2 N=${3-} K=${4-} awk "$SUDO_AWK"' function one(  i) {
      if (d || j != ENVIRON["L"] || note(j)) { for (i = 1; i <= n; i++) print p[i]; return }
      d = 1
      if (ENVIRON["K"] == "") for (i = 1; i <= n; i++) print "# disabled by cp scripts: " p[i]
      if (ENVIRON["N"] != "") print ENVIRON["N"] }' "$1" >"$t"
  sudoers_put "$t" "$1"
}
sudoers_comment() { sudoers_edit "$1" "$2"; }
sudoers_add_sudo() { # /etc/sudoers gets the stock %sudo line back, before the include lines (a later line wins)
  local t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  awk 'function add() { if (!d) print "%sudo\tALL=(ALL:ALL) ALL"; d = 1 } /^[ \t]*[@#]include/ { add() } { print } END { add() }' /etc/sudoers >"$t"
  sudoers_put "$t" /etc/sudoers
}
# sudo_split RULE: SU_WHO = the members of its user list, SU_REST = the rest ("HOST=(RUNAS) COMMANDS").
sudo_split() {
  local s=$1 it='^[[:space:]]*(!*[[:space:]]*(%?:?"[^"]*"|([^[:space:],"\\]|\\.)+))([[:space:]]*,)?(.*)$'
  SU_WHO=(); SU_REST=""
  while [[ $s =~ $it ]]; do
    SU_WHO+=("${BASH_REMATCH[1]}"); s=${BASH_REMATCH[5]}
    [[ -n ${BASH_REMATCH[4]} ]] || { SU_REST=${s#"${s%%[![:space:]]*}"}; return 0; }
  done
}
declare -A SU_ALIAS=()
sudo_expand() { # MEMBER [DEPTH]: a User_Alias as its members (added to SU_EX), anything else as it is
  local m d=${2:-0}
  if [[ -z ${SU_ALIAS[$1]:-} ]] || (( d > 5 )); then SU_EX+=("$1"); return; fi
  local s=$SU_REST w=("${SU_WHO[@]}") l; sudo_split "${SU_ALIAS[$1]} X="; l=("${SU_WHO[@]}"); SU_WHO=("${w[@]}"); SU_REST=$s
  for m in "${l[@]}"; do sudo_expand "$m" $((d+1)); done
}
sudo_cmds_packaged() { # "HOST=(RUNAS) COMMANDS": every command is a program a package installed
  local c n=0
  while read -r c _; do n=1; [[ $c == /* ]] && is_pkg_file "$c" || return 1
  done < <(sed -E 's/^[^=]*=//; s/^[[:space:]]*\([^)]*\)//; s/[A-Z_]+:[[:space:]]*//g' <<<"$1" | tr ',' '\n')
  (( n ))
}
# "systemctl reload UNIT" and the like, with the unit named, have no shell escape: replaced by a harmless command.
# sudo_nopasswd_kept RULE: 0 when SUDO_NOPASSWD_KEEP lets this rule keep NOPASSWD: every member is named there, as
# "name" (any named commands) or "name:/path" (only commands that start with /path), the rule names commands (not ALL),
# none has a shell escape, and no SETENV. The rest of SUDOERS_FIX still runs.
sudo_nopasswd_kept() {
  local m x k ok cmds c w=("${SU_WHO[@]}") rest=$SU_REST
  (( ${#SUDO_NOPASSWD_KEEP[@]} )) || return 1
  [[ $1 =~ SETENV ]] && return 1
  sudo_split "$1"; cmds=$(sed -E 's/^[^=]*=[[:space:]]*(\([^)]*\))?[[:space:]]*//; s/^([A-Z_]+[[:space:]]*:[[:space:]]*)+//' <<<"$SU_REST")
  local wh=("${SU_WHO[@]}"); SU_WHO=("${w[@]}"); SU_REST=$rest
  [[ -n $cmds ]] || return 1
  IFS=, read -ra cl <<<"$cmds"
  for c in "${cl[@]}"; do c=${c#"${c%%[![:space:]]*}"}; [[ -z $c || $c == ALL || $c == ALL[[:space:]]* || $c == '!'* ]] && return 1; done
  sudo_rule_escape "%x $cmds" >/dev/null && return 1
  for m in "${wh[@]}"; do
    SU_EX=(); sudo_expand "$m"
    for x in "${SU_EX[@]}"; do
      x=${x//\"/}; x=${x#%}; ok=0
      for k in "${SUDO_NOPASSWD_KEEP[@]}"; do
        [[ ${k%%:*} == "$x" ]] || continue
        if [[ $k != *:* ]]; then ok=1; break; fi
        ok=1; for c in "${cl[@]}"; do c=${c#"${c%%[![:space:]]*}"}; [[ $c == "${k#*:}"* ]] || { ok=0; break; }; done
        (( ok )) && break
      done
      (( ok )) || return 1
    done
  done
  return 0
}
sudo_unit_cmds() { sed -E 's#/bin/systemctl[[:space:]]+(start|stop|restart|reload|try-restart|reload-or-restart|is-active)[[:space:]]+[A-Za-z0-9@._-]+[[:space:]]*(,|$)#/bin/true\2#g' <<<"$1"; }
# sudo_bad MEMBER "HOST=(RUNAS) COMMANDS": 0 when this member may not have the rule (WHY says why), 2 when it is a
# service account's rule that is only reported, 1 otherwise. SUDO_GROUPS_KEEP names groups or users to leave.
sudo_bad() {
  local n=${1//\"/} r u esc others=""
  r="x $(sed -E 's/([A-Z])[[:space:]]+:/\1:/g' <<<"$2")"   # sudo takes "NOPASSWD : ALL" too
  WHY=""
  case $n in '!'*|root|'#0'|+*|%:*|@*) return 1 ;; esac
  if [[ $n == ALL || $n == %* ]]; then
    [[ $n == %#* ]] && { n=%$(getent group "${n#%#}" | cut -d: -f1); [[ $n == % ]] && return 1; }
    case $n in %sudo|%admin|%wheel) return 1 ;; esac
    in_list "${n#%}" "${SUDO_GROUPS_KEEP[@]}" && return 1
    # A shell-escape command given to everyone or to a non-admin group is a root shell for each of them.
    if esc=$(sudo_rule_escape "$n $2"); then WHY="gives $esc (it has a shell escape) to $n"; return 0; fi
    # Every command for everyone, or for a group that has members who are not administrators.
    (( USER_CHANGES_OK )) && sudo_rule_all "$r" || return 1
    if [[ $n == ALL ]]; then others="everyone "
    else while read -r u; do [[ -n $u ]] && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" && ! is_self "$u" && others+="$u "; done < <(group_members "${n#%}"); fi
    [[ -n $others ]] || return 1
    WHY="makes ${n/#ALL/every user} administrator (not authorized: $others; SUDO_GROUPS_KEEP keeps it)"; return 0
  fi
  (( USER_CHANGES_OK )) || return 1
  if [[ $n == '#'* ]]; then
    others=$(awk -F: -v i="${n#\#}" '$3==i {print $1}' /etc/passwd)
    for u in $others; do { in_list "$u" "${AUTHORIZED_ADMINS[@]}" || is_self "$u"; } && return 1; done
    n=${others%%$'\n'*}
  fi
  [[ -n $n ]] && id "$n" >/dev/null 2>&1 || return 1
  if in_list "$n" "${AUTHORIZED_ADMINS[@]}" "${SUDO_GROUPS_KEEP[@]}" || is_self "$n" || other_capitals "$n" "${AUTHORIZED_ADMINS[@]}"; then return 1; fi
  # a single-command rule the README allows (SUDO_NOPASSWD_KEEP names the user): not every command
  in_list "$n" "${SUDO_NOPASSWD_KEEP[@]%%:*}" && ! sudo_rule_all "$r" && return 1
  if ! sudo_rule_all "$r"; then   # named commands for a service's account
    esc=$(sudo_rule_escape "%x $(sudo_unit_cmds "$2")")
    if required_account "$n"; then [[ ${esc##*/} =~ ^(ba|da|z|k|c|tc|fi)?sh$ ]] || return 2
    elif (( $(id -u "$n") < UID_MIN )) && [[ -z $esc ]] && sudo_cmds_packaged "$2"; then return 2; fi
  fi
  WHY="is for non-administrator $n"; return 0
}
self_pw_locked() { local h; h=$(pw_hash "$SELF_USER"); [[ ${h:0:1} == '!' || ${h:0:1} == '*' ]]; }
# self_needs_nopasswd: the rule in SU_WHO covers CURRENT_USER, whose password is locked, so sudo works only without one.
self_needs_nopasswd() {
  local m x; self_pw_locked || return 1
  for m in "${SU_WHO[@]}"; do
    SU_EX=(); sudo_expand "$m"
    for x in "${SU_EX[@]//\"/}"; do
      [[ $x == ALL || $x == "$SELF_USER" || $x == "#$(id -u "$SELF_USER" 2>/dev/null)" ]] && return 0
      [[ $x == %* ]] && in_group "$SELF_USER" "${x#%}" && return 0
    done
  done
  return 1
}
sudoers_secure_path() { # file line: the stock secure_path in place of that line
  sudoers_edit "$1" "$2" $'Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"'
}
sudoers_drop() { # FILE LINE ERE: only the Defaults options that match out of the line (the rest stays)
  local new left; new=$(sudo_drop_default_stream <(sudo_norm "$2") "$3")
  if [[ $3 == "$SUDO_WEAK_ERE" ]]; then left=$(sudo_weak_default "$new"); else left=$(grep -E '^Defaults' <<<"$new" | grep -E "$3"); fi
  if [[ -n $left ]]; then echo "an option of $2 is written in a way these scripts cannot take out; left unchanged"; return 1; fi
  [[ $new == '#'* ]] && new=""
  if [[ -n $new ]]; then sudoers_edit "$1" "$2" "$new" swap; else sudoers_comment "$1" "$2"; fi
}
# sudo_named_warn: a rule of named commands for a listed user can be what the README asks for: said in the end summary too.
sudo_named_warn() {
  local x; sudo_rule_all "x $SU_REST" && return 0
  for x in "${bad[@]}"; do is_authorized "$x" && { end_warn "$f: $x loses these sudo commands (if the README grants them, put $x in SUDO_GROUPS_KEEP and the line back): $line"; return 0; }; done
  return 0
}
mapfile -t SUDO_FILES < <(sudoers_files)
SUDO_EXTRA=(); for f in "${SUDO_FILES[@]}"; do [[ $f == /etc/sudoers || $f == /etc/sudoers.d/* ]] || SUDO_EXTRA+=("$f"); done
(( ${#SUDO_EXTRA[@]} )) && report "sudo also reads rules from ${SUDO_EXTRA[*]} (an include line) - checked like sudoers.d"
# sudo skips a file in sudoers.d that others can write or that root does not own, and whoever can write it is root.
for f in /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* "${SUDO_EXTRA[@]}"; do
  [[ -e $f && ! -L $f ]] || continue
  is_protected_path "$f" && continue
  m=$(stat -c %a "$f"); lim=337; [[ -d $f ]] && lim=022
  (( 8#$m & 8#$lim )) && { if [[ -d $f ]]; then fix "chmod go-w $f (was $m)" chmod go-w "$f"; else fix "chmod 440 $f (was $m)" chmod 440 "$f"; fi; }
  [[ $(stat -c %u:%g "$f") == 0:0 ]] || fix "chown root:root $f (was $(stat -c %U:%G "$f"))" chown root:root "$f"
done
if ! command -v visudo >/dev/null; then info "sudo is not installed - its rules are not checked"
elif visudo -c >>"$CP_LOG" 2>&1; then ok "visudo -c: syntax is valid"; else err "visudo -c reports a syntax error - fix with visudo before anything else"; fi
sudo_group_ok=0
for f in "${SUDO_FILES[@]}"; do
  while IFS= read -r line; do
    rule=$(sudo_norm "$line")
    if [[ $rule =~ ^User_Alias[[:space:]]+(.*)$ ]]; then
      while IFS= read -r a; do [[ $a =~ ^[[:space:]]*([A-Z][A-Z0-9_]*)[[:space:]]*\+?=[[:space:]]*(.*)$ ]] && SU_ALIAS[${BASH_REMATCH[1]}]=${BASH_REMATCH[2]}; done < <(tr ':' '\n' <<<"${BASH_REMATCH[1]}")
    elif [[ $rule == %sudo[[:space:]]* ]] && sudo_rule_all "$rule"; then sudo_group_ok=1; fi
  done < <(sudoers_lines "$f")
done
# The administrators are put in group sudo above. Without its rule they may hang on a rule that is taken out below.
if (( USER_CHANGES_OK && ! sudo_group_ok )) && [[ -f /etc/sudoers ]]; then
  if [[ ${SUDOERS_FIX,,} == no ]]; then report "no rule gives group sudo its rights (%sudo ALL=(ALL:ALL) ALL)"
  else fix "/etc/sudoers: put the stock rule for group sudo back (%sudo ALL=(ALL:ALL) ALL)" sudoers_add_sudo; fi
fi
for f in "${SUDO_FILES[@]}"; do
  is_protected_path "$f" && continue
  # /etc/sudoers and the README belong to package sudo too, but sudo ships no rule there besides the stock lines
  pkgf=0; [[ $f != /etc/sudoers && $f != */README ]] && is_pkg_file "$f" && pkgf=1
  mapfile -t SUDO_LINES < <(sudoers_lines "$f")   # all of them before the file is edited
  for line in "${SUDO_LINES[@]}"; do
    # line: as it is in the file (continued lines joined); rule: what is judged
    rule=$(sudo_norm "$line")
    if [[ $rule != Defaults* && $rule == *=* && ! $rule =~ ^[A-Z][a-z]+_Alias[[:space:]] ]]; then
      sudo_split "$rule"; good=(); bad=(); why=""; svc=""
      if (( ! pkgf )); then
        for m in "${SU_WHO[@]}"; do
          SU_EX=(); sudo_expand "$m"; g=(); b=0
          for x in "${SU_EX[@]}"; do
            sudo_bad "$x" "$SU_REST"
            case $? in 0) b=1; bad+=("$x"); why=${why:-$WHY} ;; 2) svc=$x; g+=("$x") ;; *) g+=("$x") ;; esac
          done
          if (( b )); then good+=("${g[@]}"); else good+=("$m"); fi
        done
      fi
      if (( ${#bad[@]} )); then
        # your own account lives on this rule while its password is locked: it alone keeps it
        [[ $rule =~ NOPASSWD[[:space:]]*: ]] && self_needs_nopasswd && ! in_list "$SELF_USER" "${good[@]}" && good+=("$SELF_USER")
        new=""; for m in "${good[@]}"; do [[ $m == '!'* ]] || new=1; done
        [[ -n $new ]] && { new=$(printf '%s, ' "${good[@]}"); new="${new%, } $SU_REST"; }
        if [[ ${SUDOERS_FIX,,} == no ]]; then report "$f: a rule that $why: $line"; continue; fi
        if [[ -z $new ]]; then sudo_named_warn; fix "$f: comment out the rule that $why: $line" sudoers_comment "$f" "$line"; continue; fi
        sudo_named_warn
        fix "$f: take ${bad[*]} out of the rule that $why: $line" sudoers_edit "$f" "$line" "$new" || continue
        line=$new; rule=$new; sudo_split "$rule"
      fi
      if [[ -n $svc ]]; then report "$f: rule of the service account $svc, kept as it is (check it against the README): $line"; continue; fi
    fi
    if ev=$(sudo_env_keep_risky "$rule"); then
      if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that passes $ev to commands run as root: $line" sudoers_comment "$f" "$line"
      else report "$f: passes $ev to commands run as root: $line"; fi
      continue
    fi
    if mp=$(sudo_mailer_unknown "$rule"); then
      if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: take mailerpath=$mp out of its Defaults line (a program no package installed; sudo runs its mailer as root): $line" sudoers_drop "$f" "$line" "$(sudo_mailer_ere "$mp")" || continue
      else report "$f: sudo mails through $mp, which no package installed: $line"; fi
      # the line's other options are looked at too, in the line as it is now
      rule=$(sudo_drop_default_stream <(printf '%s\n' "$rule") "$(sudo_mailer_ere "$mp")"); [[ $rule == '#'* ]] && continue
      is_apply && [[ ${SUDOERS_FIX,,} != no ]] && line=$rule
    fi
    if wd=$(sudo_weak_default "$rule") && [[ -n $wd ]]; then
      if [[ $rule =~ ^Defaults:([^[:space:]]+) ]] && required_account "${BASH_REMATCH[1]}"; then report "$f: weakened default for the account of a required service, kept: $line"; continue; fi
      if [[ $wd == *authenticate || $wd == exempt_group* ]] && self_pw_locked; then end_warn "$f: kept, because your account $SELF_USER has a LOCKED password and could not use sudo with it asked. Set one (passwd $SELF_USER), then run this module again: $line"; continue; fi
      if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: take $wd out of: $line" sudoers_drop "$f" "$line" "$SUDO_WEAK_ERE" || continue
      else report "$f: weakened default: $line"; fi
      rule=$(sudo_drop_default_stream <(printf '%s\n' "$rule")); [[ $rule == '#'* ]] && continue
      is_apply && [[ ${SUDOERS_FIX,,} != no ]] && line=$rule
    fi
    case $rule in
      *NOPASSWD*|*[[:space:]:=,\)]SETENV:*)
        if (( pkgf )) && [[ ! $rule =~ NOPASSWD:[[:space:]]*ALL ]]; then
          info "$f (shipped by a package): no-password rule for one command: $line"
        elif self_needs_nopasswd; then
          end_warn "$f: kept, because your account $SELF_USER has a LOCKED password and could not use sudo with it asked. Set one (passwd $SELF_USER), then run this module again: $line"
        elif sudo_nopasswd_kept "$rule"; then
          info "$f: no-password rule kept (SUDO_NOPASSWD_KEEP): $line"
        elif [[ ${SUDOERS_FIX,,} != no ]]; then
          fix "$f: require a password and a clean environment again (remove NOPASSWD/SETENV): $line" \
            sudoers_edit "$f" "$line" "$(sed -E 's/NOPASSWD[[:space:]]*:[[:space:]]*//g; s/(^|[[:space:]:=,)])SETENV[[:space:]]*:[[:space:]]*/\1/g' <<<"$rule")" swap
        else report "$f: no-password rule: $line"; fi ;;
      Defaults*env_keep*LD_*|Defaults*env_keep*PYTHONPATH*|Defaults*env_keep*PERL5LIB*|Defaults*'!env_reset'*|Defaults*setenv*)
        # Loader/interpreter variables passed through to root (LD_PRELOAD = run any code as root). Commented
        # out (visudo-checked) with SUDOERS_FIX.
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that passes environment variables to root: $line" sudoers_comment "$f" "$line"
        else report "$f: passes environment variables to root: $line"; fi ;;
      Defaults*secure_path*)
        # The directories sudo searches for the commands it runs as root. One anyone can write to (/var/tmp/x, a home)
        # lets them plant "apt" or "ls" there and have it run as root.
        sp=$(sed -nE 's/.*secure_path[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\1/p' <<<"$rule")
        spb=$(secure_path_bad "$sp")
        if [[ -z $spb ]]; then :
        elif [[ ${SUDOERS_FIX,,} == no ]]; then report "$f: secure_path searches directories others can write to: $spb"
        elif [[ $f == /etc/sudoers ]]; then
          fix "$f: secure_path without the writable directories ($spb)" sudoers_secure_path "$f" "$line"
        else fix "$f: comment out secure_path that searches writable directories first ($spb); /etc/sudoers keeps its own" sudoers_comment "$f" "$line"; fi ;;
      *'!requiretty'*) report "$f: weakened default: $line" ;;
      Defaults*) ;;
      *)
        # What is left: a rule for an administrator by name, for a group other than sudo/admin, or an alias.
        new=""; for m in "${SU_WHO[@]}"; do case $m in root|%sudo|%admin) ;; *) new=1 ;; esac; done
        [[ -n $new || $rule =~ ^[A-Z][a-z]+_Alias[[:space:]] ]] && report "$f: extra rule (who is this for?): $line" ;;
    esac
  done
done
# An include line that reads rules from outside /etc/sudoers.d: its rules were judged above, the line itself goes too, so a
# file that someone may fill later (or a package folder nobody looks at) gives no sudo rights. visudo -c and your own full
# rights are checked afterwards; the rules still in that file are named. SUDOERS_INCLUDE_FIX=no only reports it.
if command -v visudo >/dev/null; then
  left=""; for x in "${SUDO_EXTRA[@]}"; do [[ -f $x ]] && sudoers_lines "$x" | grep -qvE '^[[:space:]]*Defaults' && left+=" $x"; done
  for f in "${SUDO_FILES[@]}"; do
    is_protected_path "$f" && continue
    [[ $f != /etc/sudoers ]] && is_pkg_file "$f" && continue
    while IFS= read -r line; do
      if [[ ${SUDOERS_FIX,,} == no || ${SUDOERS_INCLUDE_FIX,,} == no ]]; then report "$f: sudo reads rules from outside /etc/sudoers.d: $line"; continue; fi
      fix "$f: comment out the include of rules from outside /etc/sudoers.d: $line" sudoers_include_off "$f" "$line" sudo_full &&
        is_apply && [[ -n $left ]] && end_warn "$f: rules in${left} are no longer read (include line '$line' commented out); a rule the README grants goes to /etc/sudoers.d with visudo"
    done < <(sudo_includes_outside "$f" /etc/sudoers.d)
  done
fi
info "edit sudoers only with: visudo   or   visudo -f /etc/sudoers.d/<file>"

cp_done
