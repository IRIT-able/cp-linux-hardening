#!/usr/bin/env bash
# freebsd/10-users.sh - accounts, groups, wheel/operator, hidden and UID 0 accounts, sudoers and doas.conf.
# Accounts live in /etc/master.passwd (pw(8) edits it and runs pwd_mkdb). Administrators are the members of wheel
# (su, and the %wheel rule in sudoers / ":wheel" in doas.conf).
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/pam.sh"
cp_init "USERS" "$@"

ADMIN_GROUP=wheel
# Accounts of FreeBSD's own master.passwd, and accounts whose port gives them a login shell (ports/UIDs): PostgreSQL's
# rc.d script runs "su -l postgres", git over SSH needs git's shell. SYSTEM_SHELL_KEEP adds to the second list.
BASE_ACCOUNTS=(daemon operator bin tty kmem games news man sshd smmsp mailnull bind unbound proxy _pflogd _dhcp uucp pop auditdistd www ntpd _ypldap hast tests nobody)
PORT_SHELL_ACCOUNTS=(postgres pgsql git hg git_daemon gitea firebird vscan zabbix cbsd barman acme saned ejabberd eturnal jenkins rancid mythtv otrs mastodon riak rundeck netdisco logcheck boinc tvheadend monetdb virtuoso)
acct() { awk -F: -v u="$1" -v n="$2" '$1 == u {print $n; exit}' "$MASTER_PASSWD"; }   # user field(3 uid, 9 home, 10 shell)
uid_names() { awk -F: -v i="$1" '$1 !~ /^#/ && $3 == i {print $1}' "$MASTER_PASSWD"; }
own_home() { # user: true when the home is a folder directly under /home that no other account has
  local h; h=$(acct "$1" 9); h=${h%/}; h=${h#/usr}
  [[ $h =~ ^/home/[^/]+$ ]] || return 1
  [[ -z $(awk -F: -v u="$1" -v h="$h" '$1 !~ /^#/ && $1 != u { x = $9; sub(/\/$/, "", x); sub(/^\/usr/, "", x); if (x == h) print }' "$MASTER_PASSWD") ]]
}
# del_user USER: pkill -u goes by UID, so the processes stay when another name has the same one (they are the kept account's,
# or a service's). Only a home of its own goes with the account. stdin is closed: crontab -r asks when it is a terminal.
del_user() {
  if (( $(uid_names "$(acct "$1" 3)" | wc -l) > 1 )); then echo "another account has the UID of $1: no process is stopped"
  else pkill -KILL -u "$1" 2>/dev/null; sleep 1; fi
  if own_home "$1"; then pw userdel -n "$1" -r </dev/null; else pw userdel -n "$1" </dev/null; fi
}
drop_user() { # user description: del_user as a fix, and what it left behind
  local u=$1 home; home=$(acct "$u" 9)
  own_home "$u" && { fix "$2 and its home directory" del_user "$u"; return; }
  fix "$2" del_user "$u" && is_apply && [[ $home == /*/* && -d $home ]] && report "home of the deleted account $u is still there (it is not a folder of its own under /home): $home - read it, then remove by hand"
}
# svc_runs_as USER: the rc.conf lines, and the defaults in the ports' own rc.d scripts, that run a service as this account
# (NAME_user="x", : ${NAME_user:="x"}). Prints "NAME line" for each.
svc_runs_as() {
  local l re="(^|[^A-Za-z0-9_])([A-Za-z0-9_]+)_(user|username|runas)(:?=|:-)[\"']?$1([\"'}[:space:]]|\$)"
  while IFS= read -r l; do [[ $l =~ $re ]] && echo "${BASH_REMATCH[2]} $l"; done < <(
    grep -hsE '^[^#]*_(user|username|runas)(:?=|:-)' /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* /usr/local/etc/rc.conf.d/*/* /usr/local/etc/rc.d/*)
}
# svc_account_why USER: why the account belongs to a service and not to a person (nothing when it does not look like one).
# A home in /home or a login shell or password makes it a person's, unless a required service runs as it.
svc_account_why() {
  local h home shell v n l; h=$(acct "$1" 2); home=$(acct "$1" 9); shell=$(acct "$1" 10)
  is_protected_service "$1" && { echo "a required service has this name"; return; }
  is_protected_path "$home" && { echo "its home $home is the scoring engine's"; return; }
  v=$(svc_runs_as "$1")
  while read -r n l; do [[ -n $n ]] && { is_protected_service "$n" || is_protected_service "${n//_/-}"; } && { echo "the required service $n runs as it: $l"; return; }; done <<<"$v"
  hash_locked "$h" || return
  case $shell in */nologin|*/false|/nonexistent) ;; *) return ;; esac
  [[ -n $v ]] && { v=${v%%$'\n'*}; echo "a service runs as it: ${v#* }"; return; }
  [[ $home == /home/* || $home == /usr/home/* ]] || echo "no password, no login shell, home $home"
}
make_user() { pw useradd -n "$1" -m -s /bin/sh; }
on() { [[ ${!1,,} != no ]]; }   # option switch: on unless "no"

USER_CHANGES_OK=1; why=$(user_changes_why)
[[ -n $why ]] && { USER_CHANGES_OK=0; report "$why; no user will be added, removed or changed"; }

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
    if [[ $g == "$ADMIN_GROUP" ]] && ! in_list "$u" "${AUTHORIZED_ADMINS[@]}"; then report "GROUP_ADD: $u:$g would make $u an administrator, but $u is not in AUTHORIZED_ADMINS - not added"; continue; fi
    if in_group "$u" "$g"; then ok "$u is in group $g"
    else backup_accounts; fix "add $u to group $g" pw groupmod -n "$g" -m "$u"; fi
  done
fi

# ---------- unauthorized and missing accounts ----------
section "Accounts compared with the README lists"
mapfile -t HUMANS < <(human_users)
if (( USER_CHANGES_OK )); then
  to_delete=(); svc_accounts=()
  for u in "${HUMANS[@]}"; do
    is_authorized "$u" && continue
    if is_self "$u"; then err "$u is the account you are using but is not authorized - never deleted"; continue; fi
    why=$(svc_account_why "$u")
    if [[ -n $why ]]; then svc_accounts+=("$u"); report "$u (UID $(acct "$u" 3)) is in no user list but looks like a service's account ($why) - not deleted; by hand if the README does not explain it: pw userdel -n $u"; continue; fi
    to_delete+=("$u")
  done
  for u in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do
    user_exists "$u" || report "authorized user $u has no account (check spelling in config.conf; create it only if the README says to)"
  done
  n_auth_present=0
  for u in "${HUMANS[@]}"; do is_authorized "$u" && n_auth_present=$((n_auth_present+1)); done
  if (( ${#to_delete[@]} == 0 )); then
    ok "no unauthorized accounts of people with UID >= $UID_MIN"
  elif (( ${#to_delete[@]} >= n_auth_present )); then
    err "config would delete ${#to_delete[@]} accounts and keep $n_auth_present - that looks like a wrong config; nothing deleted: ${to_delete[*]}"
  else
    for u in "${to_delete[@]}"; do
      if ! on USER_DELETE; then report "unauthorized user $u (USER_DELETE=no) - delete by hand: pw userdel -n $u -r"; continue; fi
      if ! is_apply; then would "delete unauthorized user $u$(own_home "$u" && echo " and its home directory (pw userdel -r)")"; continue; fi
      forensics_gate "delete user $u" || continue
      backup_accounts
      drop_user "$u" "delete unauthorized user $u"
    done
  fi
else
  info "human accounts (UID >= $UID_MIN): ${HUMANS[*]}"
fi

# ---------- hidden accounts ----------
section "Hidden login accounts (UID 1-$((UID_MIN-1)), and 60000 or more)"
found_hidden=0
mapfile -t MP <"$MASTER_PASSWD"   # read before the loops: the fixes below write this file
while IFS=: read -r u hash uid _ _ _ _ _ home shell; do
  [[ -z $u || $u == \#* ]] && continue
  [[ $uid =~ ^[0-9]+$ ]] || continue
  (( (uid >= 1 && uid < UID_MIN) || uid >= 60000 )) || continue
  reasons=()
  hash_login "$hash" && reasons+=("has a usable password")
  [[ -z $hash ]] && reasons+=("has an EMPTY password")
  [[ $home == /home/* || $home == /usr/home/* ]] && [[ -d $home ]] && reasons+=("home directory $home exists")
  [[ -n $shell ]] && grep -qxF "$shell" /etc/shells 2>/dev/null && reasons+=("login shell $shell")
  (( ${#reasons[@]} )) || continue
  found_hidden=1
  if is_authorized "$u"; then info "$u (UID $uid) is authorized but has a system UID: ${reasons[*]}"; continue; fi
  # The system's own accounts (www, sshd ...) are needed by the programs that run as them: they lose the password only, and a
  # login shell below.
  if { hash_login "$hash" || [[ -z $hash ]]; } && (( USER_CHANGES_OK )) && on HIDDEN_USER_FIX && ! is_self "$u" && in_list "$u" "${BASE_ACCOUNTS[@]}"; then
    fix "$u (UID $uid) $(sed 's/^has/had/' <<<"${reasons[0]}"): back to '*', as FreeBSD ships it" master_passwd_sethash "$u" '*' || continue
    hash='*'; reasons=("${reasons[@]:1}"); (( ${#reasons[@]} )) || continue
  fi
  # A usable (or empty) password on a system UID is a hidden person's account; stock service accounts have "*".
  if { hash_login "$hash" || [[ -z $hash ]]; } && (( USER_CHANGES_OK )) && on HIDDEN_USER_FIX && ! is_self "$u"; then
    why=$(svc_account_why "$u"); [[ -n $why ]] && { report "$u (UID $uid): ${reasons[*]}, but $why - not deleted. A service's account needs no password: pw usermod -n $u -h -"; continue; }
    if ! is_apply; then would "delete hidden user $u (UID $uid: ${reasons[*]}) - you will be asked first"; continue; fi
    forensics_gate "delete hidden user $u" || continue
    confirm "Delete hidden user $u (UID $uid: ${reasons[*]})?" || continue
    backup_accounts
    drop_user "$u" "delete hidden user $u"
  elif on SYSTEM_SHELL_FIX && [[ ${reasons[*]} == "login shell $shell" && $u != toor ]] && (( USER_CHANGES_OK )); then
    if in_list "$u" "${SYSTEM_SHELL_KEEP[@]}" "${PORT_SHELL_ACCOUNTS[@]}"; then info "$u (UID $uid): login shell $shell kept (its service is run through it; SYSTEM_SHELL_KEEP)"; continue; fi
    why=$(svc_account_why "$u"); [[ -n $why ]] && { report "$u (UID $uid): login shell $shell kept ($why)"; continue; }
    # A stock service account (games, news, uucp...) given a real login shell and nothing else: back to nologin,
    # as on Linux. The account itself stays. Option SYSTEM_SHELL_FIX.
    if ! is_apply; then would "$u (UID $uid): login shell $shell -> /usr/sbin/nologin (a system account needs no interactive login)"; continue; fi
    backup_accounts
    fix "$u (UID $uid): login shell $shell -> /usr/sbin/nologin (a system account needs no interactive login)" pw usermod -n "$u" -s /usr/sbin/nologin
  else
    report "$u (UID $uid): ${reasons[*]} - service accounts can be legitimate; check the README"
  fi
done < <(printf '%s\n' "${MP[@]}")
(( found_hidden )) || ok "no system-UID account has a password, a /home directory or a login shell"

# ---------- UID 0 ----------
section "UID 0 accounts (root and the stock toor only)"
uid0_found=0
mapfile -t MP <"$MASTER_PASSWD"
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
done < <(printf '%s\n' "${MP[@]}")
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
    [[ -z $u || $u == root || $u == toor ]] && continue      # toor's own group is wheel, as FreeBSD ships it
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
  # Another group with wheel's group ID: the kernel and sudo see only the number, so its members are in wheel too.
  mapfile -t GR </etc/group; wgid=$(getent group "$ADMIN_GROUP" | cut -d: -f3)
  while IFS=: read -r g _ gid mem; do
    [[ -n $wgid && $gid == "$wgid" && $g != "$ADMIN_GROUP" && $g != \#* ]] || continue
    report "group $g has the group ID of $ADMIN_GROUP ($gid): whoever is in it has $ADMIN_GROUP's rights - delete it if nothing needs it: pw groupdel -n $g"
    while read -r u; do
      [[ -z $u || $u == root ]] || in_list "$u" "${AUTHORIZED_ADMINS[@]}" || is_self "$u" && continue
      user_exists "$u" || continue
      backup_accounts
      fix "remove $u from group $g (the same group ID as $ADMIN_GROUP; not an authorized administrator)" pw groupmod -n "$g" -d "$u"
    done < <(tr ',' '\n' <<<"$mem")
  done < <(printf '%s\n' "${GR[@]}")
  for g in "${ADMIN_ONLY_GROUPS[@]}"; do
    group_exists "$g" || continue
    while read -r u; do
      [[ -z $u || $u == root ]] && continue
      in_list "$u" "${AUTHORIZED_ADMINS[@]}" && continue
      is_self "$u" && continue
      in_list "$u:$g" "${GROUP_ADD[@]}" && { info "$u is in group $g because the config asks for it (GROUP_ADD)"; continue; }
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
    in_list "$u:$g" "${GROUP_ADD[@]}" && continue
    extra+=("$u")
  done < <(getent group "$g" | cut -d: -f4 | tr ',' '\n')
  (( ${#extra[@]} )) && report "non-administrators in privileged group $g: ${extra[*]} (remove with: pw groupmod -n $g -d NAME, unless the README explains it)"
done

# ---------- root ----------
section "root account"
# sudo_or_doas: an authorized administrator can become root without root's password: a member of wheel with a usable
# password, and sudo or doas installed with a rule for wheel or for them. Without that, su is the only way.
sudo_or_doas() {
  local a
  for a in "${AUTHORIZED_ADMINS[@]}"; do in_group "$a" "$ADMIN_GROUP" && hash_login "$(user_hash "$a")" && admin_rule "$a" && return 0; done
  return 1
}
SUDO=$(command -v sudo || echo /usr/local/bin/sudo); DOAS=$(command -v doas || echo /usr/local/bin/doas)
admin_rule() { # user: sudo or doas is installed and has a rule for wheel or for this account that covers every command
  [[ -x $SUDO ]] && { grep -hEqs "^[[:space:]]*(%$ADMIN_GROUP|$1)[[:space:]].*ALL[[:space:]]*\$" /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* || sudo_root "$1"; } && return 0
  [[ -x $DOAS ]] && grep -Eqs "^[[:space:]]*permit[[:space:]]([^#]*[[:space:]])?(:$ADMIN_GROUP|$1)([[:space:]]+as[[:space:]]+root)?[[:space:]]*(#.*)?\$" "$DOAS_CONF"
}
sudo_root() { "$SUDO" -n -l -U "$1" 2>/dev/null | grep -qE '^[[:space:]]+\([^)]*\) ([A-Z_]+: )*ALL(,|[[:space:]]|$)'; }   # user: sudo itself says so
# self_no_password: your own password is locked (the desktop logs you in by itself), so sudo and doas work for you only
# through a rule that asks for none. An empty password can still be typed.
self_no_password() { local h; [[ -n $SELF_USER && $SELF_USER != root ]] || return 1; h=$(user_hash "$SELF_USER"); [[ -n $h ]] && ! hash_login "$h"; }
root_new_password() { local p; p=$(gen_password); set_password root "$p" && record_password root "$p"; }
rh=$(user_hash root)
if [[ -z $rh ]] && grep -q '^root:' "$MASTER_PASSWD"; then
  if ! on ROOT_EMPTY_LOCK || (( ! USER_CHANGES_OK )); then report "root has an EMPTY password - set one with: passwd root"
  elif sudo_or_doas; then fix "root has an EMPTY password - set it to '*' (admins use sudo/doas)" master_passwd_sethash root '*'
  else
    backup_accounts
    fix "root has an EMPTY password - a generated one instead, saved in $GEN_PW_FILE (no administrator can use sudo or doas, so su needs it)" root_new_password &&
      is_apply && end_warn "root has a new generated password (in $GEN_PW_FILE): without sudo or doas, su and single-user mode ask for it - write it down"
  fi
elif hash_locked "$rh"; then ok "root's password is locked"
else info "root has a password set (if the README says never log in as root, lock it by hand: pw lock root)"; fi

section "Login shells"
while IFS=: read -r u _ uid _ _ _ shell; do
  [[ $u == \#* ]] && continue
  [[ $uid =~ ^[0-9]+$ ]] || continue
  (( uid >= UID_MIN && uid != 65534 )) || [[ $u == root ]] || continue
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
sudoers_put() { # edited-copy file: visudo's check, then the copy becomes the file; not when it takes your own full sudo rights
  local t=$1 f=$2 had=0
  if [[ ! -s $t ]] || ! "$VISUDO" -cqf "$t"; then echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
  sudo_root "$SELF_USER" && had=1
  backup_file "$(readlink -f "$f")"; undo_save "$f" && put_back "$t" "$f" || { rm -f "$t"; return 1; }
  if (( had )) && ! sudo_root "$SELF_USER"; then undo_back "$f"; echo "$SELF_USER would lose full sudo rights by this edit of $f; put back"; return 1; fi
  undo_drop
}
# A line that ends in a backslash goes on in the next one. SUDO_JOIN gives both functions below the same joined lines.
SUDO_JOIN='function act(l) { return l !~ /^[ \t]*$/ && (l !~ /^[ \t]*#/ || l ~ /^[ \t]*#(include(dir)?[ \t]|-?[0-9])/) }
  { if (!on && !act($0)) { other($0); next }
    raw = on ? raw "\n" $0 : $0; line = on ? line $0 : $0
    if (line ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, " ", line); on = 1; next } on = 0; active(line, raw) }
  END { if (on) active(line, raw) }'
# The active lines of a sudoers file. "#1003 ..." is no comment but a rule for the user with that UID.
sudoers_lines() { awk 'function other(l) { } function active(l, r) { print l } '"$SUDO_JOIN" "$1"; }
sudoers_edit() { # file line new-text: that exact active line becomes new-text; fails when the file does not change
  local f=$1 t; t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  L=$2 N=$3 awk 'function other(l) { print l } function active(l, r) { if (!d && (l "") == (ENVIRON["L"] "")) { print ENVIRON["N"]; d = 1 } else print r } '"$SUDO_JOIN" "$f" >"$t"
  if cmp -s "$t" "$f"; then echo "the edit changes nothing in $f"; rm -f "$t"; return 1; fi
  sudoers_put "$t" "$f"
}
sudoers_comment() { sudoers_edit "$1" "$2" "# disabled by cp scripts: $2"; }   # file line
sudo_strip_line() { # line -> without NOPASSWD:, SETENV: (a blank may come before the colon) and !authenticate
  local l; l=$(awk '{ gsub(/NOPASSWD[ \t]*:[ \t]*/, ""); while (match($0, /(^|[ \t:=,)])SETENV[ \t]*:[ \t]*/)) { c = substr($0, RSTART, 1); $0 = substr($0, 1, RSTART - 1) (c ~ /[ \t:=,)]/ ? c : "") substr($0, RSTART + RLENGTH) } print }' <<<"$1")
  sudo_drop_default_stream <(printf '%s\n' "$l") '!authenticate'
}
# sudo_own_line LINE: what is left of a line without a password question for your own account, when its password is locked: the
# line itself when it is only yours, else a line of your own (nothing when the line is not about you).
sudo_own_line() {
  local l=$1 who list i
  self_no_password && [[ $l =~ NOPASSWD|!authenticate ]] || return 0
  who=${l%%[[:space:]]*}
  case $who in
    "Defaults:$SELF_USER") echo "$l"; return ;;
    Defaults) echo "Defaults:$SELF_USER !authenticate"; return ;;
    Defaults*) return ;;
  esac
  [[ $l =~ ^([^[:space:],=]+([[:space:]]*,[[:space:]]*[^[:space:],=]+)*)[[:space:]] ]] || return 0
  list=${BASH_REMATCH[1]}; l=$(sed -E 's/(^|[[:space:]:=,)])SETENV[[:space:]]*:[[:space:]]*/\1/g' <<<"$l")
  for i in ${list//,/ }; do sudo_people "$i" | grep -qxF -e "$SELF_USER" -e ALL && { echo "$SELF_USER${l#"$list"}"; return; }; done
}
sudoers_drop_default() { # file line [ERE]: options out of that Defaults line (the rest stays): ERE, or the weak ones
  sudoers_edit "$1" "$2" "$(sudo_drop_default_stream <(printf '%s\n' "$2") ${3:+"$3"})"
}
# sudoers_files: sudoers, sudoers.d and every file they read in (sudoers(5): @include, @includedir and the old #include).
sudoers_files() {
  local todo=("$SUDOERS" /usr/local/etc/sudoers.d/*) f d p g; local -A seen=()
  while (( ${#todo[@]} )); do
    f=${todo[0]}; todo=("${todo[@]:1}")
    [[ -f $f && -z ${seen[$f]:-} ]] || continue
    seen[$f]=1
    case ${f##*/} in README|*.sample|*.dist) continue ;; esac
    echo "$f"
    while read -r d p; do
      p=${p//\"/}; p=${p%/}; [[ $p == /* ]] || p=${f%/*}/$p
      if [[ $d == include ]]; then todo+=("$p"); continue; fi
      for g in "$p"/*; do case ${g##*/} in *~|*.*) ;; *) todo+=("$g") ;; esac; done   # sudo skips these names too
    done < <(sed -nE 's/^[[:space:]]*[@#](include(dir)?)[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1 \3/p' "$f")
  done
}
# sudo_people ITEM: the accounts one entry of a rule's user list stands for, one per line: a name, #UID, %group, %#GID or a
# User_Alias. "ALL" is everyone; "?..." is something these scripts cannot tell (a netgroup, an exception).
sudo_people() {
  local i=${1//\"/} d=${2:-0} m a
  case $i in
    ALL) echo ALL ;;
    '!'*|+*|%:*) echo "?$i" ;;
    %\#*) m=$(awk -F: -v i="${i#%#}" '$3 == i {print $1; exit}' /etc/group); [[ -n $m ]] && group_members "$m" ;;
    %*) group_members "${i#%}" ;;
    \#*) uid_names "${i#\#}" ;;
    *) if [[ -n ${SUDO_ALIAS[$i]:-} ]] && (( d < 5 )); then
         read -ra a <<<"${SUDO_ALIAS[$i]//,/ }"; for m in "${a[@]}"; do sudo_people "$m" $((d+1)); done
       else echo "$i"; fi ;;
  esac
}
# sudo_as_root RULE: true unless every command of the rule runs as named accounts other than root: "(www) ALL".
sudo_as_root() {
  local r=${1#*=}; [[ $r != *=* && $r =~ ^[[:space:]]*\( ]] || return 0
  grep -oE '\([^)]*\)' <<<"$r" | sed -E 's/[()[:space:]]//g; s/:.*//' | tr ',' '\n' | grep -qxE '(ALL|root|toor|#0|%.*|[A-Z][A-Z0-9_]*)?'
}
# sudo_path_bad PATHS: the directories of a secure_path that others can write to (sudo looks there for what root runs).
sudo_path_bad() {
  local d m bad; bad=" $(secure_path_bad "$1") "
  while read -r d; do
    [[ $d == /* && -d $d && $bad != *" $d "* ]] || continue
    m=$(file_mode "$d/."); [[ $(file_owner "$d/.") != root ]] || (( 8#${m:-0} & 8#002 )) && bad+="$d "
  done < <(tr ':' '\n' <<<"$1")
  echo "${bad//  / }" | sed 's/^ *//; s/ *$//'
}
# Two more options that give root away: exempt_group (its members are never asked for a password) and a quoted negative
# timestamp_timeout (one password for ever). lib/common.sh has the others.
SUDO_WEAK_ERE+='|exempt_group[[:space:]]*=[[:space:]]*"?[^",]*"?|timestamp_timeout[[:space:]]*=[[:space:]]*"?-[0-9.]+"?'
if [[ ! -f $SUDOERS ]]; then
  info "sudo is not installed (no $SUDOERS)"
else
  if "$VISUDO" -c >>"$CP_LOG" 2>&1; then ok "visudo -c: syntax is valid"; else err "visudo -c reports a syntax error - fix with visudo before anything else"; fi
  mapfile -t SF < <(sudoers_files)
  declare -A SUDO_ALIAS=()
  while IFS='=' read -r n m; do n=${n//[[:space:]]/}; [[ -n $n ]] && SUDO_ALIAS[$n]=$m
  done < <(awk '{ l = l $0 } l ~ /\\$/ { sub(/\\$/, " ", l); next } l ~ /^[ \t]*User_Alias[ \t]/ { sub(/^[ \t]*User_Alias[ \t]+/, "", l); n = split(l, a, ":"); for (i = 1; i <= n; i++) print a[i] } { l = "" }' "${SF[@]}")
  wheel_rule=0; grep -hEqs "^[[:space:]]*%${ADMIN_GROUP}[[:space:]].*ALL[[:space:]]*\$" "${SF[@]}" && wheel_rule=1
  for f in "${SF[@]}"; do
    mapfile -t SUDO_LINES < <(sudoers_lines "$f")   # all of them before the file is edited
    for line in "${SUDO_LINES[@]}"; do
      l=${line#"${line%%[![:space:]]*}"}; who=${l%%[[:space:]]*}
      case $who in Defaults*|*_Alias|@include*|'#include'*) rule=0 ;; *) rule=1 ;; esac
      # Who the rule is for: the accounts that may be administrators (keep) and the others (drop).
      if (( rule && USER_CHANGES_OK )) && [[ ${SUDOERS_FIX,,} != no && $who != root && $who != "%$ADMIN_GROUP" ]] &&
         [[ $l =~ ^([^[:space:],=]+([[:space:]]*,[[:space:]]*[^[:space:],=]+)*)[[:space:]] ]]; then
        list=${BASH_REMATCH[1]}; keep=(); drop=(); unsure=0; persons=1; all=0
        sudo_rule_all "$(sed -E 's/[[:space:]]+:/:/g' <<<"$l")" && sudo_as_root "$l" && all=1
        read -ra items <<<"${list//,/ }"
        for i in "${items[@]}"; do
          [[ $i == %* || $i == ALL ]] && persons=0
          [[ -n ${SUDO_ALIAS[$i]:-} ]] && (( ! all )) && persons=0   # a named group of people with a few commands: only shown
          [[ $i == "%$ADMIN_GROUP" ]] && { keep+=("$i"); continue; }
          if [[ $i == %* ]] && in_list "${i#%}" "${SUDO_GROUPS_KEEP[@]}"; then unsure=1; continue; fi
          while read -r u; do
            if [[ -z $u ]] || in_list "$u" "${keep[@]}" "${drop[@]}"; then continue
            elif [[ ( $u == root || $u == toor ) && $i == %* ]]; then continue      # root in a group needs no rule
            elif [[ $u == ALL ]]; then drop+=("everyone"); persons=0
            elif [[ $u == \?* ]]; then unsure=1
            elif [[ $u == root || $u == toor ]] || in_list "$u" "${AUTHORIZED_ADMINS[@]}" || is_self "$u"; then keep+=("$u")
            elif user_exists "$u"; then drop+=("$u"); fi   # a name without an account is nobody
          done < <(sudo_people "$i")
        done
        if (( ${#drop[@]} && ! unsure && persons && ! ${#keep[@]} )); then
          fix "$f: comment out the rule for non-administrator ${drop[*]}: $line" sudoers_comment "$f" "$line"
          continue
        fi
      else list=""; drop=(); unsure=0; all=0; fi
      # A shell-escape command given to everyone or to a non-admin group (Linux lib/common.sh helpers).
      if esc=$(sudo_rule_escape "$l"); then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that gives $esc (it has a shell escape) to $who: $line" sudoers_comment "$f" "$line"
        else report "$f: $esc (shell escape) for $who: $line"; fi
        continue
      fi
      # Every command for everyone, or for a group, list or alias with people in it who are not administrators: the
      # administrators in it keep the rule. SUDO_GROUPS_KEEP names groups the README gives sudo rights to.
      if (( ${#drop[@]} && ! unsure && all )) && { [[ $f == "$SUDOERS" ]] || ! is_pkg_file "$f"; }; then
        if in_list everyone "${drop[@]}" && (( ! wheel_rule )); then keep=("%$ADMIN_GROUP"); fi
        if (( ${#keep[@]} )); then
          nl="$(printf '%s, ' "${keep[@]}")"; nl="${nl%, }${l#"$list"}"
          fix "$f: only ${keep[*]} instead of $list may run everything as root (not authorized: ${drop[*]}; SUDO_GROUPS_KEEP keeps a group): $line" sudoers_edit "$f" "$line" "# disabled by cp scripts: $line"$'\n'"$nl" || continue
          line=$nl; l=$nl; who=${l%%[[:space:]]*}
        else
          fix "$f: comment out the rule that makes $list administrator (not authorized: ${drop[*]}; SUDO_GROUPS_KEEP keeps a group): $line" sudoers_comment "$f" "$line"
          continue
        fi
      fi
      if ev=$(sudo_env_keep_risky "$line"); then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out the rule that passes $ev to commands run as root: $line" sudoers_comment "$f" "$line"
        else report "$f: passes $ev to commands run as root: $line"; fi
        continue
      fi
      if mp=$(sudo_mailer_unknown "$line"); then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: take mailerpath=$mp out of its Defaults line (a program no package installed; sudo runs its mailer as root): $line" sudoers_drop_default "$f" "$line" "$(sudo_mailer_ere "$mp")" || continue
        else report "$f: sudo mails through $mp, which no package installed: $line"; fi
        # the line's other options are looked at too, in the line as it is now
        line=$(sudo_drop_default_stream <(printf '%s\n' "$line") "$(sudo_mailer_ere "$mp")"); [[ $line == '#'* ]] && continue
      fi
      if wd=$(sudo_weak_default "$line") && [[ -n $wd ]]; then
        if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: take $wd out of: $line" sudoers_drop_default "$f" "$line" || continue
        else report "$f: weakened default: $line"; fi
        line=$(sudo_drop_default_stream <(printf '%s\n' "$line")); [[ $line == '#'* ]] && continue
      fi
      # The directories sudo searches for the commands it runs as root: one others can write to lets them plant "ls" there.
      if [[ $l == Defaults*secure_path* ]]; then
        sp=$(sed -nE 's/.*secure_path[[:space:]]*\+?=[[:space:]]*("([^"]*)"|([^",[:space:]]*)).*/\2\3/p' <<<"$line"); bad=$(sudo_path_bad "$sp")
        if [[ -n $bad && ${SUDOERS_FIX,,} == no ]]; then report "$f: secure_path searches directories others can write to: $bad"
        elif [[ -n $bad ]]; then
          good=$(tr ':' '\n' <<<"$sp" | while read -r d; do [[ -n $d && " $bad " != *" $d "* ]] && echo "$d"; done | paste -sd: -)
          nl=${line/"$sp"/"${good:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"}
          fix "$f: secure_path without the directories others can write to ($bad)" sudoers_edit "$f" "$line" "$nl" || continue
          line=$nl
        fi
      fi
      l=${line#"${line%%[![:space:]]*}"}
      tag='(NOPASSWD|!authenticate|(^|[[:space:]:=,)])SETENV[[:space:]]*:)'
      if [[ $l =~ $tag ]]; then
        if [[ ${SUDOERS_FIX,,} != no ]]; then
          nl=$(sudo_strip_line "$line"); own=$(sudo_own_line "$l")
          if [[ -n $own ]]; then
            end_warn "$f: '$own' stays: the password of $SELF_USER is locked, so sudo works for you only without one. Set a password (passwd $SELF_USER) and run 10-users.sh again"
            [[ $own == "$l" ]] && continue
            if [[ $who == "$SELF_USER" ]]; then nl=$own; else nl+=$'\n'$own; fi
          fi
          fix "$f: require a password and a clean environment again (remove NOPASSWD/SETENV/!authenticate): $line" sudoers_edit "$f" "$line" "$nl" || continue
          (( rule )) || continue
          nl=${nl%%$'\n'*}; l=${nl#"${nl%%[![:space:]]*}"}; line=$nl
        else report "$f: no-password rule: $line"; continue; fi
      fi
      case $l in
        Defaults*env_keep*LD_*|Defaults*env_keep*PYTHONPATH*|Defaults*env_keep*PERL5LIB*|Defaults*'!env_reset'*|Defaults*setenv*)
          if [[ ${SUDOERS_FIX,,} != no ]]; then fix "$f: comment out '$line' (passes loader/interpreter variables to root)" sudoers_comment "$f" "$line"
          else report "$f: weakened default: $line"; fi ;;
        *'!requiretty'*) report "$f: weakened default: $line" ;;
        Defaults*|root[[:space:]]*|"%$ADMIN_GROUP"[[:space:]]*|@include*|'#include'*) ;;
        %*) report "$f: rule for a group other than $ADMIN_GROUP (who is in it?): $line" ;;
        *) report "$f: extra rule (who is this for?): $line" ;;
      esac
    done
  done
  # An include line that reads rules from outside sudoers.d: its rules were judged above, the line itself goes too (visudo -c
  # and your own full rights checked afterwards). SUDOERS_INCLUDE_FIX=no only reports it.
  left=""; for x in "${SF[@]}"; do [[ $x == "$SUDOERS" || $x == /usr/local/etc/sudoers.d/* || ! -f $x ]] && continue
    sudoers_lines "$x" | grep -qvE '^[[:space:]]*(Defaults|[@#]include)' && left+=" $x"; done
  for f in "${SF[@]}"; do
    is_protected_path "$f" && continue
    [[ $f != "$SUDOERS" ]] && is_pkg_file "$f" && continue
    while IFS= read -r line; do
      if [[ ${SUDOERS_FIX,,} == no || ${SUDOERS_INCLUDE_FIX,,} == no ]]; then report "$f: sudo reads rules from outside /usr/local/etc/sudoers.d: $line"; continue; fi
      fix "$f: comment out the include of rules from outside /usr/local/etc/sudoers.d: $line" sudoers_include_off "$f" "$line" sudo_full &&
        is_apply && [[ -n $left ]] && end_warn "$f: rules in${left} are no longer read (include line '$line' commented out); a rule the README grants goes to /usr/local/etc/sudoers.d with visudo"
    done < <(sudo_includes_outside "$f" /usr/local/etc/sudoers.d)
  done
  info "edit sudoers only with: visudo   or   visudo -f /usr/local/etc/sudoers.d/<file>"
fi

# ---------- doas ----------
CP_CAT="DOAS"
section "doas ($DOAS_CONF)"
# doas_rule_fix file: drops nopass/keepenv from every permit rule and comments out rules whose identity is a user who
# is not an authorized administrator, or a group other than wheel. Result checked with doas -C before it is used.
# Your own account keeps a rule without a password question while its password is locked ("nopass" and "persist" exclude each other).
DOAS_SELF=""; self_no_password && DOAS_SELF=$SELF_USER
doas_edit_stream() { # file admins(space separated) -> stdout
  awk -v admins=" $2 " -v self="${DOAS_SELF:-}" -v addrule="${DOAS_ADMIN_RULE:-yes}" '
    function nopass(l) { sub(/ persist/, "", l); sub(/^permit/, "permit nopass", l); return l }
    /^[ \t]*(#|$)/ { print; next }
    $1 == "permit" {
      line = $0; sub(/[ \t]*#.*$/, "", line)
      n = split(line, w, /[ \t]+/); id = ""; out = ""
      skipenv = 0; np = 0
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
        if (w[i] == "nopass") np = 1
        if (w[i] == "nopass" || w[i] == "keepenv") continue
        if (id == "" && i > 1 && w[i] != "persist" && w[i] != "nolog" && w[i] !~ /^[{}]/) id = w[i]
        out = out (out == "" ? "" : " ") w[i]
      }
      if (id ~ /^:/) { if (id != ":wheel") { print "# disabled by cp scripts: " $0; dis++; next } }
      else if (id != "root" && index(admins, " " id " ") == 0) { print "# disabled by cp scripts: " $0; dis++; next }
      if (np && self != "" && id == self) out = nopass(out)
      # a rule left for wheel or an administrator, for every command as root
      if ((id == ":wheel" || index(admins, " " id " ")) && out !~ /[ \t]cmd[ \t]/ && (out !~ /[ \t]as[ \t]/ || out ~ /[ \t]as[ \t]+root([ \t]|$)/)) cov = 1
      print out
      if (np && self != "" && id == ":wheel") { i = index(out, " :wheel"); print nopass(substr(out, 1, i) self substr(out, i + 7)) }
      next
    }
    { print }
    # every rule that let an administrator in went: they would have no doas at all. wheel gets a rule that asks the password.
    END { if (dis && !cov && tolower(addrule) != "no") { print "# added by cp scripts: the administrators (wheel) keep doas, with their password"; print "permit :wheel" } }' "$1"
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
    [[ -n $DOAS_SELF ]] && grep -Eq '^[^#]*[[:space:]]nopass([[:space:]]|$)' <<<"$want" &&
      end_warn "$DOAS_CONF: a rule without a password question stays for $SELF_USER, whose password is locked. Set a password (passwd $SELF_USER) and run 10-users.sh again"
    if [[ $want == "$(cat "$DOAS_CONF")" ]]; then ok "doas.conf has no nopass/keepenv rule and no rule for a non-administrator"
    elif on DOAS_FIX; then
      diff <(cat "$DOAS_CONF") <(printf '%s\n' "$want") | sed 's/^/      /' | tee -a "$CP_LOG"
      fix "doas.conf: remove nopass/keepenv and comment out rules for non-administrators (doas -C checked)" doas_fix
    else report "doas.conf has nopass/keepenv or non-administrator rules (DOAS_FIX=no)"; fi
  else
    grep -nE '^[^#]*[[:space:]](nopass|keepenv)([[:space:]]|$)' "$DOAS_CONF" | while IFS= read -r l; do report "$DOAS_CONF: $l"; done
  fi
fi

# FreeBSD's sudoers comes with the line for wheel commented out: a member of wheel then has only su, which asks for root's password.
if (( USER_CHANGES_OK )) && [[ -x $SUDO || -x $DOAS ]]; then
  none=(); for a in "${AUTHORIZED_ADMINS[@]}"; do user_exists "$a" && ! admin_rule "$a" && none+=("$a"); done
  (( ${#none[@]} )) && end_warn "no rule of sudo or doas lets the administrator(s) ${none[*]} do everything: only su is left for them, with root's password. If the README has them use sudo: visudo, and take the # off '%wheel ALL=(ALL:ALL) ALL' (doas: 'permit persist :wheel' in $DOAS_CONF)"
fi

cp_done
