#!/usr/bin/env bash
# lib/common.sh - shared helpers. Sourced by every module; never run directly.
# Sourcing has no side effects. cp_init does the root check, logging and config load.

[[ -n "${CP_LIB_LOADED:-}" ]] && return 0
CP_LIB_LOADED=1
set -u

CP_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CP_TS="${CP_TS:-$(date +%Y%m%d-%H%M%S)}"
CP_STATE_DIR="${CP_STATE_DIR:-/root}"   # override only for testing the scripts themselves
CP_LOG="$CP_STATE_DIR/cp-log-$CP_TS.txt"
CP_BACKUP="$CP_STATE_DIR/cp-backup/$CP_TS"
CP_CONFIG="${CP_CONFIG:-$CP_ROOT/config.conf}"
CP_CAT="GENERAL"
MODE="audit"
CONFIG_LOADED=0
CONFIRM_ALL=0
N_WOULD=0; N_CHANGED=0; N_REPORT=0; N_ERR=0

if [[ -t 1 ]]; then
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_BLU=$'\e[34m'
  C_MAG=$'\e[35m'; C_CYN=$'\e[36m'; C_BLD=$'\e[1m'; C_RST=$'\e[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_MAG=""; C_CYN=""; C_BLD=""; C_RST=""
fi

# ---------- config defaults (config.conf overrides these) ----------
AUTHORIZED_ADMINS=(); AUTHORIZED_USERS=(); CURRENT_USER=""
REQUIRED_SERVICES=(); REQUIRED_PACKAGES=(); INSTALL_PACKAGES=()
DISABLE_SERVICES=(); REMOVE_PACKAGES=()
GROUPS_CREATE=(); GROUP_ADD=(); NEW_USERS=(); SET_PASSWORDS=(); FORCE_PW_CHANGE=()
MEDIA_KEEP_PATHS=(/srv /var/www)
SSH_KEYS_KEEP=(); SAMBA_GUEST_SHARES=(); UPGRADE_PACKAGES=()
UFW_ALLOW=()
FORENSICS_DONE="no"
PASS_MINLEN=12; PASS_MAX_DAYS=90; PASS_MIN_DAYS=2; PASS_REMEMBER=5; PASS_DIFOK=5; LOCKOUT_DENY=5
ENABLE_LOCKOUT="ask"
SYSCTL_EXTRA="yes"; ALLOW_IP_FORWARD="no"; SYSCTL_PER_INTERFACE="yes"; PASS_CLASSES="yes"
FTP_MODE=""; FTP_ROOT="/srv/ftp"; FTP_ANON_ROOT="/var/ftp"
APACHE_HARDEN="yes"; POSTFIX_MYNETWORKS=""; PURGE_GAMES_SECTION="yes"; DM_HARDEN="yes"; ADMIN_ONLY_GROUPS=(adm lpadmin)
CHROMIUM_PROFILE_HARDEN="yes"; CHROMIUM_CLOSE="yes"; SUDOERS_FIX="yes"; SUID_FIX="yes"; PERSIST_UNIT_FIX="yes"; CRED_FILES_FIX="yes"; PWQUALITY_INSTALL="yes"; WEAK_FIX="yes"; HOME_PERM_FIX="yes"; CUPS_BROWSING=""; PERSIST_FIX="yes"; SYSTEM_SHELL_FIX="yes"; SHADOW_COPY_FIX="yes"; UFW_PRUNE="yes"; FIREFOX_POLICY="yes"; NGINX_HARDEN="yes"; SCREEN_LOCK_FIX="yes"; WEB_BACKUP_FIX="yes"; SSH_KEYS_FIX="yes"; PII_FILES_FIX="yes"; SSH_EXTRA="yes"; SSH_ROOT_LOGIN="no"; PAM_PERMIT_FIX="yes"; HOOK_FIX="yes"; UMASK_FIX="yes"; MOZ_CFG_FIX="yes"; TROJAN_FIX="yes"; SAMBA_FIX="yes"; LIBREOFFICE_FIX="yes"; UPGRADE_MODE="targeted"
REMOVE_FILES=()
# Added after many configs were written: an older config.conf without them must still run (set -u).
MEDIA_AUTORUN_FIX="yes"; AUTOLOGIN_OTHERS_FIX="yes"; FIREFOX_PASSWORD_MANAGER="no"; SNMP_HARDEN="yes"; SNMP_WRITE="no"; SAMBA_SIGNING=""; CUPS_HARDEN="yes"; CUPS_WEB_INTERFACE=""; CUPS_BACKEND_FIX="yes"

# ---------- logging ----------
_log() { # status color message...
  local status=$1 color=$2; shift 2
  local line="[$CP_CAT] [$status] $*"
  printf '%s%s%s\n' "$color" "$line" "$C_RST"
  [[ -w "$CP_LOG" ]] && printf '%s %s\n' "$(date +%T)" "$line" >>"$CP_LOG"
  return 0
}
ok()      { _log "OK" "$C_GRN" "$@"; }
info()    { _log "INFO" "$C_BLU" "$@"; }
would()   { N_WOULD=$((N_WOULD+1)); _log "WOULD CHANGE" "$C_YEL" "$@"; }
changed() { N_CHANGED=$((N_CHANGED+1)); _log "CHANGED" "$C_CYN" "$@"; }
report()  { N_REPORT=$((N_REPORT+1)); _log "REPORT - human decision" "$C_MAG" "$@"; }
skip()    { _log "SKIPPED" "$C_YEL" "$@"; }
err()     { N_ERR=$((N_ERR+1)); _log "ERROR" "$C_RED" "$@"; }
section() { printf '\n%s== %s ==%s\n' "$C_BLD" "$*" "$C_RST"; [[ -w "$CP_LOG" ]] && printf '\n== %s ==\n' "$*" >>"$CP_LOG"; return 0; }

is_apply() { [[ $MODE == apply ]]; }

# fix "description" command args...
# Audit: logs what would change. Apply: runs the command and logs the result.
fix() {
  local desc=$1; shift
  if ! is_apply; then would "$desc"; return 0; fi
  if "$@" >>"$CP_LOG" 2>&1; then changed "$desc"; return 0; fi
  err "FAILED: $desc (details in $CP_LOG)"; return 1
}

# Prompts talk to /dev/tty, not stdin: many checks run inside "while read ...; done < <(command)" loops,
# where stdin is the command's output. (Found on the Debian run: every prompt in such a loop was skipped.)
have_tty() { { : </dev/tty; } 2>/dev/null; }

confirm() { # yes / no / all-in-this-module
  (( CONFIRM_ALL )) && return 0
  # CP_ASSUME_YES=1 answers yes to these prompts for unattended runs. It does not cover confirm_strict.
  if [[ ${CP_ASSUME_YES:-0} == 1 ]]; then info "assumed yes (CP_ASSUME_YES): $1"; return 0; fi
  have_tty || { skip "needs a yes/no answer but there is no terminal: $1"; return 1; }
  local a
  printf '%s?? %s [y/N/a = yes to all in this module] %s' "$C_YEL" "$1" "$C_RST" >/dev/tty
  read -r a </dev/tty
  case $a in
    a|A) CONFIRM_ALL=1; return 0 ;;
    y|Y|yes|YES) return 0 ;;
    *) skip "declined: $1"; return 1 ;;
  esac
}

confirm_strict() { # must type the word; never covered by "all"
  have_tty || { skip "needs confirmation but there is no terminal: $1"; return 1; }
  local a
  printf '%s?? %s  Type YES to continue: %s' "$C_RED" "$1" "$C_RST" >/dev/tty
  read -r a </dev/tty
  [[ $a == YES ]] || { skip "declined: $1"; return 1; }
}

# ---------- startup ----------
cp_usage() {
  cat <<EOF
Usage: sudo $0 [--audit | --apply] [--config FILE]
  --audit   report what would change, change nothing (default)
  --apply   make the changes
  --config  path to config.conf (default: $CP_ROOT/config.conf)
EOF
}

detect_os() {
  OS_ID="unknown"; OS_VER="unknown"; OS_NAME="unknown"
  if [[ -r /etc/os-release ]]; then
    OS_ID=$(. /etc/os-release; echo "${ID:-unknown}")
    OS_VER=$(. /etc/os-release; echo "${VERSION_ID:-unknown}")
    OS_NAME=$(. /etc/os-release; echo "${PRETTY_NAME:-unknown}")
  fi
  IS_MINT=0; [[ $OS_ID == linuxmint ]] && IS_MINT=1
  case "$OS_ID:$OS_VER" in
    ubuntu:22.04|ubuntu:24.04|linuxmint:21*|linuxmint:22*|debian:12*) OS_SUPPORTED=1 ;;
    *) OS_SUPPORTED=0 ;;
  esac
}

valid_name() { [[ $1 =~ ^[a-z_][a-z0-9_.-]*\$?$ ]]; }

# An account the README asks for (NEW_USERS) is authorized even when the lists were not given it as well: otherwise
# the account was never created and its password never set (a practice config missed it). Called by load_config.
authorize_new_users() {
  local e u
  for e in "${NEW_USERS[@]}"; do
    u=${e%%:*}; [[ -n $u ]] || continue
    if [[ ${e#*:} == admin ]]; then in_list "$u" "${AUTHORIZED_ADMINS[@]}" || AUTHORIZED_ADMINS+=("$u")
    elif ! in_list "$u" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; then AUTHORIZED_USERS+=("$u"); fi
  done
}

# edit_file_with FILE FUNCTION ARGS...: FUNCTION prints the new content of FILE; written in place (backed up first).
edit_file_with() {
  local f=$1 t rc; shift; t=$(mktemp) || return 1
  "$@" >"$t" || { rm -f "$t"; return 1; }
  backup_file "$f"; cat "$t" >"$f"; rc=$?; rm -f "$t"; return $rc
}
# snmpd.conf: read-write access lines (rwcommunity, rwcommunity6, rwuser) as read-only ones, the rest unchanged.
snmp_rw_to_ro_stream() { sed -E 's/^([[:space:]]*)rw(community6?|user)([[:space:]])/\1ro\2\3/' "$1"; }
# snmpd.conf lines that make snmpd run a program (extend, extendfix, exec, sh, pass, pass_persist): "lineno<TAB>path".
snmp_prog_lines() {
  awk '/^[[:space:]]*#/ {next}
       $1 ~ /^(extend|extendfix|exec|sh|pass|pass_persist)$/ { for (i = 2; i <= NF; i++) if ($i ~ /^\//) { print NR "\t" $i; break } }' "$1"
}
# FILE LINENO... -> FILE with those lines commented out.
lines_comment_stream() {
  local f=$1; shift
  awk -v L=" $* " 'index(L, " " NR " ") { print "# disabled by cp scripts: " $0; next } { print }' "$f"
}

# CUPS files ("Key value" lines, keys case-insensitive; cupsd.conf, cups-files.conf, cups-browsed.conf).
# cups_kv_get FILE KEY -> the last active value ("" when unset).
cups_kv_get() { awk -v k="$2" 'tolower($1)==tolower(k) && $1 !~ /^#/ {$1=""; sub(/^[ \t]+/, ""); v=$0} END{print v}' "$1" 2>/dev/null; }
# cups_kv_stream FILE KEY VALUE -> FILE with every active KEY line set to "KEY VALUE" (appended when there is none).
cups_kv_stream() {
  awk -v k="$2" -v v="$3" 'tolower($1)==tolower(k) && $1 !~ /^#/ { if (!done) print k " " v; done=1; next } { print }
                          END { if (!done) print k " " v }' "$1"
}
# cups_backend_stock FILE: true when a CUPS backend came with the system. Debian ships backends in backend-available/ and
# its install script hard-links them into backend/ (dpkg does not list them there), so a same-named file with the same
# content there counts too. (A test round found every stock backend reported as "from no package" before this.)
cups_backend_stock() {
  local b=$1 a
  # Any file there, not only the same name: Debian's script also links dnssd in as "mdns".
  for a in "$(dirname "$(dirname "$b")")"/backend-available/*; do
    [[ -f $a ]] && { [[ $b -ef $a ]] || cmp -s "$b" "$a"; } && return 0
  done
  is_pkg_file "$b"
}
# cups_want KEY VALUE -> the value the hardening wants ("" = already fine). Keys: ServerTokens, LogLevel,
# DefaultEncryption, FileDevice, SystemGroup, BrowseRemoteProtocols.
cups_want() {
  local k=${1,,} v=${2,,}
  case $k in
    servertokens) [[ $v =~ ^(productonly|major|none)$ ]] || echo ProductOnly ;;
    loglevel) [[ -z $v || $v =~ ^(none|emerg|alert|crit|error)$ ]] && echo warn ;;
    defaultencryption) [[ $v == never ]] && echo IfRequested ;;
    filedevice) [[ $v =~ ^(yes|on|true)$ ]] && echo No ;;
    systemgroup) local g out=""; for g in $2; do [[ $g =~ ^(lpadmin|root|sys|wheel)$ ]] && out+="$g "; done
                 out=${out% }; [[ -z $out ]] && out=lpadmin; [[ $out != "$2" ]] && echo "$out" ;;
    browseremoteprotocols) [[ $v == *cups* ]] && { local r=${v//cups/}; r=$(echo $r); echo "${r:-dnssd}"; } ;;
  esac
  return 0
}

load_config() {
  if [[ ! -f "$CP_CONFIG" ]]; then
    if is_apply; then err "no config file at $CP_CONFIG - copy config.conf.example to config.conf and fill it in from the README"; exit 1; fi
    report "no config file at $CP_CONFIG - audit continues, but nothing README-dependent can be judged"
    return 0
  fi
  # The config is sourced as root, so refuse one that another user could have written.
  local owner mode
  owner=$(stat -c %U "$CP_CONFIG"); mode=$(stat -c %a "$CP_CONFIG")
  if [[ $owner != root && $owner != "${SUDO_USER:-root}" ]]; then
    err "$CP_CONFIG is owned by '$owner' with mode $mode - it must belong to you or root"; exit 1
  fi
  # Yours but group/world-writable: an image with a planted umask 000 makes every file you save 666. Tightened
  # (chmod go-w) instead of refusing, which stopped every module on a practice image.
  if (( 8#$mode & 8#022 )); then
    chmod go-w "$CP_CONFIG" && echo "[CONFIG] $CP_CONFIG was mode $mode (writable by others - is the umask planted?); now $(stat -c %a "$CP_CONFIG")" >&2
  fi
  if ! bash -n "$CP_CONFIG" 2>>"$CP_LOG"; then err "$CP_CONFIG has a bash syntax error"; exit 1; fi
  # shellcheck disable=SC1090
  . "$CP_CONFIG"
  CONFIG_LOADED=1
  local n
  authorize_new_users
  for n in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do
    valid_name "$n" || { err "config: '$n' is not a valid user name (lower case, no spaces, no '(you)')"; exit 1; }
  done
  # A package both to install (or keep) and to remove is a contradiction only the README can settle: picking either
  # side can cost a penalty. Stop before anything changes and name it.
  local p r bad=0
  for p in "${INSTALL_PACKAGES[@]}" "${REQUIRED_PACKAGES[@]}"; do
    for r in "${REMOVE_PACKAGES[@]}"; do
      [[ $p == "$r" ]] && { err "config: $p is listed to install and remove; fix config.conf (INSTALL_PACKAGES/REQUIRED_PACKAGES vs REMOVE_PACKAGES)"; bad=1; }
    done
  done
  if (( bad )); then is_apply && exit 1; report "config.conf contradicts itself (above): --apply will stop until it is fixed"; fi
}

cp_init() { # category "$@"
  CP_CAT=$1; shift
  while (( $# )); do
    case $1 in
      --audit) MODE=audit ;;
      --apply) MODE=apply ;;
      --config) CP_CONFIG=${2:?--config needs a file}; shift ;;
      -h|--help) cp_usage; exit 0 ;;
      *) echo "Unknown option: $1"; cp_usage; exit 2 ;;
    esac
    shift
  done
  if (( EUID != 0 )); then echo "Run as root:  sudo $0 --$MODE"; exit 1; fi
  is_apply && mkdir -p "$CP_STATE_DIR/cp-backup"   # an audit leaves nothing but its log
  touch "$CP_LOG"; chmod 600 "$CP_LOG"
  detect_os
  INVOKER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
  UID_MIN=$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs 2>/dev/null); UID_MIN=${UID_MIN:-1000}
  section "$(basename "$0")  mode=$MODE  os=$OS_NAME  log=$CP_LOG"
  load_config
  SELF_USER="${CURRENT_USER:-$INVOKER}"
  (( OS_SUPPORTED )) || report "this OS ($OS_NAME) is not one the scripts were written for (Ubuntu 22.04/24.04, Mint 21/22, Debian 12)"
  if is_apply; then
    printf '%s%s%s\n' "$C_RED$C_BLD" "APPLY MODE. Keep a second root shell open (sudo -i in another terminal) until you have tested login and sudo." "$C_RST"
  fi
}

cp_done() {
  section "summary for $(basename "$0"): would-change=$N_WOULD changed=$N_CHANGED reports=$N_REPORT errors=$N_ERR"
  is_apply && [[ -d $CP_BACKUP ]] && info "backups of edited files: $CP_BACKUP"
  return 0
}

forensics_gate() { # destructive steps wait until the forensics questions are answered
  is_apply || return 0
  [[ ${FORENSICS_DONE,,} == yes ]] && return 0
  skip "$1 - set FORENSICS_DONE=\"yes\" in config.conf once every forensics question is answered"
  return 1
}

# ---------- lists and protection ----------
in_list() { local x=$1 e; shift; for e in "$@"; do [[ $e == "$x" ]] && return 0; done; return 1; }

have_userlists() { (( ${#AUTHORIZED_ADMINS[@]} + ${#AUTHORIZED_USERS[@]} > 0 )); }
is_authorized()  { in_list "$1" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; }
is_self()        { [[ $1 == "$INVOKER" || $1 == "$SELF_USER" ]]; }

human_users() { awk -F: -v min="$UID_MIN" '$3>=min && $3<60000 {print $1}' /etc/passwd; }

# Anything belonging to the CyberPatriot scoring engine, or to Bluefire's (the practice images' engine:
# /opt/bluefire, bluefire-engine.service), is never touched.
is_protected_path() {
  case "${1,,}" in */cyberpatriot*|*/ccs*|*ccsclient*|*scoring*report*|*uniqueid*|*bluefire*) return 0 ;; esac
  return 1
}

svc_key() { # normalise a service name for comparison only
  local s=${1,,}; s=${s%.service}
  case $s in
    sshd|ssh|openssh|openssh-server) echo ssh ;;
    ftp|vsftp|vsftpd) echo vsftpd ;;
    apache|apache2|httpd) echo apache2 ;;
    mysql|mysqld|mariadb|mariadbd) echo mysql ;;
    samba|smb|smbd) echo smbd ;;
    bind|bind9|named) echo named ;;
    x2go|x2goserver) echo x2goserver ;;
    cups|cupsd) echo cups ;;
    *) echo "$s" ;;
  esac
}

# App settings files the README names (APP_CONF_FILES, 110-apps-desktop.sh on Linux and FreeBSD).
# app_conf_fix_stream FILE: key = value / key: value lines with debug on -> off, insecure cookies -> secure/HttpOnly,
# admin allow-lists open to everyone -> 127.0.0.1. listen/bind/port keys are never touched (READMEs protect them).
app_conf_fix_stream() {
  awk '
    function val(l,   v) { v = l; sub(/^[^=:]*[=:][ \t]*/, "", v); return v }
    function setv(l, nv,   p) { p = l; match(p, /^[^=:]*[=:][ \t]*/); return substr(p, 1, RLENGTH) nv }
    /^[ \t]*[#;]/ || !/[=:]/ { print; next }
    {
      k = $0; sub(/[ \t]*[=:].*/, "", k); gsub(/^[ \t]+/, "", k); lk = tolower(k); v = val($0); lv = tolower(v)
      q = ""; if (v ~ /^".*"$/) q = "\""; else if (v ~ /^'"'"'.*'"'"'$/) q = "'"'"'"
      bare = lv; gsub(/["'"'"' \t]/, "", bare)
      if (lk ~ /^(listen|bind|port|host|server_port|http_port)/) { print; next }
      if ((lk ~ /(^|[_.-])debug([_.-]mode)?$/ || lk == "debug" || lk ~ /^(app|flask|django)[_.-]debug$/) && bare ~ /^(true|yes|on|1)$/) { print setv($0, q "false" q); next }
      if (lk ~ /cookie[_.-]?(secure|httponly)$|^secure[_.-]cookies?$|^(session|csrf)[_.-]cookie[_.-]secure$/ && bare ~ /^(false|no|off|0)$/) { print setv($0, q "true" q); next }
      if (lk ~ /^admin[_.-]?(allow|allowed|hosts?|from|ips?|networks?|access)$|^allowed[_.-]admin/ && bare ~ /^(0\.0\.0\.0(\/0)?|\*|any|all|::\/0|0\.0\.0\.0\/0,::\/0)$/) { print setv($0, q "127.0.0.1" q); next }
      print
    }' "$1"
}
app_conf_apply() { # file: rewrite with app_conf_fix_stream, then no access for others and no group write
  local t; t=$(mktemp) || return 1
  app_conf_fix_stream "$1" >"$t" && { cmp -s "$t" "$1" || cat "$t" >"$1"; }
  rm -f "$t"; chmod g-w,o-rwx "$1"
}

# sudoers (10-users.sh). sudo_rule_escape LINE: prints the first command in a rule that has a shell escape (an
# editor, pager, interpreter, shell, find/awk/tar ... "sudo less" gives a root shell with !sh) and that the rule
# gives to every user (ALL) or to a group other than the admin groups. Nothing for Defaults/aliases/admin groups.
SUDO_ESCAPE_BINS='less|more|most|pg|man|vi|vim|vim\.basic|vim\.tiny|view|rvim|nvim|nano|pico|ed|emacs|joe|mcedit|ex|find|awk|gawk|mawk|nawk|sed|perl|python[0-9.]*|ruby|lua[0-9.]*|php[0-9.]*|node|tclsh[0-9.]*|wish|bash|sh|dash|zsh|ksh|csh|tcsh|fish|env|tar|zip|rsync|scp|ssh|ftp|socat|nc|ncat|nmap|gdb|strace|script|expect|git|make|tee|cp|mv|dd|chmod|chown|crontab|systemctl|journalctl|apt|apt-get|dpkg|pip[0-9.]*|docker|mount|xargs|time|timeout|nice|ionice|taskset|watch|flock|setarch|busybox|openssl|wget|curl|mysql|psql|sqlite3|tmux|screen'
sudo_rule_escape() {
  local l=$1 who cmds c
  who=${l%%[[:space:]]*}
  case $who in Defaults*|*_Alias|root|%sudo|%admin|%wheel|'#'*|@*) return 1 ;; esac
  [[ $who == ALL || $who == %* ]] || return 1
  [[ $l == *=* ]] || return 1
  cmds=${l#*=}; [[ $cmds =~ ^[[:space:]]*\( ]] && cmds=${cmds#*)}     # drop the (runas) part
  cmds=$(sed -E 's/(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|LOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW):[[:space:]]*//g' <<<"$cmds")
  while IFS= read -r c; do
    c=${c#"${c%%[![:space:]]*}"}; c=${c%%[[:space:]]*}
    [[ $c == /* ]] || continue
    [[ $(basename "$c") =~ ^($SUDO_ESCAPE_BINS)$ ]] && { echo "$c"; return 0; }
  done < <(tr ',' '\n' <<<"$cmds")
  return 1
}
# sudo_weak_default LINE: the weakened option in a Defaults line (a negative timestamp_timeout keeps the password
# for ever; visiblepw shows it), or nothing.
sudo_weak_default() {
  [[ $1 =~ ^[[:space:]]*Defaults ]] || return 1
  grep -oE 'timestamp_timeout[[:space:]]*=[[:space:]]*-[0-9]+|(^|[[:space:],])visiblepw' <<<"$1" | head -1 | sed -E 's/^[[:space:],]+//'
}
# sudo_drop_default_stream FILE: the file with those options taken out of every active Defaults line (a Defaults
# line left with nothing is commented out).
sudo_drop_default_stream() {
  awk '
    /^[ \t]*Defaults/ {
      l = $0
      gsub(/,[ \t]*timestamp_timeout[ \t]*=[ \t]*-[0-9]+/, "", l); gsub(/timestamp_timeout[ \t]*=[ \t]*-[0-9]+[ \t]*,?[ \t]*/, "", l)
      gsub(/,[ \t]*visiblepw/, "", l); gsub(/[ \t]visiblepw[ \t]*,?[ \t]*/, " ", l)
      if (l != $0) {
        t = l; sub(/^[ \t]*Defaults[^ \t]*[ \t]*/, "", t)
        if (t ~ /^[ \t]*$/) { print "# disabled by cp scripts: " $0; next }
        sub(/[ \t]+$/, "", l); print l; next
      }
    }
    { print }' "$1"
}

# pth_runs_code FILE: true when a Python .pth file has an "import" line that runs a program or code (every python
# start executes those lines; stock .pth files only add paths or import a package's own hook).
pth_runs_code() { grep -Eq '^[[:space:]]*import[[:space:]].*(os\.system|subprocess|popen|exec[[:space:]]*\(|eval[[:space:]]*\(|spawn|urllib|socket)' "$1" 2>/dev/null; }

# Redis (110-apps-desktop.sh on Linux and FreeBSD). redis_conf_get FILE KEY: the last active value (quotes removed).
redis_conf_get() { awk -v k="$2" '$0 !~ /^[ \t]*#/ && tolower($1) == k { $1 = ""; sub(/^[ \t]+/, ""); v = $0 } END { gsub(/^"|"$/, "", v); print v }' "$1" 2>/dev/null; }
# redis_conf_set_stream FILE KEY VALUE: the first active KEY line becomes "KEY VALUE", later ones are dropped; the
# line is appended when there is none.
redis_conf_set_stream() {
  awk -v k="$2" -v v="$3" '
    $0 !~ /^[ \t]*#/ && tolower($1) == k { if (!done) print k " " v; done = 1; next } { print }
    END { if (!done) print k " " v }' "$1"
}
# redis_todo FILE MINLEN: "key<TAB>value<TAB>why" for each setting the README rules want changed (bind on the
# loopback, protected-mode yes, a password of MINLEN or more, no DEBUG/MODULE commands). requirepass is left to the
# caller ("" value = generate one).
redis_todo() {
  local f=$1 min=$2 v
  v=$(redis_conf_get "$f" bind)
  if [[ -z $v ]] || grep -Eqv '^(127\.0\.0\.1|-?::1|localhost)$' < <(tr ' ' '\n' <<<"$v" | grep -v '^$'); then
    printf 'bind\t127.0.0.1 -::1\tlistens beyond this machine (bind %s)\n' "${v:-unset}"
  fi
  [[ $(redis_conf_get "$f" protected-mode) == no ]] && printf 'protected-mode\tyes\tprotected mode is off\n'
  v=$(redis_conf_get "$f" requirepass); (( ${#v} < min )) && printf 'requirepass\t\tpassword %s\n' "$([[ -z $v ]] && echo unset || echo "shorter than $min")"
  for k in enable-debug-command enable-module-command; do
    v=$(redis_conf_get "$f" "$k"); [[ -n $v && $v != no ]] && printf '%s\tno\t%s is %s\n' "$k" "$k" "$v"
  done
  return 0
}

# sshd_may_use_port PORT: true when sshd's effective config listens on PORT, or when that cannot be read (keep the rule).
sshd_may_use_port() {
  local p; p=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}')
  [[ -z $p ]] && return 0
  grep -qx -- "$1" <<<"$p"
}

is_protected_service() {
  local k e; k=$(svc_key "$1")
  case $k in *ccs*|*cyberpatriot*|*scoring*|*bluefire*) return 0 ;; esac
  for e in "${REQUIRED_SERVICES[@]}"; do [[ $(svc_key "$e") == "$k" ]] && return 0; done
  return 1
}

svc_packages() { # packages that provide a required service
  case $(svc_key "$1") in
    ssh) echo "openssh-server openssh-sftp-server openssh-client" ;;
    vsftpd) echo "vsftpd" ;;
    apache2) echo "apache2 apache2-bin apache2-data apache2-utils" ;;
    nginx) echo "nginx nginx-*" ;;
    mysql) echo "mysql-server* mariadb-server* mysql-common mariadb-common" ;;
    smbd) echo "samba samba-*" ;;
    named) echo "bind9 bind9-*" ;;
    x2goserver) echo "x2goserver x2goserver-*" ;;
    *) svc_key "$1" ;;
  esac
}

is_protected_pkg() {
  local p=$1 e pat
  case ${p,,} in sudo|*ccs*|*cyberpatriot*|*bluefire*) return 0 ;; esac
  for e in "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do
    # shellcheck disable=SC2053
    [[ $p == $e || $p == "$e":* ]] && return 0
  done
  for e in "${REQUIRED_SERVICES[@]}"; do
    for pat in $(svc_packages "$e"); do
      # shellcheck disable=SC2053
      [[ $p == $pat ]] && return 0
    done
  done
  return 1
}

# Package ownership. "dpkg -S" per file is slow, so the list of every packaged file is loaded once.
# On merged-/usr systems dpkg may record /lib/x or /usr/lib/x for the same file, so each spelling is tried.
declare -A _DPKG_FILES=()
_DPKG_LOADED=0
_path_spellings() { # path -> SPELLINGS array
  local p=$1 r
  r=$(readlink -f "$p" 2>/dev/null)
  SPELLINGS=("$p")
  [[ -n $r && $r != "$p" ]] && SPELLINGS+=("$r")
  case $p in /usr/*) SPELLINGS+=("${p#/usr}") ;; *) SPELLINGS+=("/usr$p") ;; esac
}
is_pkg_file() { # call directly, not inside $(...), so the cache is kept
  local l c
  if (( ! _DPKG_LOADED )); then
    # Read from a real file: bash reads a pipe one byte at a time, which is several times slower.
    local t; t=$(mktemp)
    cat /var/lib/dpkg/info/*.list >"$t" 2>/dev/null
    while IFS= read -r l; do _DPKG_FILES[$l]=1; done <"$t"
    rm -f "$t"
    _DPKG_LOADED=1
  fi
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do [[ -n ${_DPKG_FILES[$c]:-} ]] && return 0; done
  return 1
}
# A package can also write a config file through ucf when it is installed (Ubuntu's /etc/rsyslog.d/50-default.conf).
# Such a file is in no package's file list, but it is stock. The hash is the package's own version.
is_ucf_file() { [[ -f /var/lib/ucf/hashfile ]] && awk -v f="$1" '$2==f {ok=1} END {exit !ok}' /var/lib/ucf/hashfile; }
ucf_unchanged() { [[ $(md5sum "$1" 2>/dev/null | cut -d' ' -f1) == "$(awk -v f="$1" '$2==f {print $1; exit}' /var/lib/ucf/hashfile 2>/dev/null)" ]]; }
pkg_owner() { # prints the owning package name (slow; use is_pkg_file for yes/no)
  local c out
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do
    out=$(dpkg -S "$c" 2>/dev/null | head -1 | cut -d: -f1)
    [[ -n $out ]] && { echo "$out"; return 0; }
  done
  return 1
}

pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'ok installed'; }

# Names of installed packages matching dpkg glob patterns.
pkgs_matching() {
  dpkg-query -W -f='${Package}\t${Status}\n' "$@" 2>/dev/null | awk -F'\t' '$2 ~ /ok installed/ {print $1}' | sort -u
}

# Every apt-get the scripts run waits up to 5 minutes for the dpkg lock: packagekitd / unattended-upgrades take it
# for a moment between two purges, and apt-get failed at once ("Could not get lock ... held by packagekitd").
apt-get() { DEBIAN_FRONTEND=${DEBIAN_FRONTEND:-noninteractive} command apt-get -o DPkg::Lock::Timeout=300 "$@"; }

# apt_would_remove <apt-get args...> : packages a command would remove (simulation only)
apt_would_remove() { apt-get -s "$@" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}' | sort -u; }

# Returns 1 and reports if the simulated command would remove a protected package.
apt_safe() {
  local p bad=0
  # A simulation apt itself cannot solve ("generated breaks", held or broken packages) would fail for real too:
  # reported, not run (it was counted as a run error on a Mint image).
  if ! apt-get -s "$@" >/dev/null 2>&1; then
    report "apt cannot solve 'apt-get $*' right now (broken or held packages?) - try again after the updates, or by hand"
    return 1
  fi
  while read -r p; do
    [[ -z $p ]] && continue
    if is_protected_pkg "$p"; then err "refusing: 'apt-get $*' would also remove protected package $p"; bad=1; fi
  done < <(apt_would_remove "$@")
  return $bad
}

# ---------- Linux Mint package sources ----------
# The Mint training image ships with its official sources commented out ("Your APT configuration is corrupt").
# Only lines for the three official hosts in Mint's own sources file are re-enabled; nothing else is touched.
MINT_SRC=/etc/apt/sources.list.d/official-package-repositories.list
MINT_SRC_RE='^#[[:space:]]*deb[[:space:]]+https?://(packages\.linuxmint\.com|archive\.ubuntu\.com|security\.ubuntu\.com)[/[:space:]]'
mint_sources_repair() { backup_file "$MINT_SRC"; sed -E -i "\\,$MINT_SRC_RE, s,^#[[:space:]]*,," "$MINT_SRC"; }
fix_mint_sources() {
  (( IS_MINT )) && [[ -f $MINT_SRC ]] || return 0
  local n; n=$(grep -Ec "$MINT_SRC_RE" "$MINT_SRC")
  (( n > 0 )) || return 0
  grep -E "$MINT_SRC_RE" "$MINT_SRC" | sed 's/^/      /'
  fix "re-enable $n official package source line(s) that are commented out in $MINT_SRC [the keys repair this through Update Manager]" mint_sources_repair
}

# ---------- Debian package sources ----------
# The Debian 12 training image points apt at a frozen 2023 snapshot (snapshot.debian.org), so nothing can be
# updated. The standard bookworm sources from the Debian documentation are put in its place.
# Only acts when there is no official current source at all. UNTESTED for score.
DEB_SRC=/etc/apt/sources.list
debian_sources_repair() {
  local code; code=$(. /etc/os-release; echo "${VERSION_CODENAME:-bookworm}")
  backup_file "$DEB_SRC"
  sed -E -i 's,^([[:space:]]*deb(-src)?[[:space:]].*snapshot\.debian\.org.*)$,# disabled by cp scripts: \1,; s,^([[:space:]]*deb[[:space:]]+cdrom:.*)$,# disabled by cp scripts: \1,' "$DEB_SRC"
  cat >>"$DEB_SRC" <<EOF
deb http://deb.debian.org/debian $code main contrib non-free non-free-firmware
deb http://deb.debian.org/debian $code-updates main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security $code-security main contrib non-free non-free-firmware
EOF
}
debian_security_add() {
  local code; code=$(. /etc/os-release; echo "${VERSION_CODENAME:-bookworm}")
  backup_file "$DEB_SRC"
  echo "deb http://security.debian.org/debian-security $code-security main contrib non-free non-free-firmware" >>"$DEB_SRC"
}
fix_debian_sources() {
  [[ $OS_ID == debian && -f $DEB_SRC ]] || return 0
  # The security source alone can be missing while the main mirror is fine.
  if grep -rqsE '^[[:space:]]*deb[[:space:]].*deb\.debian\.org|^URIs:.*deb\.debian\.org' "$DEB_SRC" /etc/apt/sources.list.d/ &&
     ! grep -rqsE '^[[:space:]]*deb[[:space:]].*(security\.debian\.org|debian-security)|^URIs:.*(security\.debian\.org|debian-security)' "$DEB_SRC" /etc/apt/sources.list.d/; then
    fix "add the Debian security source to $DEB_SRC (no security updates are configured)" debian_security_add
  fi
  grep -rqsE '^[[:space:]]*deb[[:space:]].*(deb\.debian\.org|security\.debian\.org)|^URIs:.*(deb\.debian\.org|security\.debian\.org)' "$DEB_SRC" /etc/apt/sources.list.d/ && return 0
  grep -E '^[[:space:]]*deb' "$DEB_SRC" | sed 's/^/      current: /'
  fix "replace the frozen/missing package sources in $DEB_SRC with the standard Debian main, updates and security sources [Debian documentation; untested for score]" debian_sources_repair
}
fix_os_sources() { fix_mint_sources; fix_debian_sources; }

# ---------- file editing ----------
backup_file() {
  local f=$1
  is_apply || return 0
  [[ $f == /* && -e $f ]] || return 0
  [[ -e "$CP_BACKUP$f" ]] && return 0
  mkdir -p "$CP_BACKUP$(dirname "$f")" && cp -a "$f" "$CP_BACKUP$f"
}

# safe_sed <file> <checker> <sed -E script>
# Edits a copy, runs "<checker> <copy>", and only then replaces the real file (after a backup).
safe_sed() {
  local f=$1 checker=$2 script=$3 tmp
  tmp=$(mktemp) || return 1
  if ! sed -E "$script" "$f" >"$tmp"; then rm -f "$tmp"; return 1; fi
  if ! $checker "$tmp"; then rm -f "$tmp"; echo "validation failed, $f left unchanged"; return 1; fi
  backup_file "$f" && cat "$tmp" >"$f"
  local rc=$?
  rm -f "$tmp"; return $rc
}

# "key value" files (login.defs)
kv_space_get() { awk -v k="$2" '$1==k {v=$2} END{print v}' "$1"; }
kv_space_set() { # file key value
  local f=$1 k=$2 v=$3
  backup_file "$f"
  if grep -Eq "^[[:space:]]*$k[[:space:]]" "$f"; then
    sed -E -i "s|^[[:space:]]*$k[[:space:]].*|$k\t$v|" "$f"
  elif grep -Eq "^#[[:space:]]*$k[[:space:]]" "$f"; then
    sed -E -i "0,/^#[[:space:]]*$k[[:space:]].*/s||$k\t$v|" "$f"
  else
    printf '%s\t%s\n' "$k" "$v" >>"$f"
  fi
}

# "key = value" files (sysctl.conf)
kv_eq_get() { # file key -> last active value
  awk -F= -v k="$2" '{key=$1; gsub(/[ \t]/,"",key)} key==k {v=$2; gsub(/[ \t]/,"",v)} END{print v}' "$1" 2>/dev/null
}
kv_eq_set() { # file key value
  local f=$1 k=$2 v=$3 re=${2//./\\.}
  backup_file "$f"
  if grep -Eq "^[[:space:]]*$re[[:space:]]*=" "$f"; then
    sed -E -i "s|^[[:space:]]*$re[[:space:]]*=.*|$k=$v|" "$f"
  elif grep -Eq "^#[[:space:]]*$re[[:space:]]*=" "$f"; then
    sed -E -i "0,/^#[[:space:]]*$re[[:space:]]*=.*/s||$k=$v|" "$f"
  else
    printf '%s=%s\n' "$k" "$v" >>"$f"
  fi
}

# sshd_config: print the file with "Key value" set once, outside any Match block.
ssh_set_in() { # file key value -> stdout
  awk -v k="$2" -v v="$3" '
    BEGIN { kl = tolower(k) }
    {
      line = $0; t = $0; sub(/^[ \t]+/, "", t)
      n = split(t, a, /[ \t=]+/); first = tolower(a[1])
    }
    first == "match" && !inmatch { if (!done) { print k " " v; done = 1 } inmatch = 1 }
    !inmatch && first == kl { if (!done) { print k " " v; done = 1 } next }
    !inmatch && !done && tolower(t) ~ ("^#[ \t]*" kl "[ \t]") { print k " " v; done = 1; next }
    { print line }
    END { if (!done) print k " " v }' "$1"
}

# cron_install <cron file> <new content file>
# User crontabs go through crontab(1): cron only rereads the spool when it is told to, so writing the file
# directly leaves the old job running (the Debian netcat backdoor kept respawning for this reason).
cron_install() {
  local f=$1 new=$2
  backup_file "$f"
  case $f in
    /var/spool/cron/crontabs/*) grep -vE '^# (DO NOT EDIT THIS FILE|\(.* installed on|\(Cron version)' "$new" | crontab -u "$(basename "$f")" - ;;
    *) cat "$new" >"$f" ;;
  esac
}

# ---------- PAM ----------
pam_sane() { # structural check of a pam.d file; there is no official PAM validator
  awk '
    /^[[:space:]]*(#|$)/ { next }
    $1 == "@include" { if (NF < 2) bad = 1; next }
    { t = $1; sub(/^-/, "", t); if (t !~ /^(auth|account|password|session)$/ || NF < 3) bad = 1 }
    END { exit bad }' "$1" && grep -qE 'pam_unix\.so|^[[:space:]]*@include[[:space:]]+common-|^[[:space:]]*(auth|account|password|session)[[:space:]]+include[[:space:]]+[[:alnum:]_-]+' "$1"
  # su, login... get pam_unix by an include: Debian "@include common-auth", FreeBSD/OpenPAM "auth include system"
}

# Smallest value of key=N across active lines naming the module ("" if no such line, 0 if a line lacks the key).
pam_opt_min() { # file module-regex key
  awk -v m="$2" -v k="$3" '
    /^[[:space:]]*#/ { next }
    $0 ~ m {
      v = 0
      for (i = 1; i <= NF; i++) if (index($i, k "=") == 1) v = substr($i, length(k) + 2) + 0
      if (!seen || v < min) min = v
      seen = 1
    }
    END { if (seen) print min }' "$1"
}

pam_opt_script() { # module-regex key value -> sed script that sets key=value on the module's lines
  printf '/^[^#]*%s/ { s/[[:space:]]+%s=[^[:space:]]+//g; s/[[:space:]]*$/ %s=%s/ }' "$1" "$2" "$2" "$3"
}

# ---------- passwords ----------
# pw_matches user password : 0 = matches the stored hash, 1 = does not, 2 = cannot tell
pw_matches() {
  local h
  h=$(getent shadow "$1" | cut -d: -f2)
  [[ -z $h || $h == [!\$]* ]] && return 1
  CP_PW="$2" CP_H="$h" python3 - 2>/dev/null <<'EOF'
import os, sys
try:
    import crypt
    r = crypt.crypt(os.environ["CP_PW"], os.environ["CP_H"])
except Exception:
    sys.exit(2)
if r is None:
    sys.exit(2)
sys.exit(0 if r == os.environ["CP_H"] else 1)
EOF
}
