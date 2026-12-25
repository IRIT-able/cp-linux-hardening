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
CP_WARN="$CP_STATE_DIR/cp-warn-$CP_TS.txt"   # end_warn lines: run-all.sh prints them at the end of the run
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
UFW_ALLOW=(); TINYPROXY_FIX="yes"; TINYPROXY_ALLOW=(); TINYPROXY_UPSTREAM_KEEP="no"; RSYSLOG_FIX="yes"; RSYSLOG_ALLOWED_SENDERS=""; XRDP_FIX="yes"; XRDP_GROUP=""; CHRONY_FIX="yes"; CHRONY_ALLOW=(); CHRONY_SERVERS=(); CHRONY_LOCAL_KEEP="no"; VSFTPD_USER_ROOTS=(); VSFTPD_HARDEN="yes"; VSFTPD_ANON_UPLOAD="no"; SYSTEM_SHELL_KEEP=(postgres git gitea gitlab git-daemon gitolite gitolite3 backuppc jenkins nagios icinga); DNSMASQ_SERVERS=(); DNSMASQ_TFTP_ROOT=""; DNSMASQ_FIX="yes"
FORENSICS_DONE="no"
PASS_MINLEN=12; PASS_MAX_DAYS=90; PASS_MIN_DAYS=2; PASS_REMEMBER=5; PASS_DIFOK=5; LOCKOUT_DENY=5
ENABLE_LOCKOUT="ask"
SYSCTL_EXTRA="yes"; ALLOW_IP_FORWARD="no"; SYSCTL_PER_INTERFACE="yes"; PASS_CLASSES="yes"
FTP_MODE=""; FTP_ROOT="/srv/ftp"; FTP_ANON_ROOT="/var/ftp"
APACHE_HARDEN="yes"; POSTFIX_MYNETWORKS=""; PURGE_GAMES_SECTION="yes"; DM_HARDEN="yes"; ADMIN_ONLY_GROUPS=(adm lpadmin root shadow disk kmem)
CHROMIUM_PROFILE_HARDEN="yes"; CHROMIUM_CLOSE="yes"; SUDOERS_FIX="yes"; SUID_FIX="yes"; PERSIST_UNIT_FIX="yes"; CRED_FILES_FIX="yes"; PWQUALITY_INSTALL="yes"; WEAK_FIX="yes"; HOME_PERM_FIX="yes"; UDEV_MODE_FIX="yes"; SER2NET_FIX="yes"; SER2NET_PORTS=(); CUPS_BROWSING=""; PERSIST_FIX="yes"; SYSTEM_SHELL_FIX="yes"; SHADOW_COPY_FIX="yes"; UFW_PRUNE="yes"; FIREFOX_POLICY="yes"; NGINX_HARDEN="yes"; SCREEN_LOCK_FIX="yes"; WEB_BACKUP_FIX="yes"; SSH_KEYS_FIX="yes"; PII_FILES_FIX="yes"; SSH_EXTRA="yes"; SSH_ROOT_LOGIN="no"; PAM_PERMIT_FIX="yes"; HOOK_FIX="yes"; UMASK_FIX="yes"; MOZ_CFG_FIX="yes"; TROJAN_FIX="yes"; SAMBA_FIX="yes"; LIBREOFFICE_FIX="yes"; UPGRADE_MODE="targeted"
REMOVE_FILES=()
# Added after many configs were written: an older config.conf without them must still run (set -u).
SYSDIR_PERM_FIX="yes"; KEY_PERM_FIX="yes"; IMMUTABLE_FIX="yes"; IMMUTABLE_KEEP=()
APT_SAFE_FIX="yes"; APT_HOLD_FIX="yes"; APT_HOLDS_KEEP=(); AUTO_UPDATES_INSTALL="yes"
UFW_HARDEN="yes"; LOG_FIX="yes"; AUDITD_INSTALL="yes"; CTRL_ALT_DEL_OFF="yes"; SUDO_GROUPS_KEEP=(); LOGIN_FIX="yes"; SHELL_TMOUT=900
GRUB_FIX="yes"; MODULES_OFF=(cramfs freevxfs hfs hfsplus jffs2 dccp sctp rds tipc); RTRUST_FIX="yes"; WEB_USER_FIX="yes"; NFS_FIX="yes"; WEBSHELL_FIX="yes"
MEDIA_AUTORUN_FIX="yes"; SANE_FIX="yes"; SANE_NET_KEEP=(); DESKTOP_LOCATION="no"; FIREBIRD_FIX="yes"; FIREBIRD_DB_DIRS=""; MPD_FIX="yes"; AUDITD_CONF_FIX="yes"; COLLECTD_FIX="yes"; COLLECTD_SERVERS=(); TINC_FIX="yes"; TINC_NODES=(); TACPLUS_FIX="yes"; TACPLUS_USERS=(); DNSDIST_FIX="yes"; DNSDIST_KEEP_SPOOF="no"; F2B_FIX="yes"; F2B_IGNOREIP=(); F2B_DESTEMAIL=""; F2B_IGNORECOMMAND=""; HITCH_FIX="yes"; PASS_MIN_CLASS=""; COLLECTD_SECURITY_LEVEL=""; APCUPSD_FIX="yes"; APCUPSD_BATTERYLEVEL=""; APCUPSD_MINUTES=""; APCUPSD_NISIP=""; MPD_MAX_CONNECTIONS=""; MPD_DEFAULT_PERMISSIONS=""; FIREFOX_CARD_AUTOFILL="no"; FIREFOX_SITE_ADDONS="no"; NRPE_FIX="yes"; NRPE_ALLOWED_HOSTS=(); NRPE_ARGS="no"; BACULA_FIX="yes"; BACULA_DIRECTORS=(); BACULA_MONITORS=(); INFLUXDB_FIX="yes"; INFLUXDB_AUTH="yes"; GITEA_FIX="yes"; GITEA_REGISTRATION="no"; GITEA_PUBLIC_VIEW="no"; THTTPD_FIX="yes"; THTTPD_LOG=""; NETATALK_FIX="yes"; NETATALK_HOSTS_ALLOW=""; NETATALK_ADMIN_GROUP=""; PDNS_FIX="yes"; PDNS_ALLOW_FROM=""; PDNS_WEBSERVER="no"; PDNS_FORWARD_KEEP=(); TOR_FIX="yes"; TOR_SOCKS_ALLOW=(); TOR_HTTP_TUNNEL="no"; TOR_BRIDGES="no"; TOR_SAFESOCKS="yes"; SNAPSERVER_FIX="yes"; SNAPSERVER_CONTROL_ANY="no"; RADIUS_FIX="yes"; COCKPIT_FIX="yes"; COCKPIT_PROXY="no"; COCKPIT_IDLE=15; NSD_FIX="yes"; SYSCTL_ACCEPT_RA="no"; MUNIN_FIX="yes"; JOURNALD_FIX="yes"; EXIM_FIX="yes"; PASS_WARN_AGE=7; HOME_DIR_MODE="0750"; NETDATA_FIX="yes"; NETDATA_ALLOW=""; NETDATA_STREAM_KEYS=(); MOTION_FIX="yes"; MEDIA_AUTOMOUNT=""; DESKTOP_RECENT_MAX_AGE=""; SYSCTL_TCP_TIMESTAMPS=""; MURMUR_FIX="yes"; MURMUR_USERS=""; MURMUR_REGISTER="no"; AUTOLOGIN_OTHERS_FIX="yes"; FIREFOX_PASSWORD_MANAGER="no"; SNMP_HARDEN="yes"; SNMP_WRITE="no"; SAMBA_ENCRYPT=""; SAMBA_HOSTS_ALLOW=""; MINIDLNA_MEDIA_DIRS=(); FIREFOX_HTTPS_ONLY="yes"; APT_PIN_KEEP=(); SSH_CLIENT_FIX="yes"; DEVFS_FIX="yes"; AUDITD_ENABLE="yes"; LOGIN_RETRIES=10; RADICALE_RIGHTS="owner_only"; DOVECOT_PROTOCOLS=""; SAMBA_USERSHARES=""; SAMBA_VALID_USERS=(); SAMBA_ADMIN_USERS_KEEP="no"; SAMBA_SIGNING=""; UFW_CLOSE=(); SYSCTL_SYSRQ="0"; RSYNC_HARDEN="yes"; TFTP_HARDEN="yes"; TFTP_UPLOADS="no"; RSYNC_HOSTS_ALLOW=""; RSYNC_LIST="no"; RSYNC_MODULES_KEEP=(); WW_DIR_FIX="yes"; WW_DIR_KEEP=(); PASS_MAXREPEAT=3; LOGIN_RETRIES_MAX=3; DESKTOP_RECENT_FILES=""; CUPS_HARDEN="yes"; CUPS_WEB_INTERFACE=""; CUPS_SERVER_ALIAS=""; CUPS_PRESERVE_JOB_FILES=""; CUPS_BACKEND_FIX="yes"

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
# end_warn MSG: a REPORT that also goes in the end summary (a choice a player must check against the README).
end_warn() { report "$@"; is_apply && printf '[%s] %s\n' "$CP_CAT" "$*" >>"$CP_WARN" 2>/dev/null; return 0; }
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
# put_back NEW FILE: NEW (a temporary file with the edited text) becomes FILE's content; owner, mode and inode stay. An empty
# NEW for a FILE that has text means the edit failed (awk or sed died): FILE is left as it is. NEW is removed either way.
put_back() {
  local rc=0
  if [[ ! -s $1 && -s $2 ]]; then echo "the edit of $2 came out empty - left unchanged"; rc=1
  else cat "$1" >"$2" || rc=1; fi
  rm -f -- "$1"; return $rc
}
# nl_end FILE: a file whose last line has no newline gets one, so that a line added with >> does not join it.
nl_end() { [[ -s $1 && -n $(tail -c 1 "$1") ]] && echo >>"$1"; return 0; }
edit_file_with() {
  local f=$1 t rc; shift; t=$(mktemp) || return 1
  "$@" >"$t" || { rm -f "$t"; return 1; }
  backup_file "$f"; put_back "$t" "$f"; rc=$?; rm -f "$t"; return $rc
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
# content there counts too (otherwise every stock backend looks like one from no package).
# cups_alias_stream FILE ALL -> FILE with "ServerAlias *" lines commented out (every ServerAlias line when ALL is "no").
cups_alias_stream() {
  awk -v all="${2,,}" 'tolower($1)=="serveralias" && $1 !~ /^#/ && ($2 == "*" || all == "no") { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}
# cups_convs_bad FILE -> the active lines of a CUPS .convs file whose filter (4th field) is a program from no package.
cups_convs_bad() {
  local src dst cost prog rest
  while read -r src dst cost prog rest || [[ -n $src ]]; do
    [[ -z $src || $src == \#* || $prog != /* ]] && continue
    [[ -e $prog ]] && ! is_pkg_file "$prog" && echo "$src $dst $cost $prog${rest:+ $rest}"
  done <"$1"
}
cups_backend_stock() {
  local b=$1 a
  # Any file there, not only the same name: Debian's script also links dnssd in as "mdns".
  for a in "$(dirname "$(dirname "$b")")"/backend-available/*; do
    [[ -f $a ]] && { [[ $b -ef $a ]] || cmp -s "$b" "$a"; } && return 0
  done
  is_pkg_file "$b"
}
# cups_want KEY VALUE -> the value the hardening wants ("" = already fine). Keys: ServerTokens, LogLevel,
# DefaultEncryption, FileDevice, SystemGroup, BrowseRemoteProtocols, AccessLogLevel (none -> actions), Sandboxing
# (relaxed -> strict), LogFilePerm (writable by group or others -> 0644), ConfigFilePerm (readable by others -> 0640).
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
    accessloglevel) [[ $v == none ]] && echo actions ;;
    sandboxing) [[ $v == relaxed ]] && echo strict ;;
    logfileperm) [[ $v =~ ^0?[0-7]+$ ]] && (( 8#$v & 8#022 )) && echo 0644 ;;
    configfileperm) [[ $v =~ ^0?[0-7]+$ ]] && (( 8#$v & 8#007 )) && echo 0640 ;;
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

# systemd helpers for required services (50-services.sh and lib/required-last.sh).
unit_exists() { systemctl cat "$1" >/dev/null 2>&1; }
resolve_unit() { # config name -> an existing unit name, or nothing
  local n=${1%.service} k c
  k=$(svc_key "$n")
  for c in "$k" "$n" mariadb mysql; do   # canonical name first: "sshd" is only an alias of ssh.service
    [[ $c == mariadb || $c == mysql ]] && [[ $k != mysql ]] && continue
    unit_exists "$c.service" && { echo "$c"; return; }
  done
}

# A required service that is not running, or that will not start, gets the last 15 lines of its journal in the output,
# so the reason it stopped is kept in the run log even when the machine is gone.
unit_journal() { # unit when
  local j; j=$(journalctl -u "$1" -n 15 --no-pager -o short-iso 2>/dev/null) || return 0
  [[ -n $j && $j != "-- No entries --" ]] || return 0
  info "$1: last 15 journal lines ($2):"
  sed 's/^/      | /' <<<"$j" | tee -a "${CP_LOG:-/dev/null}"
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
  app_conf_fix_stream "$1" >"$t" && { cmp -s "$t" "$1" || put_back "$t" "$1"; }
  rm -f "$t"; chmod g-w,o-rwx "$1"
}

# MariaDB/MySQL option files (110-apps-desktop.sh). MY_ETC and MY_PRINT_DEFAULTS are for the offline tests.
my_cnf_files() { find "${MY_ETC:-/etc/mysql}" -name '*.cnf' -type f 2>/dev/null | sort; }
my_eff() { ${MY_PRINT_DEFAULTS:-my_print_defaults} --mysqld 2>/dev/null | awk -F= -v k="$1" '{n=$1; sub(/^--/,"",n); gsub(/_/,"-",n)} n==k {v=(index($0,"=")?substr($0,index($0,"=")+1):"ON")} END{print v}'; }
my_unit() { local u; for u in mariadb mysql; do systemctl cat "$u.service" >/dev/null 2>&1 && { echo "$u"; return; }; done; }
my_last_file() { # the option file the server reads last, for settings that are in none
  local d=${MY_ETC:-/etc/mysql}
  if [[ -d $d/mariadb.conf.d ]]; then echo "$d/mariadb.conf.d/99-cp-hardening.cnf"
  else echo "$d/mysql.conf.d/99-cp-hardening.cnf"; fi
}
my_set() { # key value : in every file that sets it under [mysqld]-like sections, else in the cp file
  local k=$1 v=$2 f hit=0 rx
  rx="^[[:space:]]*${k//-/[-_]}[[:space:]]*(=|$)"
  while read -r f; do
    grep -Eq "$rx" "$f" || continue
    backup_file "$f"; sed -Ei "s/${rx}.*/${k} = ${v}/" "$f"; hit=1
  done < <(my_cnf_files)
  (( hit )) && return 0
  f=$(my_last_file); mkdir -p "$(dirname "$f")"
  [[ -f $f ]] || printf '# cp-linux-hardening: database settings the README asks for\n[mysqld]\n' >"$f"
  nl_end "$f"; printf '%s = %s\n' "$k" "$v" >>"$f"
}
my_apply() { # key=value ...
  local kv u bak; bak=$(mktemp -d) || return 1; u=$(my_unit)
  tar -C / -cf "$bak/etc-mysql.tar" etc/mysql 2>/dev/null
  for kv in "$@"; do my_set "${kv%%=*}" "${kv#*=}"; done
  [[ -n $u ]] && systemctl restart "$u"; sleep 2
  if [[ -n $u ]] && ! systemctl is-active --quiet "$u"; then
    echo "$u did not start with the new settings; restoring /etc/mysql"
    rm -rf /etc/mysql; tar -C / -xf "$bak/etc-mysql.tar"; systemctl restart "$u"; rm -rf "$bak"; return 1
  fi
  rm -rf "$bak"
}

# php_only_phpinfo FILE: true when a small PHP file does nothing but call phpinfo() (comments and tags aside).
php_only_phpinfo() {
  local code
  (( $(stat -c %s "$1" 2>/dev/null || echo 99999) <= 2048 )) || return 1
  grep -Eqi 'phpinfo[[:space:]]*\(' "$1" || return 1
  code=$(sed -E 's#//.*$##; s/#.*$//' "$1" | tr -d ' \t\r\n' | sed -E 's#/\*.*\*/##g; s/<\?(php)?//Ig; s/\?>//g; s/phpinfo\([^)]*\);?//Ig')
  [[ -z $code ]]
}
# secure_path_bad "DIR:DIR:...": the directories in a PATH list that someone other than root could write to, or that
# are relative, in a temp directory or in a home (printed space-separated; nothing when the list is safe).
secure_path_bad() {
  local d out=() st
  local IFS=:
  for d in $1; do
    [[ -z $d ]] && continue
    case $d in /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/home/*|/usr/home/*|/root/*|/run/user/*) out+=("$d"); continue ;; esac
    [[ $d == /* ]] || { out+=("$d"); continue; }
    # a hidden folder (/var/lib/x/.bin) is never one of the system's own, whoever owns it
    [[ $d == */.* ]] && { out+=("$d"); continue; }
    [[ -e $d ]] || continue
    st=$(stat -Lc '%u %a' "$d" 2>/dev/null) || continue
    # world-writable, or not root's (group-writable alone is allowed: older Debian ships /usr/local/* root:staff 2775)
    if [[ ${st%% *} != 0 ]] || (( 8#${st#* } & 8#002 )); then out+=("$d"); fi
  done
  IFS=' '; echo "${out[*]}"
}

# hosts_bad_lines FILE "OWN ADDRESSES": "lineno<TAB>reason<TAB>line" for hosts entries that pin a name to a public
# address, or any address for a well-known update/security site.
hosts_bad_lines() {
  awk -v own=" $2 " '
    /^[[:space:]]*(#|$)/ { next }
    { ip = $1; names = ""; for (i = 2; i <= NF && $i !~ /^#/; i++) names = names " " tolower($i)
      known = (names ~ /(ubuntu|debian|linuxmint|freebsd|mozilla|google|microsoft|apple|cloudflare|github|uscyberpatriot)\.(com|org|net)( |$)/)
      local = (ip ~ /^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$)/ || ip ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ ||
               ip ~ /^(::1?|fe80:|fe00::|ff0[0-9]::|fc|fd)/ || index(own, " " ip " "))
      if (known && ip !~ /^0\.0\.0\.0$/) print NR "\twell-known site" "\t" $0
      else if (!local) print NR "\tpublic address" "\t" $0 }' "$1" 2>/dev/null
}

# dnsmasq (50-services.sh). dnsmasq_stream FILE "BADPROGS" "OWN_IPS": the file with user=root back to dnsmasq, a
# log-facility path outside /var/log back to /var/log/dnsmasq.log, dhcp-script/dhcp-luascript lines that run a program
# in BADPROGS commented out, address=/name/ip answers to public addresses or for well-known sites commented out (the
# /etc/hosts rule), tftp-root=/ set to DNSMASQ_TFTP_ROOT when given, and server= lines set to DNSMASQ_SERVERS when given.
# chrony settings (chrony.conf(5)): chronyd as its own account, chronyc commands only from this machine and the command
# port on the loopback address, no "local" line (a server that lost its sources keeps serving its own clock as if it
# were a reference), "allow" for everybody replaced by the README's networks (CHRONY_ALLOW), and server/pool/peer
# lines for hosts the README does not name commented out when CHRONY_SERVERS is given (*.pool.ntp.org kept).
# Args: file svc-user ("_chrony" or "chrony"). Prints the new file.
# ini_set_stream FILE "Section|key|value"...: prints FILE with each key set in its [Section] (the line replaced where
# it is, else added at the end of that section; a missing section is added at the end). Key names match exactly.
ini_set_stream() {
  local f=$1; shift
  # through the environment: FreeBSD's awk refuses a newline in a -v value
  CP_LINES=$(printf '%s\n' "$@") awk '
    BEGIN { n = split(ENVIRON["CP_LINES"], S, "\n"); for (i = 1; i <= n; i++) { split(S[i], p, "|"); if (p[1] == "") continue
              k = p[1] SUBSEP p[2]; V[k] = substr(S[i], length(p[1]) + length(p[2]) + 3); SEC[p[1]] = 1; ORD[++m] = k } }
    function flush(sec,   i, k, a) { for (i = 1; i <= m; i++) { k = ORD[i]; split(k, a, SUBSEP)
                                       if (a[1] == sec && !(k in DONE)) { print a[2] "=" V[k]; DONE[k] = 1 } } }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(cur); cur = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", cur); SEEN[cur] = 1; print; next }
    {
      line = $0; key = line; sub(/[ \t]*=.*/, "", key); sub(/^[ \t]+/, "", key)
      k = cur SUBSEP key
      if (line ~ /=/ && line !~ /^[ \t]*[#;]/ && (k in V)) { if (!(k in DONE)) print key "=" V[k]; DONE[k] = 1; next }
      print
    }
    END { flush(cur); for (sec in SEC) if (!(sec in SEEN)) { print ""; print "[" sec "]"; flush(sec) } }' "$f"
}

# nbd-server settings (nbd-server(5)), to stdout. $1 the file, $2 "main" for /etc/nbd-server/config (with [generic]),
# $3 the service account (nbd) or empty, $4 newline-separated prerun/postrun programs from no package, $5 the exports
# kept read-only (NBD_READONLY_EXPORTS). [generic]: user/group root -> the service account, allowlist true -> false
# (any client could list every export). An export: prerun/postrun of a program in $4 commented out, readonly set to
# true when $5 names it, and a whole export of a system folder or file (/etc, /root, /boot, /proc, /sys, /var/lib ...)
# commented out.
nbd_stream() {
  awk -v main="$2" -v svc="$3" -v bad="$4" -v ro=" $5 " '
    BEGIN { n = split(bad, B, "\n"); for (i = 1; i <= n; i++) if (B[i] != "") BAD[B[i]] = 1 }
    function val(l) { sub(/^[^=]*=[ \t]*/, "", l); sub(/[ \t]+$/, "", l); return l }
    function key(l) { sub(/[ \t]*=.*/, "", l); sub(/^[ \t]+/, "", l); return tolower(l) }
    function flush(   i, sys) {
      sys = (cur != "" && tolower(cur) != "generic" && expname ~ /^\/(etc|root|boot|proc|sys|var\/(lib|log|backups|mail|spool|db))(\/|$)/)
      for (i = 1; i <= nl; i++) print (sys && L[i] !~ /^[ \t]*(#|$)/ ? "# " L[i] : L[i])
      if (!sys && cur != "" && tolower(cur) != "generic" && index(ro, " " cur " ") && !rodone) print "\treadonly = true"
      nl = 0; expname = ""; rodone = 0
    }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(); cur = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", cur); L[++nl] = $0; next }
    /^[ \t]*[#;]/ || !/=/ { L[++nl] = $0; next }
    {
      k = key($0); v = val($0); line = $0; ind = $0; sub(/[^ \t].*/, "", ind)
      if (tolower(cur) == "generic" && main == "main") {
        if ((k == "user" || k == "group") && v == "root" && svc != "") line = ind k " = " svc
        else if (k == "allowlist" && tolower(v) ~ /^(true|yes|1)$/) line = ind "allowlist = false"
      } else if (cur != "") {
        if (k == "exportname") expname = v
        if (k == "prerun" || k == "postrun") { p = v; sub(/[ \t].*/, "", p); if (p in BAD) line = "# " $0 }
        if (k == "readonly" && index(ro, " " cur " ")) { if (tolower(v) !~ /^(true|yes|1)$/) line = ind "readonly = true"; rodone = 1 }
      }
      L[++nl] = line
    }
    END { flush() }' "$1"
}
# nbd-server authfile lines that let every address attach (0.0.0.0/0, ::/0), commented out. $1 the file.
nbd_allow_stream() { sed -E 's@^([[:space:]]*(0\.0\.0\.0/0|::/0|0/0)[[:space:]]*)$@# \1@' "$1"; }

# OpenDKIM settings (opendkim.conf(5)), to stdout. $1 the file, $2 the service account (opendkim) or empty, $3 the
# README's InternalHosts networks or empty. UserID root -> the service account; UMask that leaves files
# usable by others -> 007; SignatureAlgorithm rsa-sha1 -> rsa-sha256; MinimumKeyBits under 1024 -> 1024;
# RequireSafeKeys false -> true (a key file others can read is refused); SoftwareHeader yes -> no (no version in
# signed mail); InternalHosts for every address (0.0.0.0/0, ::/0, any) -> $3 when given (left otherwise: mail from
# anywhere is signed as the lettershop's own, so it is reported).
opendkim_stream() {
  awk -v svc="$2" -v ih="$3" '
    function bad_umask(u) { if (u !~ /^0?[0-7][0-7][0-7]$/) return 0; return substr(u, length(u), 1) != "7" }
    /^[ \t]*#/ || NF < 2 { print; next }
    { k = tolower($1); ind = $0; sub(/[^ \t].*/, "", ind); sep = $0; sub(/^[ \t]*[^ \t]+/, "", sep); sub(/[^ \t].*/, "", sep) }
    k == "userid" && ($2 == "root" || $2 ~ /^root:/ || $2 == "0") && svc != "" { print ind $1 sep svc; next }
    k == "umask" && bad_umask($2) { print ind $1 sep "007"; next }
    k == "signaturealgorithm" && tolower($2) == "rsa-sha1" { print ind $1 sep "rsa-sha256"; next }
    k == "minimumkeybits" && $2 ~ /^[0-9]+$/ && $2 + 0 < 1024 { print ind $1 sep "1024"; next }
    k == "requiresafekeys" && tolower($2) ~ /^(false|no|0|off)$/ { print ind $1 sep "true"; next }
    k == "softwareheader" && tolower($2) ~ /^(true|yes|1|on)$/ { print ind $1 sep "no"; next }
    k == "internalhosts" && ih != "" && ($2 ~ /^(0\.0\.0\.0\/0|::\/0|0\/0|any)$/) { print ind $1 sep ih; next }
    { print }' "$1"
}

# RabbitMQ settings (rabbitmq.conf, the new key = value format), to stdout. $1 the file, $2 "yes" to keep the
# management page reachable from other machines, $3 newline-separated definitions files from no package.
# loopback_users.guest false -> true (the default guest/guest account from anywhere), loopback_users = none
# commented out, management.tcp.ip / management.ssl.ip on every address -> 127.0.0.1 (unless $2), a
# management.cors.allow_origins entry commented out (other web sites could drive the management API with the
# browser's session), load_definitions of a file in $3 commented out (users, permissions and policies loaded at
# every start), and log.connection.level none -> info (connections are logged again).
rabbitmq_stream() {
  awk -v remote="$2" -v bad="$3" '
    BEGIN { n = split(bad, B, "\n"); for (i = 1; i <= n; i++) if (B[i] != "") BAD[B[i]] = 1 }
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) }
    k == "loopback_users.guest" && tolower(v) ~ /^(false|no)$/ { print "loopback_users.guest = true"; next }
    k == "loopback_users" && tolower(v) == "none" { print "# " $0; next }
    (k == "management.tcp.ip" || k == "management.ssl.ip") && remote != "yes" && v ~ /^(0\.0\.0\.0|::|\[::\])$/ { print k " = 127.0.0.1"; next }
    k ~ /^management\.cors\.allow_origins(\.|$)/ { print "# " $0; next }
    k == "load_definitions" && (v in BAD) { print "# " $0; next }
    k == "log.connection.level" && tolower(v) == "none" { print "log.connection.level = info"; next }
    { print }' "$1"
}

# BitlBee settings (bitlbee.conf(5)), to stdout. $1 the file, $2 the service account (bitlbee) or empty, $3 the
# README's AuthMode (Registered/Closed) or empty, $4 "yes" to keep a Proxy line. In [settings]: User root -> $2;
# AuthMode Open -> $3 when given; an OperPassword that is not an md5: hash commented out (plain text in the file);
# Proxy commented out unless $4 (every chat the gateway carries would go through that host).
bitlbee_stream() {
  awk -v svc="$2" -v am="$3" -v keepproxy="$4" '
    /^[ \t]*\[[^]]+\][ \t]*$/ { cur = tolower($0); gsub(/^[ \t]*\[|\][ \t]*$/, "", cur); print; next }
    /^[ \t]*#/ || !/=/ || cur != "settings" { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); lk = tolower(k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) }
    lk == "user" && v == "root" && svc != "" { print k " = " svc; next }
    lk == "authmode" && tolower(v) == "open" && am != "" { print k " = " am; next }
    lk == "operpassword" && v !~ /^md5:/ { print "# " $0; next }
    lk == "proxy" && keepproxy != "yes" { print "# " $0; next }
    { print }' "$1"
}

# php.ini hardening, to stdout. $1 the file. expose_php Off (the version is not sent in every reply), display_errors
# Off (errors are not shown to visitors), allow_url_include Off (no code included from web addresses), cgi.fix_pathinfo 0
# (no guessing a script from the rest of the path), session.cookie_httponly 1 (scripts in the page cannot read the
# session cookie). The active line is changed; with none, the first commented one ("; key = ...") is replaced, else the
# line is added at the end. Values already safe are left. Other lines unchanged.
php_ini_stream() {
  awk '
    function want(k) { return k == "expose_php" ? "Off" : k == "display_errors" ? "Off" : k == "allow_url_include" ? "Off" : \
                              k == "cgi.fix_pathinfo" ? "0" : "1" }
    function weak(k, v) { v = tolower(v); gsub(/["'\'' \t]/, "", v)
      if (k == "cgi.fix_pathinfo") return v != "0"
      if (k == "session.cookie_httponly") return v !~ /^(1|on|true|yes)$/
      if (k == "display_errors") return v !~ /^(0|off|false|no|stderr)$/
      return v !~ /^(0|off|false|no)$/ }
    function kv(l, a) { sub(/^[ \t;]*/, "", l); if (l !~ /^[A-Za-z_.]+[ \t]*=/) return ""; a = l; sub(/[ \t]*=.*/, "", a); return a }
    BEGIN { split("expose_php display_errors allow_url_include cgi.fix_pathinfo session.cookie_httponly", K, " ")
            for (i in K) WANT[K[i]] = 1 }
    { L[NR] = $0; k = kv($0)
      if (k in WANT) { if ($0 ~ /^[ \t]*;/) { if (!(k in COM)) COM[k] = NR } else ACT[k] = NR } }
    END {
      for (k in WANT) {
        if (k in ACT) { v = L[ACT[k]]; sub(/^[^=]*=/, "", v); sub(/[ \t]*;.*/, "", v); if (weak(k, v)) L[ACT[k]] = k " = " want(k) }
        else if (k == "allow_url_include") continue
        else if (k in COM) L[COM[k]] = k " = " want(k)
        else ADD[k] = 1
      }
      for (i = 1; i <= NR; i++) print L[i]
      for (k in ADD) print k " = " want(k)
    }' "$1"
}
# PHP-FPM pool file hardening, to stdout. $1 the file, $2 the README's allowed clients (PHPFPM_ALLOWED_CLIENTS) or
# empty. security.limit_extensions naming anything but .php -> ".php" (otherwise an uploaded picture with PHP in it runs);
# a pool's php_value/php_admin_value/php_flag/php_admin_flag for a security setting php.ini decides (auto_prepend_file,
# auto_append_file, allow_url_include, allow_url_fopen, display_errors, expose_php, disable_functions, disable_classes,
# open_basedir, cgi.fix_pathinfo, session.cookie_httponly, session.use_strict_mode, enable_dl) commented out; with $2,
# listen.allowed_clients set to it in every pool that listens on a TCP port.
php_fpm_pool_stream() {
  awk -v ac="$2" '
    function flush() { if (cur != "" && tcp && ac != "" && !acdone) print "listen.allowed_clients = " ac; tcp = 0; acdone = 0 }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(); cur = $0; print; next }
    /^[ \t]*;/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) }
    k == "listen" && v ~ /^([0-9.]+:|\[[0-9a-fA-F:]*\]:)?[0-9]+$/ { tcp = 1 }
    k == "listen.allowed_clients" && ac != "" { acdone = 1; if (v != ac) { print "listen.allowed_clients = " ac; next } }
    k == "security.limit_extensions" { n = split(v, E, /[ \t]+/); bad = 0
      for (i = 1; i <= n; i++) if (E[i] != "" && E[i] !~ /^\.php[0-9]?$/) bad = 1
      if (bad) { print "security.limit_extensions = .php"; next } }
    k ~ /^php_(admin_)?(value|flag)\[/ { s = k; sub(/^[^[]*\[/, "", s); sub(/\].*/, "", s)
      if (s ~ /^(auto_prepend_file|auto_append_file|allow_url_include|allow_url_fopen|display_errors|expose_php|disable_functions|disable_classes|open_basedir|cgi\.fix_pathinfo|session\.cookie_httponly|session\.use_strict_mode|enable_dl)$/) { print "; " $0; next } }
    { print }
    END { flush() }' "$1"
}
# php_fpm_test: "php-fpm -t" with the first php-fpm binary found (Debian php-fpmX.Y, FreeBSD php-fpm); 0 when none.
php_fpm_test() {
  local b; for b in /usr/local/sbin/php-fpm /usr/sbin/php-fpm[0-9]* /usr/sbin/php-fpm; do [[ -x $b ]] && { "$b" -t >/dev/null 2>&1; return; }; done
  return 0
}

# php_harden_run RELOADFN INI... -- POOL...: php.ini files through php_ini_stream and PHP-FPM pool files through
# php_fpm_pool_stream (PHPFPM_ALLOWED_CLIENTS). The changed files are kept aside; when php-fpm -t refuses the result
# they come back. Then RELOADFN reloads PHP-FPM and the web server. PHP_HARDEN=no only reports.
php_harden_run() {
  local reload=$1 f mode=ini; shift
  local ini=() pool=() chg=()
  for f in "$@"; do [[ $f == -- ]] && { mode=pool; continue; }; [[ -f $f ]] || continue
    if [[ $mode == ini ]]; then ini+=("$f"); diff -q <(php_ini_stream "$f") "$f" >/dev/null || chg+=("ini:$f")
    else pool+=("$f"); diff -q <(php_fpm_pool_stream "$f" "${PHPFPM_ALLOWED_CLIENTS:-}") "$f" >/dev/null || chg+=("pool:$f"); fi
  done
  for f in "${pool[@]}"; do
    awk '!/^[ \t]*;/ && $0 ~ /^[ \t]*listen[ \t]*=/ { v=$0; sub(/^[^=]*=[ \t]*/, "", v); if (v ~ /^[0-9]+$|^(0\.0\.0\.0|\[::\]):/) print v }' "$f" | grep -q . &&
      ! grep -Eq '^[[:space:]]*listen\.allowed_clients[[:space:]]*=' "$f" && [[ -z ${PHPFPM_ALLOWED_CLIENTS:-} ]] &&
      report "$f: PHP-FPM listens on every address with no listen.allowed_clients - set PHPFPM_ALLOWED_CLIENTS to the README's web server"
  done
  (( ${#chg[@]} )) || { (( ${#ini[@]} + ${#pool[@]} )) && ok "PHP: expose_php, display_errors, allow_url_include, cgi.fix_pathinfo, httponly cookies and the PHP-FPM pools as they should be"; return 0; }
  if [[ ${PHP_HARDEN:-yes} == [Nn][Oo] ]]; then report "PHP settings left (PHP_HARDEN=no): ${chg[*]}"; return 0; fi
  _php_apply() {
    local bak c f; bak=$(mktemp -d) || return 1
    for c in "${chg[@]}"; do f=${c#*:}; cp -a "$f" "$bak/$(echo "$f" | tr / _)"; done
    for c in "${chg[@]}"; do f=${c#*:}
      if [[ $c == ini:* ]]; then edit_file_with "$f" php_ini_stream "$f" || return 1
      else edit_file_with "$f" php_fpm_pool_stream "$f" "${PHPFPM_ALLOWED_CLIENTS:-}" || return 1; fi
    done
    if ! php_fpm_test; then
      for c in "${chg[@]}"; do f=${c#*:}; cp -a "$bak/$(echo "$f" | tr / _)" "$f"; done
      rm -rf "$bak"; echo "php-fpm -t refused the new settings - files restored"; return 1
    fi
    rm -rf "$bak"; "$reload"; return 0
  }
  fix "PHP: expose_php Off, display_errors Off, allow_url_include Off, cgi.fix_pathinfo 0, httponly session cookies; PHP-FPM pools: only .php runs, no pool override of php.ini security settings${PHPFPM_ALLOWED_CLIENTS:+, allowed clients $PHPFPM_ALLOWED_CLIENTS} (${chg[*]})" _php_apply
}

# memcached options (memcached(1)), one string of arguments in, the hardened string out. $1 the arguments, $2 "yes" to
# keep a listen address other machines can reach. -l/--listen on every address (0.0.0.0, ::, *) or missing ->
# 127.0.0.1 (unless $2); -U/--udp-port other than 0 -> -U 0 (UDP answers can be used to flood others); -A /
# --enable-shutdown dropped (anyone who can connect could stop it).
memcached_args_fix() {
  local remote=$2 out=() a v i seen_l="" args=()
  read -r -a args <<<"$1"
  for ((i = 0; i < ${#args[@]}; i++)); do
    a=${args[i]}
    case $a in
      -A|--enable-shutdown) continue ;;
      -U|--udp-port) out+=("-U" "0"); i=$((i+1)); continue ;;
      -U*|--udp-port=*) out+=("-U" "0"); continue ;;
      -l|--listen) seen_l=1; v=${args[i+1]:-}; i=$((i+1))
        if [[ $remote != yes && $v =~ (^|,)(0\.0\.0\.0|::|\*|\[::\])(,|$) ]]; then out+=("-l" "127.0.0.1"); else out+=("-l" "$v"); fi; continue ;;
      -l*|--listen=*) seen_l=1; v=${a#-l}; v=${v#--listen=}
        if [[ $remote != yes && $v =~ (^|,)(0\.0\.0\.0|::|\*|\[::\])(,|$) ]]; then out+=("-l" "127.0.0.1"); else out+=("$a"); fi; continue ;;
    esac
    out+=("$a")
  done
  [[ -z $seen_l && $remote != yes ]] && out=("-l" "127.0.0.1" "${out[@]}")
  echo "${out[*]}"
}
# files_save DIR FILE...: a copy of each file's content for files_back, read through a symlink (sites and apps are
# often linked in from an "available" folder; cp -a would save only the link, cp -p follows it). The real file goes to the backup folder.
files_save() {
  local b=$1 f; shift
  for f in "$@"; do [[ -f $f ]] || continue; backup_file "$(readlink -f "$f")"; cp -p "$f" "$b/$(tr / _ <<<"$f")" || return 1; done
}
# files_back DIR FILE...: the saved content written back through the link; a file that is gone comes back as it was.
files_back() {
  local b=$1 f s; shift
  for f in "$@"; do s=$b/$(tr / _ <<<"$f"); [[ -f $s ]] || continue; if [[ -e $f ]]; then cat "$s" >"$f"; else cp -p "$s" "$f"; fi; done
}
# prog_bad_why PROGRAM [COMMAND]: why a program from no package looks like a backdoor; nothing when it may be the
# business's own (then it is only reported).
prog_bad_why() {
  local p=$1 l=${2:-} m
  # the shell after the pipe must end there (a blank, a sign such as ; or >, the quote of sh -c "..."): "| sha256sum" or
  # "| sh-report" is no shell
  local dl='(base64[[:space:]]+(-d|--decode)|(curl|wget)[[:space:]])[^|]*[|][[:space:]]*(/usr)?(/bin/)?(ba|da|z|k)?sh([][:space:];|&()<>"`}'"'"']|$)'
  is_protected_path "$p" && return 0
  if grep -Eq "$LISTEN_RE|$dl" <<<"$l"; then echo "it opens a listener or a shell, or downloads and runs something"; return 0; fi
  [[ -e $p ]] || return 0
  case $p in /tmp/*|/var/tmp/*|/dev/shm/*) echo "it lives in ${p%/*}"; return 0 ;; esac
  # only the program's own name: a dot folder on the way (.venv, .local) is a normal place for a business script
  [[ ${p##*/} == .* ]] && { echo "it has a hidden name"; return 0; }
  m=$(stat -Lc %a "$p" 2>/dev/null || stat -Lf %Lp "$p"); (( 8#$m & 8#002 )) && { echo "others can write to it"; return 0; }
  if [[ -f $p ]] && (( $(wc -c <"$p") < 1048576 )) && LC_ALL=C grep -Iq . "$p" && grep -Eq "$LISTEN_RE|$dl" "$p"; then
    echo "it opens a listener or a shell, or downloads and runs something"
  fi
  return 0
}
# uwsgi_ini_stream FILE RUNAS BADCMDS BADPATHS KEEPPORTS: a uWSGI ini app file (/etc/uwsgi/apps-*/NAME.ini) hardened,
# uWSGI's own option names (uwsgi-docs "Configuration options"): uid/gid root or 0 become RUNAS (the app runs as root
# otherwise); "socket" on a TCP port other machines can reach (uWSGI's raw protocol, which runs any app or file it is
# handed) moves to 127.0.0.1 when an http socket still serves other machines, unless its port is in KEEPPORTS (a web
# server's settings name it on this machine's own address); a stats server moves to 127.0.0.1; disable-logging goes
# back to false; a pythonpath in BADPATHS (a folder anyone can write to) and an attach-daemon / exec-* / hook-* / cron
# / mule line whose value is in BADCMDS (one per line) are commented out. Sockets on the machine itself, unix sockets
# and shared-socket (http = =0 needs it) stay.
UWSGI_AWK='
    function kv(l,  t) { t = l; sub(/^[ \t]+/, "", t); sub(/[ \t]+$/, "", t); if (t == "" || t ~ /^[#;\[]/) return 0
      if (t !~ /=/) { K = tolower(t); V = "true"; return K ~ /^[a-z0-9-]+$/ }
      K = t; sub(/[ \t]*=.*/, "", K); K = tolower(K); V = t; sub(/^[^=]*=[ \t]*/, "", V); return 1 }
    function here(v) { return v !~ /:[0-9]+$/ || v ~ /^(127\.[0-9.]+|localhost|\[::1\]):[0-9]+$/ }
    function raw() { return K ~ /^(socket|uwsgi-socket)$/ && !here(V) }
    function port(v) { sub(/^.*:/, "", v); return v }
    function isprog() { return K ~ /attach.*daemon2?$|cron2?$|^mule$|^(exec|hook)-/ }'
uwsgi_ini_stream() {
  UW_BAD="$3" awk -v runas="$2" -v badd=" $4 " -v keepp=" ${5:-} " "$UWSGI_AWK"'
    { L[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) if (kv(L[i]) && K ~ /^(http|https|http11)(-socket)?$/ && (V !~ /^(127\.|localhost:|\[::1\]:)/)) serve = 1
      bad = "\n" ENVIRON["UW_BAD"] "\n"
      for (i = 1; i <= NR; i++) {
        l = L[i]
        if (!kv(l)) { print l; continue }
        if (K ~ /^(uid|gid)$/ && V ~ /^(root|0)$/ && runas != "") { print "# cp scripts: was " l; print K " = " runas; continue }
        if ((raw() && serve && !index(keepp, " " port(V) " ")) || (K ~ /^stats(-server)?$/ && !here(V))) { print "# cp scripts: was " l; print K " = 127.0.0.1:" port(V); continue }
        if (K == "disable-logging" && tolower(V) ~ /^(true|1|yes|on)$/) { print "# cp scripts: was " l; print "disable-logging = false"; continue }
        if (K ~ /^(pythonpath|python-path|pp)$/ && index(badd, " " V " ")) { print "# disabled by cp scripts: " l; continue }
        if (isprog() && V != "" && index(bad, "\n" V "\n")) { print "# disabled by cp scripts: " l; continue }
        print l } }' "$1" </dev/null
}
# uwsgi_raw_ports FILE...: "FILE<tab>PORT" for each active raw-protocol socket other machines can reach.
uwsgi_raw_ports() { awk "$UWSGI_AWK"' kv($0) && raw() { print FILENAME "\t" port(V) }' "$@" /dev/null </dev/null; }
# uwsgi_programs FILE...: "PROGRAM<tab>VALUE" for each line that starts a program, by each option's own syntax: a
# pidfile, a legion name or cron's times come before the command, attach-daemon2 has cmd=..., a hook only runs "exec:".
# The program after an interpreter or wrapper (sh, python3, env ...) is the one that counts.
uwsgi_programs() {
  awk "$UWSGI_AWK"'
    function drop(v, n) { while (n-- > 0) sub(/^[^ \t]+[ \t]*/, "", v); return v }
    function cmd(  c, n) {
      c = V
      if (K == "mule") return (c ~ /^\//) ? c : ""
      if (K ~ /^hook-/) { if (c !~ /^exec:/) return ""; return substr(c, 6) }
      if (K == "attach-daemon2") { if (!match(c, /(^|,)(cmd|command|exec)=/)) return ""; c = substr(c, RSTART + RLENGTH); sub(/,[a-z]+=.*/, "", c); return c }
      n = 0; if (K ~ /legion/) n++; if (K ~ /smart/) n++
      c = drop(c, n)
      if (K ~ /cron2$/ && c ~ /^[^ \t]*=/) c = drop(c, 1)
      if (K ~ /cron2?$/) c = drop(c, 5)
      return c }
    kv($0) && isprog() {
      n = split(cmd(), w, /[ \t]+/); p = ""
      for (i = 1; i <= n; i++) { x = w[i]; gsub(/["\047]/, "", x)
        if (x == "" || x ~ /^-/ || x ~ /^[A-Za-z_][A-Za-z0-9_]*=/) continue
        p = x; b = x; sub(/^.*\//, "", b); if (b !~ /^(sh|bash|dash|ksh|zsh|env|exec|nohup|setsid|nice|sudo|perl|ruby|python[0-9.]*|php[0-9.]*)$/) break }
      if (p != "") print p "\t" V }' "$@" /dev/null </dev/null
}
# SpamAssassin (Mail::SpamAssassin::Conf). sa_cf_stream FILE BADPLUGINS BADRULES: required_score above 6 goes back to
# the default 5.0; every address (0/0) leaves trusted_networks or internal_networks, the other networks of the line
# stay (with 0/0 every relay is trusted and forged Received lines pass); allow_user_rules goes back to 0;
# whitelist_from / welcomelist_from (no check that the sender is real: anyone can forge the From) are commented out; a
# loadplugin that names a .pm file in BADPLUGINS (no package installed it) is commented out, with the rules in
# BADRULES (sa_plugin_rules) that need it. A "# comment" at the end of a line is not part of the value.
sa_cf_stream() {
  awk -v badp=" $2 " -v badr=" ${3:-} " '
    { t = $0; sub(/^[ \t]+/, "", t); k = t; sub(/[ \t].*/, "", k); k = tolower(k); v = t; sub(/^[^ \t]+[ \t]*/, "", v); sub(/^#.*|[ \t]+#.*/, "", v); sub(/[ \t]+$/, "", v) }
    t ~ /^#/ { print; next }
    k == "required_score" || k == "required_hits" { if (v !~ /^[0-9.]+$/ || v + 0 > 6) { print "# cp scripts: was " $0; print k " 5.0"; next } }
    k == "trusted_networks" || k == "internal_networks" { n = split(v, a, /[ \t]+/); keep = ""; cut = 0
      for (i = 1; i <= n; i++) if (a[i] ~ /^(0(\.0\.0\.0)?|\[?::\]?)\/0$/) cut = 1; else keep = keep " " a[i]
      if (cut) { if (keep == "") print "# disabled by cp scripts: " $0; else { print "# cp scripts: was " $0; print k keep }; next } }
    k == "allow_user_rules" { if (tolower(v) !~ /^(0|no)$/) { print "# cp scripts: was " $0; print "allow_user_rules 0"; next } }
    k == "whitelist_from" || k == "welcomelist_from" { print "# disabled by cp scripts: " $0; next }
    k == "loadplugin" { n = split(v, a, /[ \t]+/); if (n >= 2 && index(badp, " " a[2] " ")) { print "# disabled by cp scripts: " $0; next } }
    k ~ /^(header|body|rawbody|full|uri|score|describe|tflags|priority)$/ { split(v, a, /[ \t]+/); if (a[1] != "" && index(badr, " " a[1] " ")) { print "# disabled by cp scripts (needs a plugin that is off): " $0; next } }
    { print }' "$1" </dev/null
}
# sa_plugin_rules PLUGINS FILE...: the names of the rules whose eval: function one of the PLUGINS (.pm files) registers.
sa_plugin_rules() {
  local pl=$1 r fn pm; shift
  while read -r r fn; do for pm in $pl; do [[ -f $pm ]] && grep -Eq "register_eval_rule[^;]*[\"']${fn}[\"']" "$pm" && { printf '%s ' "$r"; break; }; done
  done < <(awk '!/^[ \t]*#/ && match($0, /[ \t]eval:[A-Za-z0-9_]+/) { print $2, substr($0, RSTART + 6, RLENGTH - 6) }' "$@" /dev/null </dev/null)
}
# spamd_default_stream FILE ALLOWED: the OPTIONS line of /etc/default/spamd (or spamassassin) without --allow-tell
# / -l (anyone allowed to connect could teach spamd what is spam); --allowed-ips / -A of every address becomes
# ALLOWED (a comma list); with ALLOWED empty that is left (only reported by the caller).
spamd_default_stream() {
  awk -v al="$2" '
    /^[ \t]*OPTIONS[ \t]*=/ {
      q = $0; sub(/^[^=]*=[ \t]*/, "", q); qc = substr(q, 1, 1); if (qc == "\"" || qc == "\x27") { q = substr(q, 2); sub(/["\x27][ \t]*$/, "", q) } else qc = "\""
      n = split(q, a, /[ \t]+/); out = ""; ch = 0
      for (i = 1; i <= n; i++) { x = a[i]; if (x == "") continue
        if (x == "--allow-tell" || x == "-l") { ch = 1; continue }
        if (al != "" && (x ~ /^(--allowed-ips|-A)=/ || x == "-A" || x == "--allowed-ips")) {
          val = x; if (x ~ /=/) sub(/^[^=]*=/, "", val); else { i++; val = a[i] }
          if (val ~ /(^|,)0(\.0\.0\.0)?\/0(,|$)|(^|,)::\/0(,|$)/) { x = "--allowed-ips=" al; ch = 1 } else x = (a[i] == val && i > 1 && a[i-1] !~ /=/) ? a[i-1] " " val : x
        }
        out = out (out == "" ? "" : " ") x }
      if (ch) { print "# cp scripts: was " $0; print "OPTIONS=" qc out qc; next } }
    { print }' "$1"
}
# /etc/memcached.conf (Debian: one option per line, # comments), to stdout, through memcached_args_fix. $1 the file,
# $2 as above. Comment and blank lines stay where they are; changed options replace their own line, a missing -l is
# added at the end.
memcached_conf_stream() {
  local l opts="" new r w=()
  while IFS= read -r l || [[ -n $l ]]; do [[ $l =~ ^[[:space:]]*(#|$) ]] || opts+=" $l"; done <"$1"
  new=$(memcached_args_fix "$opts" "$2")
  [[ $(echo $opts) == "$new" ]] && { cat "$1"; return; }
  local seen=" " w
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*(#|$) ]]; then echo "$l"; continue; fi
    read -r -a w <<<"$l"
    case ${w[0]} in
      -A|--enable-shutdown) echo "# $l   # disabled by cp scripts: anyone could stop memcached"; continue ;;
      -U|--udp-port|-U*|--udp-port=*) echo "-U 0"; seen+="U "; continue ;;
      -l|--listen|-l*|--listen=*) r=$(memcached_args_fix "$l" "$2"); echo "$r"; seen+="l "; continue ;;
    esac
    echo "$l"
  done <"$1"
  [[ $seen == *" l "* || $2 == yes ]] || grep -qE '^[[:space:]]*(-l|--listen)' "$1" || echo "-l 127.0.0.1"
}

# rsyslog settings (rsyslog.conf(5)): files it creates not readable by others ($FileCreateMode / fileCreateMode 0640),
# folders not writable by group or others ($DirCreateMode / dirCreateMode 0755), control characters escaped on
# receive, and with RSYSLOG_ALLOWED_SENDERS ("TCP, 127.0.0.1, 10.0.0.0/24") the $AllowedSender line for that protocol
# set to it. Arg: file. Prints the new file.
rsyslog_stream() {
  awk -v allowed="${RSYSLOG_ALLOWED_SENDERS:-}" '
    function weakf(m) { m = substr(m, length(m) - 2); return substr(m, 3, 1) != "0" || substr(m, 2, 1) ~ /[2367]/ }
    function weakd(m) { m = substr(m, length(m) - 2); return substr(m, 2, 1) ~ /[2367]/ || substr(m, 3, 1) ~ /[2367]/ }
    BEGIN { ap = allowed; sub(/[ \t]*,.*/, "", ap) }
    /^[ \t]*#/ { print; next }
    tolower($1) == "$filecreatemode" && $2 ~ /^[0-7]+$/ && weakf($2) { print "$FileCreateMode 0640"; next }
    tolower($1) == "$dircreatemode" && $2 ~ /^[0-7]+$/ && weakd($2) { print "$DirCreateMode 0755"; next }
    tolower($1) == "$escapecontrolcharactersonreceive" && tolower($2) == "off" { print $1 " on"; next }
    tolower($1) == "$allowedsender" && allowed != "" {
      p = $2; sub(/,.*/, "", p)
      if (toupper(p) == toupper(ap)) { if (!done) print "$AllowedSender " allowed; done = 1; next }
    }
    {
      line = $0
      if (match(line, /[fF]ile[cC]reate[mM]ode="[0-7]+"/)) { m = substr(line, RSTART + 16, RLENGTH - 17); if (weakf(m)) sub(/[fF]ile[cC]reate[mM]ode="[0-7]+"/, "fileCreateMode=\"0640\"", line) }
      if (match(line, /[dD]ir[cC]reate[mM]ode="[0-7]+"/)) { m = substr(line, RSTART + 15, RLENGTH - 16); if (weakd(m)) sub(/[dD]ir[cC]reate[mM]ode="[0-7]+"/, "dirCreateMode=\"0755\"", line) }
      print line
    }' "$1"
}

# tinyproxy settings (tinyproxy.conf(5)). tinyproxy_stream FILE prints FILE with: Upstream lines commented out (requests
# go straight to the sites) unless TINYPROXY_UPSTREAM_KEEP=yes; XTinyproxy off (no client address sent to sites);
# DisableViaHeader Yes; User and Group tinyproxy; a LogLevel below Connect raised to Connect; ConnectPort only 443 and
# 563 (no ConnectPort line lets CONNECT reach any port, mail servers included); with TINYPROXY_ALLOW (the README's
# networks) the Allow lines become exactly those plus 127.0.0.1 and ::1, else an Allow for the whole internet is
# commented out.
# dconf_read_as USER HOME KEY: the user's own value of a dconf key, read without writing anything into that home.
# The dconf client keeps a cache in $XDG_RUNTIME_DIR/dconf, or in ~/.cache/dconf when there is none; a temporary
# runtime folder owned by the user takes that, so an audit leaves the home as it was.
dconf_read_as() {
  local u=$1 h=$2 k=$3 t v
  t=$(mktemp -d) || return 1
  chown "$u" "$t" 2>/dev/null; chmod 700 "$t"
  v=$(timeout 10 setpriv --reuid="$(id -u "$u")" --regid="$(id -g "$u")" --init-groups env -i HOME="$h" \
        XDG_RUNTIME_DIR="$t" XDG_CACHE_HOME="$t" dconf read "$k" 2>/dev/null)
  rm -rf -- "$t"
  printf '%s' "$v"
}

# ssh_config (system or a user's ~/.ssh/config), to stdout: LocalCommand lines (a program the client runs on every
# connection) are commented out and PermitLocalCommand yes becomes no; ProxyCommand / KnownHostsCommand lines whose
# program no package installed are commented out (a ProxyCommand to a packaged ssh/nc stays).
ssh_client_stream() {
  local l k p off=""
  while IFS= read -r l || [[ -n $l ]]; do
    k=$(sed -E 's/^[[:space:]]*([A-Za-z]+).*/\1/' <<<"$l"); k=${k,,}
    if [[ $l =~ ^[[:space:]]*# ]]; then printf '%s\n' "$l"; continue; fi
    # A "Match exec" block runs its command every time ssh starts, to test the criterion: one that runs a program from
    # no package is commented out with its whole block (the next Host or Match line ends it), so the settings in it do
    # not become global.
    if [[ $k == host || $k == match ]]; then
      off=""
      if [[ $k == match && ${l,,} == *exec* ]]; then
        p=$(grep -oiE 'exec[[:space:]=]+"?[^"[:space:]]+' <<<"$l" | sed -E 's/^[Ee][Xx][Ee][Cc][[:space:]=]+"?//' | head -1)
        [[ $p == /* ]] || p=$(command -v "$p" 2>/dev/null)
        if [[ -n $p ]] && { [[ ! -e $p ]] || ! is_pkg_file "$p"; }; then off="Match exec runs ${p} (from no package)"; fi
      fi
    fi
    if [[ -n $off ]]; then printf '# disabled by cp scripts (%s): %s\n' "$off" "$l"; continue; fi
    case $k in
      localcommand) printf '# disabled by cp scripts (runs a program on every connection): %s\n' "$l"; continue ;;
      permitlocalcommand)
        if grep -qiE '(=|[[:space:]])[[:space:]]*yes[[:space:]]*$' <<<"$l"; then printf '%sPermitLocalCommand no\n' "$(sed -E 's/[^[:space:]].*//' <<<"$l")"; continue; fi ;;
      proxycommand|knownhostscommand)
        p=$(grep -oE '/[^[:space:]"'\'';|&]+' <<<"$l" | head -1)
        if [[ -n $p && -e $p ]] && ! is_pkg_file "$p"; then printf '# disabled by cp scripts (program from no package): %s\n' "$l"; continue; fi ;;
    esac
    printf '%s\n' "$l"
  done <"$1"
}

# An APT preferences file, to stdout: a stanza with a negative Pin-Priority (the packages it names never install or
# update) is commented out whole, unless every package it names is in the list $2 (the README's own pins, APT_PIN_KEEP).
apt_pref_stream() {
  awk -v keep=" $2 " '
    function flush(   i, neg, pk, n, a, all) {
      if (!nl) return
      neg = 0; pk = ""
      for (i = 1; i <= nl; i++) {
        if (L[i] ~ /^[ \t]*Pin-Priority:[ \t]*-[0-9]/) neg = 1
        if (L[i] ~ /^[ \t]*Package:/) { pk = L[i]; sub(/^[ \t]*Package:[ \t]*/, "", pk) }
      }
      all = 0
      if (neg && pk != "") { n = split(pk, a, /[ \t]+/); all = 1; for (i = 1; i <= n; i++) if (a[i] != "" && index(keep, " " a[i] " ") == 0) all = 0 }
      for (i = 1; i <= nl; i++) print ((neg && !all && L[i] !~ /^[ \t]*#/) ? "# disabled by cp scripts (blocks updates): " L[i] : L[i])
      nl = 0
    }
    /^[ \t]*$/ { flush(); print; next }
    { L[++nl] = $0 }
    END { flush() }' "$1"
}

# Radicale's config (INI), to stdout. $2 = the htpasswd file to use when [auth] has none ("" = never switch auth),
# $3 = the rights type to use ("" leaves [rights]).
#  [auth] type none/denyall -> htpasswd (with htpasswd_filename when missing); [rights] type none/authenticated -> $3;
#  [storage] hook = <command> commented out; [logging] mask_passwords off -> True; [headers] Access-Control-Allow-*
#  lines commented out (they let web pages on other sites read the calendars).
radicale_stream() {
  awk -v users="$2" -v rights="$3" '
    function low(x) { return tolower(x) }
    function sec_end() {
      if (s == "auth" && users != "" && fix_auth && !seen_hf) print "htpasswd_filename = " users
      if (s == "logging" && !seen_mp) print "mask_passwords = True"
      fix_auth = 0; seen_hf = 0; seen_mp = 0
    }
    /^[ \t]*\[/ { sec_end(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); s = low(s); if (s == "logging") had_log = 1; print; next }
    /^[ \t]*[#;]/ || !/=/ { print; next }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); kl = low(k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    s == "auth" && kl == "type" && users != "" && low(v) ~ /^(none|denyall)$/ { print "type = htpasswd"; fix_auth = 1; next }
    s == "auth" && kl == "htpasswd_filename" { seen_hf = 1 }
    s == "rights" && kl == "type" && rights != "" && low(v) ~ /^(none|authenticated)$/ { print "type = " rights; next }
    s == "storage" && kl == "hook" && v != "" { print "# disabled by cp scripts (runs a command after every change): " $0; next }
    s == "logging" && kl == "mask_passwords" { seen_mp = 1; if (low(v) ~ /^(false|no|0|off)$/) { print "mask_passwords = True"; next } }
    s == "headers" && kl ~ /^access-control-allow-/ { print "# disabled by cp scripts (other sites may read the calendars): " $0; next }
    { print }
    END { sec_end() }' "$1"
}

# lighttpd hardening, shared by Linux (/etc/lighttpd) and FreeBSD (/usr/local/etc/lighttpd); lighttpd's own docs.
# lighttpd_conf_stream FILE -> the file with:
#   server.tag naming a version -> "lighttpd" (no version for visitors);
#   dir-listing.activate / server.dir-listing "enable" -> "disable" (LIGHTTPD_DIR_LISTING=yes leaves them);
#   dir-listing.hide-dotfiles "disable" -> "enable"; server.follow-symlink "enable" -> "disable";
#   commented out: an alias.url entry that maps a web address to / or a system folder (/etc /root /home /boot /proc
#   /sys /dev /bin /sbin /lib, /usr/bin /usr/lib, /var itself and its log, lib, backups, mail and spool folders;
#   /var/www, /srv and /usr/share/doc stay), a cgi.assign that runs an extension with a shell, and the
#   status, config and statistics pages (LIGHTTPD_STATUS=yes keeps those).
lighttpd_conf_stream() {
  awk -v dirlist="${LIGHTTPD_DIR_LISTING:-no}" -v status="${LIGHTTPD_STATUS:-no}" '
    function quiet(l) { print "# disabled by cp scripts: " l }
    /^[ \t]*#/ { print; next }
    /^[ \t]*server\.tag[ \t]*:?=/ && /[0-9]/ { print "server.tag = \"lighttpd\""; next }
    dirlist !~ /^[Yy]/ && /^[ \t]*(dir-listing\.activate|server\.dir-listing)[ \t]*:?=[ \t]*"enable"/ { sub(/"enable"/, "\"disable\""); print; next }
    /^[ \t]*dir-listing\.hide-dotfiles[ \t]*:?=[ \t]*"disable"/ { sub(/"disable"/, "\"enable\""); print; next }
    /^[ \t]*server\.follow-symlink[ \t]*:?=[ \t]*"enable"/ { sub(/"enable"/, "\"disable\""); print; next }
    /^[ \t]*alias\.url[ \t]*\+?:?=/ && /=>[ \t]*"\/((etc|root|home|boot|proc|sys|dev|bin|sbin|lib(64)?|usr\/(s?bin|lib|local\/etc)|var\/(log|lib|backups|mail|spool|db|cron))(\/[^"]*)?|var\/?)?"/ { quiet($0); next }
    /^[ \t]*cgi\.assign[ \t]*\+?:?=/ && /=>[ \t]*"(\/usr)?\/bin\/(ba|da|z|k|c|tc)?sh"/ { quiet($0); next }
    status !~ /^[Yy]/ && /^[ \t]*status\.(status|config|statistics)-url[ \t]*:?=/ { quiet($0); next }
    { print }' "$1"
}
# lighttpd_harden DIR MAIN RESTART-CMD ACTIVE-CMD: the edits above in MAIN and the *.conf files lighttpd reads from
# DIR/conf-enabled (links followed: they point into conf-available) and DIR/conf.d; conf-available is left alone, lighttpd -tt -f MAIN must accept the result and lighttpd restart, or the
# files are put back. LIGHTTPD_HARDEN=no reports only.
lighttpd_harden() {
  local dir=$1 main=$2 restart=$3 active=$4 f
  local -a todo=()
  [[ -f $main ]] || return 0
  while IFS= read -r f; do
    [[ -f $f ]] || continue
    cmp -s <(lighttpd_conf_stream "$f") "$f" || todo+=("$f")
  done < <({ echo "$main"; find -L "$dir/conf-enabled" "$dir/conf.d" -name '*.conf' -type f 2>/dev/null; } | awk '!s[$0]++')
  if (( ${#todo[@]} == 0 )); then ok "lighttpd: no version shown, no folder listings, no links followed, no system folder, shell CGI or status page served"; return 0; fi
  for f in "${todo[@]}"; do
    diff "$f" <(lighttpd_conf_stream "$f") | sed -n 's/^> //p' | while IFS= read -r l; do report "lighttpd ${f##*/}: $l"; done
  done
  [[ ${LIGHTTPD_HARDEN:-yes} == [Nn][Oo] ]] && return 0
  lt_apply() {
    local bak f r; bak=$(mktemp -d) || return 1
    for f in "${todo[@]}"; do r=$(readlink -f "$f"); cp -p "$r" "$bak/$(echo "$r" | tr / _)"; backup_file "$r"; lighttpd_conf_stream "$r" >"$bak/new" && put_back "$bak/new" "$r"; done
    lt_back() { for f in "${todo[@]}"; do r=$(readlink -f "$f"); cat "$bak/$(echo "$r" | tr / _)" >"$r"; done; }
    if ! lighttpd -tt -f "$main" >/dev/null 2>&1; then echo "lighttpd -tt rejects the edited settings; restoring"; lt_back; rm -rf "$bak"; return 1; fi
    eval "$restart" >/dev/null 2>&1; sleep 1
    if ! eval "$active" >/dev/null 2>&1; then echo "lighttpd did not start; restoring"; lt_back; eval "$restart" >/dev/null 2>&1; rm -rf "$bak"; return 1; fi
    rm -rf "$bak"
  }
  fix "lighttpd: ${#todo[@]} settings file(s) hardened (lighttpd -tt checked, restart, rollback on failure)" lt_apply
}

# OpenSMTPD hardening, shared by Linux (/etc/smtpd.conf) and FreeBSD (/usr/local/etc/mail/smtpd.conf), smtpd.conf(5).
# smtpd_mda_actions FILE: the names of actions that hand mail to a program ("action X mda "/path ..."") that no
# package installed.
smtpd_mda_actions() {
  local name prog
  while read -r name prog; do
    prog=${prog#|}
    [[ $prog == /* ]] || continue
    is_pkg_file "$prog" || echo "$name"
  done < <(sed -nE 's/^[[:space:]]*action[[:space:]]+"?([^"[:space:]]+)"?[[:space:]].*\<mda[[:space:]]+"[[:space:]]*([^"[:space:]]+).*/\1 \2/p' "$1")
}
# smtpd_conf_stream FILE "ACTION ..." -> the file with these lines commented out:
#   a match rule for mail from any sender to any domain ("match from any for any", also "from src 0.0.0.0/0" or ::/0):
#   that is an open relay;
#   the named actions (programs from no package) and every match rule that uses one of them.
smtpd_conf_stream() {
  awk -v bad=" $2 " '
    function quiet(l) { print "# disabled by cp scripts: " l }
    /^[ \t]*#/ { print; next }
    /^[ \t]*action[ \t]/ { n = $2; gsub(/"/, "", n); if (index(bad, " " n " ")) { quiet($0); next } }
    /^[ \t]*match[ \t]/ {
      l = $0; gsub(/"/, "", l)
      if (match(l, /[ \t]action[ \t]+[^ \t]+/)) { a = substr(l, RSTART, RLENGTH); sub(/^[ \t]*action[ \t]+/, "", a); if (index(bad, " " a " ")) { quiet($0); next } }
      # "auth" (not "!auth" or "! auth") means the sender logged in: authenticated submission, not an open relay.
      la = l; gsub(/![ \t]*auth/, " notauth", la)
      au = (la ~ /[ \t]auth([ \t]|$)/ || la ~ /[ \t]auth[ \t]+</)
      if (!au && l ~ /[ \t]from[ \t]+(any|src[ \t]+(0\.0\.0\.0\/0|::\/0))([ \t]|$)/ && l ~ /[ \t]for[ \t]+any([ \t]|$)/) { quiet($0); next }
    }
    { print }' "$1"
}
# smtpd_harden FILE RESTART-CMD ACTIVE-CMD: the edits above (SMTPD_HARDEN=no reports only), checked with smtpd -n,
# smtpd restarted, the file put back if either fails. smtpd.conf loses write access for group and others.
smtpd_harden() {
  local f=$1 restart=$2 active=$3 bad new
  [[ -f $f ]] || return 0
  bad=$(smtpd_mda_actions "$f" | tr '\n' ' ')
  new=$(mktemp) || return 1
  smtpd_conf_stream "$f" "$bad" >"$new"
  if cmp -s "$new" "$f"; then ok "smtpd: no open relay and no mail handed to a program from no package"
  else
    diff "$f" "$new" | sed -n 's/^> # disabled by cp scripts: /  /p' | while IFS= read -r l; do report "smtpd.conf: $l"; done
    if [[ ${SMTPD_HARDEN:-yes} != [Nn][Oo] ]]; then
      sm_apply() {
        local bak; bak=$(mktemp) || return 1; cp -p "$f" "$bak"; backup_file "$f"
        put_back "$new" "$f" || { rm -f "$bak"; return 1; }
        if ! smtpd -n -f "$f" >/dev/null 2>&1; then echo "smtpd -n rejects the edited file; restoring"; cat "$bak" >"$f"; rm -f "$bak"; return 1; fi
        eval "$restart" >/dev/null 2>&1; sleep 1
        if ! eval "$active" >/dev/null 2>&1; then echo "smtpd did not start; restoring"; cat "$bak" >"$f"; eval "$restart" >/dev/null 2>&1; rm -f "$bak"; return 1; fi
        rm -f "$bak"
      }
      fix "smtpd.conf: open relay and program deliveries commented out (smtpd -n checked, restart, rollback on failure)" sm_apply
    fi
  fi
  rm -f "$new"
  local m; m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f" 2>/dev/null)
  [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#022 )) && fix "chmod go-w $f (smtpd.conf was mode $m)" chmod go-w "$f"
  return 0
}

# Dovecot hardening, shared by Linux (/etc/dovecot) and FreeBSD (/usr/local/etc/dovecot).
# dovecot_harden DIR RESTART-CMD ACTIVE-CMD. With doveconf -h as the judge:
#   no password over an unencrypted connection (disable_plaintext_auth = yes; 2.4: auth_allow_cleartext = no),
#   ssl = required, no passwords in the logs (auth_verbose_passwords / auth_debug_passwords = no), no network trusted
#   to skip those rules (login_trusted_networks empty), no anonymous mechanism, first_valid_uid at least 1000 (system
#   accounts cannot read mail), and protocols as the README says (DOVECOT_PROTOCOLS, e.g. "imap"; "" leaves it).
# A setting is changed where it is set (every file under DIR), else added to conf.d/99-cp-hardening.conf (or the
# main file when there is no conf.d); doveconf must show the new values and the service must restart, or DIR is
# restored. Also: !include / !include_try lines that read a hidden file or one outside DIR are commented out, and
# the TLS private key (ssl_key = <file) is made root's, mode 600 (640 when its group is ssl-cert, which other services
# read it through).
dovecot_harden() {
  local dir=$1 restart=$2 active=$3 dv_ver dv_plain dv_plain_want kv k want cur todo=() f inc
  dv_ver=$(dovecot --version 2>/dev/null | cut -d. -f1-2)
  dv_plain=disable_plaintext_auth; dv_plain_want=yes
  [[ $dv_ver == 2.4* || $dv_ver == 3* ]] && { dv_plain=auth_allow_cleartext; dv_plain_want=no; }
  local mech; mech=$(doveconf -h auth_mechanisms 2>/dev/null)
  local mech_want; mech_want=$(tr ' ' '\n' <<<"$mech" | grep -viE '^(anonymous)?$' | paste -sd' ' -); [[ -n $mech_want ]] || mech_want=plain
  local uid; uid=$(doveconf -h first_valid_uid 2>/dev/null)
  local list=("$dv_plain=$dv_plain_want" "ssl=required" "auth_verbose_passwords=no" "auth_debug_passwords=no" "login_trusted_networks=")
  [[ " ${mech,,} " == *" anonymous "* ]] && list+=("auth_mechanisms=$mech_want")
  # Mail stored under a system account (mail_uid, or a static userdb's uid=, e.g. vmail) needs first_valid_uid at or
  # below that UID: then it is raised only up to it, and left (with a report) when it is already there.
  local mu low=1000 u; mu=$(doveconf -h mail_uid 2>/dev/null)
  for u in $mu $(grep -rhE '^[^#]*(^|[[:space:]])uid=[A-Za-z0-9_.-]+' "$dir" 2>/dev/null | sed -E 's/#.*//' | grep -oE '(^|[[:space:]])uid=[A-Za-z0-9_.-]+' | sed -E 's/.*uid=//'); do
    [[ $u =~ ^[0-9]+$ ]] || u=$(id -u "$u" 2>/dev/null); [[ $u =~ ^[0-9]+$ ]] && (( u > 0 && u < low )) && low=$u
  done
  if [[ $uid =~ ^[0-9]+$ ]] && (( uid < low )); then list+=("first_valid_uid=$low")
  elif (( low < 1000 )) && [[ $uid =~ ^[0-9]+$ ]] && (( uid < 1000 )); then
    report "dovecot first_valid_uid = $uid left: mail is stored under UID $low (mail_uid or userdb uid=), below 1000"
  fi
  [[ -n ${DOVECOT_PROTOCOLS:-} ]] && list+=("protocols=$DOVECOT_PROTOCOLS")
  for kv in "${list[@]}"; do
    k=${kv%%=*}; want=${kv#*=}; cur=$(doveconf -h "$k" 2>/dev/null)
    case $k in
      auth_verbose_passwords) [[ $cur == no || -z $cur ]] && continue ;;
      ssl) [[ $cur == required ]] && continue ;;
      *) [[ $cur == "$want" ]] && continue ;;
    esac
    report "dovecot $k = ${cur:-unset} (want ${want:-empty})"; todo+=("$kv")
  done
  # !include lines that read a file outside the config folder, or a hidden one, are not Dovecot's own layout.
  local incs=()
  while IFS= read -r f; do
    while IFS= read -r inc; do
      local tgt=${inc#*!include}; tgt=${tgt#_try}; tgt=$(sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^"(.*)"$/\1/' <<<"$tgt")
      [[ $tgt == /* ]] || tgt=$(dirname "$f")/$tgt
      case $tgt in "$dir"/*|/usr/share/dovecot/*|/usr/local/share/dovecot/*) [[ $(basename "$tgt") == .* || $tgt == */.*/* ]] || continue ;; esac
      incs+=("$f"); report "dovecot: $f reads another settings file: ${inc#*:}"
    done < <(grep -nE '^[[:space:]]*!include(_try)?[[:space:]]' "$f")
  done < <(find "$dir" -type f \( -name '*.conf' -o -name '*.conf.ext' -o -name '*.ext' \) 2>/dev/null)
  if (( ${#todo[@]} == 0 && ${#incs[@]} == 0 )); then ok "dovecot: TLS required, no plaintext or logged passwords, no trusted networks, no anonymous logins, no stray includes"
  elif [[ ${DOVECOT_HARDEN:-yes} != [Nn][Oo] ]]; then
    dv_apply() {
      local bak kv k v f hit extra; bak=$(mktemp -d) || return 1
      extra=$dir/conf.d/99-cp-hardening.conf; [[ -d $dir/conf.d ]] || extra=$dir/dovecot.conf
      # The copy must be good before anything is changed, and before $dir is ever removed to put it back.
      tar -C / -cf "$bak/dv.tar" "${dir#/}" 2>/dev/null && tar -tf "$bak/dv.tar" >/dev/null 2>&1 ||
        { echo "could not make a readable backup of $dir; nothing changed"; rm -rf "$bak"; return 1; }
      dv_back() { tar -tf "$bak/dv.tar" >/dev/null 2>&1 || { echo "the backup of $dir is unreadable; $dir left as it is"; return 1; }
        rm -rf "$dir"; tar -C / -xf "$bak/dv.tar"; }
      for f in "${incs[@]}"; do
        backup_file "$f"
        awk -v d="$dir" '/^[ \t]*!include(_try)?[ \t]/ { t = $0; sub(/^[ \t]*!include(_try)?[ \t]+/, "", t); gsub(/"/, "", t)
               if (t !~ /^\//) { n = FILENAME; sub(/\/[^\/]*$/, "", n); t = n "/" t }
               if ((index(t, d "/") != 1 && t !~ /^\/usr(\/local)?\/share\/dovecot\//) || t ~ /\/\.[^\/]+$/ || t ~ /\/\.[^\/]+\//) { print "# disabled by cp scripts (reads a stray settings file): " $0; next } }
             { print }' "$f" >"$bak/inc" && put_back "$bak/inc" "$f"
      done
      for kv in "${todo[@]}"; do
        k=${kv%%=*}; v=${kv#*=}; hit=0
        while read -r f; do
          backup_file "$f"
          awk -v k="$k" -v v="$v" '$0 ~ "^[ \t]*" k "[ \t]*=" { i = $0; sub(/[^ \t].*$/, "", i); print i k " = " v; next } { print }' "$f" >"$bak/kv" && put_back "$bak/kv" "$f"
          hit=1
        done < <(grep -rlE "^[[:space:]]*${k}[[:space:]]*=" "$dir" 2>/dev/null)
        (( hit )) || { [[ -f $extra ]] || echo "# cp-linux-hardening: settings the README asks for" >"$extra"; nl_end "$extra"; echo "$k = $v" >>"$extra"; }
      done
      for kv in "${todo[@]}"; do
        k=${kv%%=*}; v=${kv#*=}; cur=$(doveconf -h "$k" 2>/dev/null)
        [[ $cur == "$v" || ( $k == ssl && $cur == required ) ]] || { echo "doveconf shows $k = $cur, not $v; restoring"; dv_back; rm -rf "$bak"; return 1; }
      done
      doveconf -n >/dev/null 2>&1 || { echo "doveconf -n rejects the edited settings; restoring"; dv_back; rm -rf "$bak"; return 1; }
      eval "$restart" >/dev/null 2>&1; sleep 1
      if ! eval "$active" >/dev/null 2>&1; then echo "dovecot did not start; restoring"; dv_back; eval "$restart" >/dev/null 2>&1; rm -rf "$bak"; return 1; fi
      rm -rf "$bak"
    }
    fix "dovecot: ${todo[*]}${incs:+ and stray includes} (doveconf checked, restart, rollback on failure)" dv_apply
  fi
  local key; key=$(doveconf -h ssl_key 2>/dev/null); key=${key#<}
  [[ -L $key ]] && key=$(readlink -f "$key" 2>/dev/null || realpath "$key" 2>/dev/null)
  if [[ -f $key ]]; then
    local m g; m=$(stat -c %a "$key" 2>/dev/null || stat -f %Lp "$key" 2>/dev/null); g=$(stat -c %G "$key" 2>/dev/null || stat -f %Sg "$key" 2>/dev/null)
    # A key whose group is ssl-cert (Debian's snakeoil key and others it shares) stays readable by that group: other
    # services (PostgreSQL, Exim, FreeRADIUS...) read it through ssl-cert. Only write for the group and all access
    # for others go. Any other key becomes root's 600 (Dovecot reads it as root before it drops privileges).
    if [[ $g == ssl-cert ]]; then
      dv_key_mode() { chown root "$1" && chmod g-wx,o-rwx "$1"; }
      [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#037 )) && fix "chmod g-wx,o-rwx $key, owner root (Dovecot's TLS private key was mode $m; group ssl-cert keeps read)" dv_key_mode "$key"
    else
      dv_key_mode() { chown root "$1" && chmod 600 "$1"; }
      [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#077 )) && fix "chmod 600 $key, owner root (Dovecot's TLS private key was mode $m)" dv_key_mode "$key"
    fi
  fi
  return 0
}

# minidlna.conf, to stdout: wide_links=yes -> no (it follows links out of the media folders); user=root (or a
# numeric 0) -> minidlna; with MINIDLNA_MEDIA_DIRS set, a media_dir line for any other folder (a home, /) is
# commented out. A media_dir may carry a type prefix ("V,/srv/films"): the folder after it is what counts.
# Prosody (XMPP) settings, as a stream: FILE [main] -> the file with
#  - allow_registration = false (no account can be made from a chat client)
#  - c2s_require_encryption / s2s_require_encryption = true (no plain-text client or server links)
#  - allow_unencrypted_plain_auth = false (passwords never cross an unencrypted link)
# A line that sets one of these to the unsafe value is rewritten in place, inside a VirtualHost too. In the main file
# (second argument "main") a setting that is missing everywhere is added in the global part, before the first
# VirtualHost / Component line. PROSODY_REGISTRATION="yes" keeps registration when the README wants it.
# Evidence for the player: show_text FILE [LINES] prints a short text file (or the start of a compressed or rotated
# log) under the audit's list of changed files, so the answer can be read in recon.txt without opening the file.
# Binary content, private keys, password databases and files over 64 KB (before decompressing) are skipped; lines
# are cut at 220 characters. Prints nothing (status 1) when the file is not shown.
# show_skip PATH: files the "what those files say" part of the audits leaves out because the round itself wrote them
# (this toolkit, its logs, state and reports) or the desktop session keeps them (runtime and cache files).
show_skip() {
  case $1 in
    "$CP_ROOT"/*|/root/cp-*|"${CP_STATE_DIR:-/root/cp-state}"/*|*/Desktop/Forensics-Report-*|*/cp-log-*.txt|*/cp-recon-*.txt) return 0 ;;
    */.config/ibus/*|*/.local/state/*|*/.config/pulse/*|*/.cache/*|*/.local/share/recently-used.xbel|*/.xsession-errors*) return 0 ;;
    /var/lib/PackageKit/*|/var/lib/plymouth/*|/var/lib/NetworkManager/timestamps|/var/lib/NetworkManager/seen-bssids|/var/lib/systemd/*) return 0 ;;
    /var/lib/dhcp/*|/var/lib/upower/*|/var/lib/lightdm/*|/var/lib/AccountsService/*|/var/lib/fwupd/*|/var/cache/*|/etc/resolv.conf) return 0 ;;
  esac
  return 1
}
show_text() {
  local f=$1 n=${2:-40} sz t dec=cat
  [[ -f $f && -r $f ]] || return 1
  case $f in /etc/shadow*|/etc/gshadow*|/etc/master.passwd|/etc/spwd.db|/etc/pwd.db|*/.ssh/id_*[!b]|*.key|*.pem|*.p12|*.pfx) return 1 ;; esac
  sz=$(stat -c %s -- "$f" 2>/dev/null || stat -f %z -- "$f" 2>/dev/null) || return 1
  (( sz > 0 && sz <= 65536 )) || return 1
  case $f in
    *.gz|*.Z) dec="gzip -dc" ;; *.bz2) dec="bzip2 -dc" ;; *.xz) dec="xz -dc" ;; *.zst) dec="zstd -dcq" ;;
  esac
  t=$(mktemp) || return 1
  $dec -- "$f" 2>/dev/null | head -c 131072 >"$t"
  if [[ ! -s $t ]] || ! LC_ALL=C grep -qI . "$t" || grep -q 'PRIVATE KEY-----' "$t"; then rm -f "$t"; return 1; fi
  printf '      == %s\n' "$f"
  head -n "$n" "$t" | cut -c1-220 | sed 's/^/      | /'
  (( $(wc -l <"$t") > n )) && printf '      | ... (%s more lines)\n' "$(( $(wc -l <"$t") - n ))"
  rm -f "$t"
}
prosody_stream() {
  local f=$1 main=${2:-} reg=false
  [[ ${PROSODY_REGISTRATION:-no} == [Yy][Ee][Ss] ]] && reg=true
  awk -v main="$main" -v reg="$reg" '
    function want(k) { return k == "allow_registration" ? reg : (k == "allow_unencrypted_plain_auth" ? "false" : "true") }
    BEGIN { n = split("allow_registration c2s_require_encryption s2s_require_encryption allow_unencrypted_plain_auth", K, " ") }
    { line[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) {
        l = line[i]
        if (l !~ /^[ \t]*--/) for (j = 1; j <= n; j++) {
          k = K[j]
          if (match(l, "^[ \t]*" k "[ \t]*=[ \t]*")) {
            seen[k] = 1
            v = substr(l, RLENGTH + 1); sub(/[ \t]*;?[ \t]*(--.*)?$/, "", v)
            if (v != want(k)) { ind = l; sub(/[^ \t].*$/, "", ind); l = ind k " = " want(k) "; -- was " v " (cp scripts)" }
          }
        }
        out[i] = l
        if (first == 0 && l ~ /^[ \t]*(VirtualHost|Component)[ \t]/) first = i
      }
      if (main == "main") {
        add = ""
        for (j = 1; j <= n; j++) if (!(K[j] in seen)) add = add K[j] " = " want(K[j]) "; -- added by cp scripts\n"
      }
      for (i = 1; i <= NR; i++) {
        if (i == first && add != "") { printf "%s", add; add = "" }
        print out[i]
      }
      if (add != "") printf "%s", add
    }' "$f"
}
# snapserver.conf (Snapcast), to stdout. $1 the file.
#  - [tcp] (the JSON-RPC control port, 1705) answers only this machine: bind_to_address 127.0.0.1 (SNAPSERVER_CONTROL_ANY
#    "yes" keeps it open when the README says other machines control it);
#  - [http] doc_root "/" or any folder outside /usr/share/snapserver serves files other than the web player: the
#    package's /usr/share/snapserver/snapweb;
#  - [stream] a process:// source runs a program, and a tcp:// source in server mode takes sound from any machine that
#    connects: those lines are commented out (pipe, file and the other sources stay).
snapserver_conf_stream() {
  awk -v ctlany="${SNAPSERVER_CONTROL_ANY:-no}" '
    /^[ \t]*\[/ { sec = tolower($0); gsub(/[ \t\[\]]/, "", sec); print; next }
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    sec == "tcp" && k == "bind_to_address" && tolower(ctlany) != "yes" && v !~ /^(127\.0\.0\.1|::1|localhost)$/ { print "bind_to_address = 127.0.0.1"; next }
    sec == "http" && k == "doc_root" && v !~ /^\/usr\/share\/snapserver(\/|$)/ { print "doc_root = /usr/share/snapserver/snapweb"; next }
    sec == "stream" && (k == "source" || k == "stream") && (v ~ /^process:\/\// || (v ~ /^tcp:\/\// && v !~ /mode=client/)) {
      print "# disabled by cp scripts (runs a program or takes sound from any machine): " $0; next }
    { print }' "$1"
}

# Gitea's app.ini, to stdout. $1 the file. Through ini_set_stream: [security] INSTALL_LOCK true (the installation
# page never comes back), DISABLE_GIT_HOOKS true (no server-side hooks written through the web), MIN_PASSWORD_LENGTH at
# least PASS_MINLEN; [service] DISABLE_REGISTRATION true and REQUIRE_SIGNIN_VIEW true unless GITEA_REGISTRATION /
# GITEA_PUBLIC_VIEW is "yes"; [migrations] ALLOW_LOCALNETWORKS false; [server] ENABLE_PPROF false; [webhook]
# ALLOWED_HOST_LIST external when it lets webhooks reach this machine or the local networks (*, loopback, private).
gitea_ini_stream() {
  local f=$1 sets=() cur
  sets+=("security|INSTALL_LOCK|true" "security|DISABLE_GIT_HOOKS|true")
  cur=$(awk -F= '/^[ \t]*\[/ {s=$0} s ~ /\[security\]/ && $1 ~ /^[ \t]*MIN_PASSWORD_LENGTH[ \t]*$/ {v=$2} END {gsub(/[ \t]/,"",v); print v}' "$f")
  [[ $cur =~ ^[0-9]+$ ]] && (( cur >= ${PASS_MINLEN:-12} )) || sets+=("security|MIN_PASSWORD_LENGTH|${PASS_MINLEN:-12}")
  [[ ${GITEA_REGISTRATION:-no} == [Yy][Ee][Ss] ]] || sets+=("service|DISABLE_REGISTRATION|true")
  [[ ${GITEA_PUBLIC_VIEW:-no} == [Yy][Ee][Ss] ]] || sets+=("service|REQUIRE_SIGNIN_VIEW|true")
  sets+=("migrations|ALLOW_LOCALNETWORKS|false" "server|ENABLE_PPROF|false")
  cur=$(awk -F= '/^[ \t]*\[/ {s=$0} s ~ /\[webhook\]/ && $1 ~ /^[ \t]*ALLOWED_HOST_LIST[ \t]*$/ {v=$2} END {gsub(/[ \t]/,"",v); print tolower(v)}' "$f")
  [[ $cur =~ (^|,)(\*|all|loopback|private) ]] && sets+=("webhook|ALLOWED_HOST_LIST|external")
  ini_set_stream "$f" "${sets[@]}"
}

# Firebird 3 firebird.conf, to stdout. $1 the file, $2 the folders DatabaseAccess may open (";"-separated). Active
# weak values only (the stock file leaves these commented at safe defaults, firebird.conf's own notes): Legacy_Auth
# dropped from AuthServer (plain-text-equivalent logins), WireCrypt Disabled -> Enabled, UdfAccess and
# ExternalFileAccess Full -> None (no outside libraries or files), Redirection on -> false; DatabaseAccess (default
# Full: any file on the disk can be opened as a database) -> "Restrict $2" when $2 is given.
firebird_conf_stream() {
  awk -v dirs="$2" '
    function key(l) { sub(/[ \t]*=.*/, "", l); gsub(/^[ \t]+/, "", l); return l }
    function val(l) { sub(/^[^=]*=[ \t]*/, "", l); sub(/[ \t]+$/, "", l); return l }
    /^[ \t]*#/ || !/=/ { print; next }
    { k = key($0); v = val($0) }
    k == "AuthServer" && v ~ /Legacy_Auth/ { n = split(v, a, /[ \t]*,[ \t]*/); o = ""
      for (i = 1; i <= n; i++) if (a[i] != "Legacy_Auth" && a[i] != "") o = o (o == "" ? "" : ", ") a[i]
      print "AuthServer = " (o == "" ? "Srp" : o); next }
    k == "WireCrypt" && tolower(v) == "disabled" { print "WireCrypt = Enabled"; next }
    (k == "UdfAccess" || k == "ExternalFileAccess") && tolower(v) == "full" { print k " = None"; next }
    k == "Redirection" && tolower(v) ~ /^(1|true|yes|on)$/ { print "Redirection = false"; next }
    k == "DatabaseAccess" { if (dirs != "" && v !~ /^(None|Restrict)/) { print "DatabaseAccess = Restrict " dirs; da = 1; next } da = 1 }
    { print }
    END { if (!da && dirs != "") print "DatabaseAccess = Restrict " dirs }' "$1"
}
# Firebird databases.conf, to stdout: RemoteAccess = false in the security.db block (its users and password hashes are
# then not readable over the network; the stock setting).
firebird_dbconf_stream() {
  awk '/^[ \t]*security\.db[ \t]*=/ { s = 1 } s && /^[ \t]*}/ { s = 0 }
       s && /^[ \t]*RemoteAccess[ \t]*=/ && tolower($0) !~ /=[ \t]*(false|0|no)[ \t]*$/ { sub(/=.*/, "= false") } { print }' "$1"
}
# The folders Firebird's databases live in: the data folder, every aliased path in databases.conf (no $(...) ones), and
# folders holding *.fdb files under /srv, /opt and /var/lib/firebird. FIREBIRD_DB_DIRS (";"-separated) replaces them.
firebird_db_dirs() {
  [[ -n ${FIREBIRD_DB_DIRS:-} ]] && { echo "$FIREBIRD_DB_DIRS"; return; }
  { [[ -d /var/lib/firebird/3.0/data ]] && echo /var/lib/firebird/3.0/data
    [[ -f $1 ]] && awk -F= '/^[ \t]*#/ || !/=/ {next} {v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); if (v ~ /^\// && v !~ /\$\(/) print v}' "$1" | xargs -r -n1 dirname
    find /srv /opt /var/lib/firebird -maxdepth 5 -name '*.fdb' -type f 2>/dev/null | xargs -r -n1 dirname
  } | awk 'NF && !seen[$0]++' | paste -sd';'
}

# InfluxDB 1.x influxd.conf (TOML), to stdout. $1 the file. Through ini_set_stream: [http] auth-enabled true (unless
# INFLUXDB_AUTH is "no"), pprof-enabled false (the Go profiler answers anyone on the HTTP port), flux-enabled false (a
# second query language with its own attack surface), log-enabled true (every request in the access log);
# [subscriber] insecure-skip-verify false (subscriptions check the certificate of the servers they send to). Values that
# are already right are left as they are.
# bacula_fd_stream FILE: bacula-fd.conf with every Director block whose Name is not in BACULA_DIRECTORS commented out
# (an extra director may run backups and restores of every file), and Monitor = yes set in the blocks of the names in
# BACULA_MONITORS (a monitor may only read the status). BACULA_DIRECTORS empty: no block is commented out.
# nrpe_cfg_stream FILE [MAIN]: an NRPE config (nrpe.cfg or a drop-in) with dont_blame_nrpe, allow_bash_command_substitution
# and allow_weak_random_seed set to 0, ssl_version below TLS 1.2 raised to TLSv1.2+, allowed_hosts entries that match any
# address (0.0.0.0/0, ::/0, 0.0.0.0, a bare *) dropped and, when NRPE_ALLOWED_HOSTS is set, every entry not in it or
# loopback dropped. A command[...] that passes the caller's $ARGn$ on is commented out unless NRPE_ARGS=yes. MAIN=1 adds
# ssl_version=TLSv1.2+ when the file does not set it.
# tinc reads "Key = value", "Key=value" and "Key value" alike.
TINC_AWK='
       function k(l) { sub(/^[ \t]+/, "", l); sub(/[ \t=].*/, "", l); return tolower(l) }
       function v(l) { sub(/^[ \t]*[^ \t=]+[ \t]*=?[ \t]*/, "", l); sub(/[ \t]+$/, "", l); return l }'
# tinc_conf_stream FILE STRICT: tinc.conf with KeyExpire at most 3600 (tinc's default: keys renewed every hour) and,
# when STRICT is yes, an explicit "StrictSubnets = no" set to yes (a node may only claim the subnets in its host file
# here). tinc_harden gives yes only when every node of the VPN has its host file here: with StrictSubnets, networks
# behind a node that is only known through another node are no longer reached.
tinc_conf_stream() {
  awk -v strict="${2:-no}" "$TINC_AWK"'
    /^[ \t]*#/ { print; next }
    k($0) == "strictsubnets" && tolower(v($0)) != "yes" && strict == "yes" { print "StrictSubnets = yes"; next }
    k($0) == "keyexpire" && (v($0) !~ /^[0-9]+$/ || v($0) + 0 > 3600) { print "KeyExpire = 3600"; next }
    { print }' "$1" </dev/null
}
# tinc_host_stream FILE: this node's own host file with Cipher and Digest "none" replaced (aes-256-cbc, sha256) and
# MACLength at least 4 (tinc's default), so traffic to it is encrypted and every packet checked.
tinc_host_stream() {
  awk "$TINC_AWK"'
    /^-----BEGIN/ { key = 1 } key { print; if (/^-----END/) key = 0; next }
    /^[ \t]*#/ { print; next }
    k($0) == "cipher" && tolower(v($0)) == "none" { print "Cipher = aes-256-cbc"; next }
    k($0) == "digest" && tolower(v($0)) == "none" { print "Digest = sha256"; next }
    k($0) == "maclength" && (v($0) !~ /^[0-9]+$/ || v($0) + 0 < 4) { print "MACLength = 4"; next }
    { print }' "$1" </dev/null
}
# hitch_conf_stream FILE: hitch.conf (key = value, "frontend = { ... }" and "pem-file = { ... }" blocks, # comments) with
# tls-protos limited to TLS 1.2 and 1.3 (the old "tls = on" and "ssl = on" let in TLS 1.0 and stand in its place), ciphers
# with no null, anonymous, export, RC4, DES or 3DES suite (else the Mozilla
# intermediate list), prefer-server-ciphers and syslog on, log-level at least 1. Settings that are not there stay as
# hitch's defaults. sni-nomatch-abort is only reported (hitch_harden): on, hitch refuses every client that asks for a
# name no certificate has, a check of https://localhost included.
hitch_conf_stream() {
  awk '
    /^[ \t]*#/ || !/=/ { print; next }
    {
      match($0, /^[ \t]*/); ind = substr($0, 1, RLENGTH)
      k = $0; sub(/[ \t]*=.*/, "", k); gsub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v)
      u = v; if (u ~ /^"/) { sub(/^"/, "", u); sub(/".*/, "", u) } else sub(/[ \t]*#.*/, "", u)
      if (k == "tls-protos" && u ~ /SSLv3|TLSv1\.[01]([^0-9]|$)/) { print ind "tls-protos = TLSv1.2 TLSv1.3"; next }
      if ((k == "tls" || k == "ssl") && u ~ /^(on|true|yes|1)$/) { print ind "tls-protos = TLSv1.2 TLSv1.3"; next }
      if (k == "ciphers") { n = split(u, c, ":"); bad = 0
        for (i = 1; i <= n; i++) if (c[i] !~ /^[!-]/ && toupper(c[i]) ~ /(^|[+-])(ALL|ANULL|ENULL|NULL|ADH|AECDH|RC4|3DES|DES|EXP|EXPORT|MD5|LOW)([+-]|$)/) bad = 1
        if (bad) { print ind "ciphers = \"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305\""; next } }
      if ((k == "prefer-server-ciphers" || k == "syslog") && u ~ /^(off|false|no|0)$/) { print ind k " = on"; next }
      if (k == "log-level" && u ~ /^[0-9]+$/ && u + 0 < 1) { print ind "log-level = 1"; next }
      print
    }' "$1" </dev/null
}
# hitch_key_files CONF: every file with a private key that CONF names: pem-file, cert and private-key (in a block too)
# and the files of pem-dir.
hitch_key_files() {
  local v f
  sed -E 's/^[[:space:]]*#.*//' "$1" | grep -oE '(^|[[:space:]{])(pem-file|cert|private-key|pem-dir)[[:space:]]*=[[:space:]]*("[^"]*"|[^"{[:space:]#]+)' |
    sed -E 's/^[^=]*=[[:space:]]*"?//; s/"$//; s,(.)/+$,\1,' | while IFS= read -r v; do
      for f in "$v" "$v"/*; do [[ -f $f ]] && grep -q 'PRIVATE KEY' "$f" 2>/dev/null && printf '%s\n' "$f"; done
    done | sort -u
}
# would_read USER FILE: USER still reads FILE once it is closed to other users (as its owner or through its group).
would_read() {
  local o g m; [[ $1 == root ]] && return 0
  read -r o g m < <(stat -Lc '%U %G %a' "$2"); [[ $o == "$1" ]] && (( 8#$m & 8#400 )) && return 0
  (( 8#$m & 8#040 )) && [[ " $(id -nG "$1" 2>/dev/null) " == *" $g "* ]]
}
# hitch_harden CONF: hitch_conf_stream on CONF (hitch --test must accept it), its key files closed to other users,
# hitch restarted when it ran; the file and the key files' modes are put back if it does not come back. A key file
# that hitch's own account could then not read, or that another program's settings name, is only reported.
hitch_harden() {
  local c=$1 new p pems=() modes=() m hu o what etc=()
  [[ -f $c ]] || return 0
  hu=$(systemctl show -p User --value hitch 2>/dev/null); hu=${hu:-root}   # the account it is started as (root reads the keys first)
  new=$(mktemp) || return 1; hitch_conf_stream "$c" >"$new"
  for p in /etc/*; do [[ $p == /etc/hitch ]] || etc+=("$p"); done
  while IFS= read -r p; do
    m=$(stat -Lc %a "$p"); (( 8#$m & 8#027 )) || continue
    o=$(key_other_config "$p" "${etc[@]}"); [[ -n $o ]] || o=$(key_other_config "$(readlink -f "$p")" "${etc[@]}")   # by its own name too when hitch names a link
    if ! would_read "$hu" "$p"; then report "hitch: $p (private key) can be read or changed by other users, but hitch runs as $hu and could not read it at 640 - give the file to a group of $hu, then close it"
    elif [[ -n $o ]]; then report "hitch: $p (private key) can be read or changed by other users; $o uses it too - close it by hand once that program can still read it"
    else pems+=("$p"); modes+=("$m"); fi
  done < <(hitch_key_files "$c")
  grep -Eq '^[^#]*sni-nomatch-abort[[:space:]]*=[[:space:]]*"?(off|false|no|0)' "$c" && report "hitch: $c: sni-nomatch-abort is off: a client asking for an unknown name gets the first certificate. On would refuse clients that use another name (localhost, a short name) - left"
  grep -Ev '^[[:space:]]*#' "$new" | grep -Eq '(tls-protos.*(SSLv3|TLSv1\.[01]([^0-9]|$)))' && report "hitch: $c still allows old TLS versions in a line these scripts cannot edit - set tls-protos = TLSv1.2 TLSv1.3 by hand"
  if ! cmp -s "$new" <(awk 1 "$c") && command -v hitch >/dev/null 2>&1 && ! hitch --test --config="$new" >/dev/null 2>&1; then
    report "hitch: hitch --test does not accept $c with stronger settings (does it accept the file as it is?) - its settings are left"; cp "$c" "$new"
  elif cmp -s "$new" <(awk 1 "$c"); then cp "$c" "$new"; fi
  if cmp -s "$new" "$c" && (( ${#pems[@]} == 0 )); then rm -f "$new"; ok "hitch $c: nothing more to change (TLS versions, ciphers, server order, log, key files)"; return 0; fi
  what=$(diff "$new" "$c" | sed -nE 's/^< +//p' | tr '\n' ';'); what=${what//;/; }
  for p in "${pems[@]}"; do what+="$p closed to other users; "; done
  hitch_back() { local i; files_back "$1" "$c"; for i in "${!pems[@]}"; do chmod "${modes[$i]}" "${pems[$i]}"; done; }
  hitch_fix() {
    local b; b=$(mktemp -d) || return 1; files_save "$b" "$c" || { rm -rf "$b" "$new"; return 1; }
    if cmp -s "$new" "$c"; then rm -f "$new"; else put_back "$new" "$c" || { hitch_back "$b"; rm -rf "$b"; return 1; }; fi
    for p in "${pems[@]}"; do backup_file "$(readlink -f "$p")"; chmod g-w,o-rwx "$p"; done
    if systemctl is-active --quiet hitch 2>/dev/null; then
      systemctl restart hitch 2>/dev/null; sleep 2
      if ! systemctl is-active --quiet hitch; then
        hitch_back "$b"; systemctl restart hitch 2>/dev/null; rm -rf "$b"; echo "hitch did not come back with the new settings - $c and the key files' modes put back"; return 1
      fi
    fi
    rm -rf "$b"
  }
  if forensics_gate "edit hitch's settings in $c"; then fix "hitch $c: ${what%; }" hitch_fix; fi
  rm -f "$new"
}

# fail2ban's files are ini files as Python's configparser reads them: "key = value" or "key: value", keys in any case, a
# value going on in the indented lines below it, " ;" starting a comment at the end of a line. F2B_AWK: the awk
# functions both readers below share. secs() reads a time ("600", "10m", "1h 30m"); -1 for a permanent ban, -2 when
# it cannot tell.
F2B_AWK='
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    function val(x) { sub(/[ \t]+;.*/, "", x); return trim(x) }
    function secs(x,  t, n, u, f) { x = tolower(x); gsub(/[ \t]/, "", x); if (x ~ /^-/) return -1; if (x == "") return -2; t = 0
      while (x != "") { if (!match(x, /^[0-9]+(\.[0-9]+)?/)) return -2
        n = substr(x, 1, RLENGTH); x = substr(x, RLENGTH + 1); match(x, /^[a-z]*/); u = substr(x, 1, RLENGTH); x = substr(x, RLENGTH + 1)
        f = (u == "" || u ~ /^s/) ? 1 : (u ~ /^mo/) ? 2629746 : (u ~ /^m/) ? 60 : (u ~ /^h/) ? 3600 : (u ~ /^d/) ? 86400 : (u ~ /^w/) ? 604800 : (u ~ /^y/) ? 31556952 : 0
        if (!f) return -2; t += n * f }
      return t }'
# f2b_opts FILE: "section<TAB>key<TAB>value" for every option, a value over several lines on one line.
f2b_opts() {
  awk "$F2B_AWK"'
    function flush() { if (k != "") print sec "\t" k "\t" trim(v); k = "" }
    { sub(/\r$/, ""); match($0, /^[ \t]*/); n = RLENGTH }
    /^[ \t]*([#;]|$)/ { next }
    k != "" && n > ind { v = v " " val($0); next }
    /^[ \t]*\[[^]]+\]/ { flush(); sec = $0; sub(/^[ \t]*\[/, "", sec); sub(/\].*/, "", sec); next }
    match($0, /[=:]/) { r = RSTART; flush(); k = tolower(trim(substr($0, 1, r - 1))); v = val(substr($0, r + 1)); ind = n; next }
    END { flush() }' "$1" </dev/null
}
# fail2ban_conf_stream FILE IGNOREIP DESTEMAIL SSHJAIL [BADCMDS] [STOCK] [KINDS] [SSHJAILS]: one fail2ban jail or main file with
# - ignoreip: IGNOREIP (F2B_IGNOREIP, the README's list) replaces it; without it the line stays and outside entries are
#   only reported (fail2ban_harden);                                                                    (kind ignoreip)
# - bantime and findtime raised to 600 seconds (10m) when shorter; maxretry lowered to 5 when higher, in [DEFAULT]
#   and the SSH jails (SSHJAILS, names with blanks around them; default sshd) alone: another jail's own numbers may be a
#   limit on all visits (300 pages in 5 minutes), and 5 would ban every visitor;                         (kind limits)
# - ignorecommand commented out, in the sections BADCMDS (one per line) names;                          (kind command)
# - destemail: DESTEMAIL (F2B_DESTEMAIL) replaces it; without it the line stays and is only reported;   (kind destemail)
# - dbfile :memory: or None back to /var/lib/fail2ban/fail2ban.sqlite3 (bans are forgotten at every restart); (kind dbfile)
# - enabled = false in the [sshd] jail back to true when SSHJAIL is yes (SSH is a required service).    (kind sshd)
# STOCK is the f2b_opts output of the package's jail.conf: an option of a jail other than sshd that has its value there
# stays. KINDS limits the changes to those kinds (default: all).
fail2ban_conf_stream() {
  awk -v ign="$2" -v dest="$3" -v sshjail="$4" -v badc=$'\n'"${5:-}"$'\n' -v kinds=" ${7:-ignoreip limits command destemail dbfile sshd} " -v sshj=" DEFAULT ${8:-sshd} " "$F2B_AWK"'
    function on(x) { return index(kinds, " " x " ") && (x != "limits" || index(sshj, " " sec " ")) }
    function flush(  i, new, off, t) {
      if (k != "") { v = trim(v); new = ""; off = 0; t = secs(v)
        if (sec == "DEFAULT" || sec == "sshd" || k == "ignorecommand" || !((sec "\t" k) in st) || st[sec "\t" k] != v) {
          if (k == "ignoreip" && ign != "" && v != ign && on("ignoreip")) new = "ignoreip = " ign
          else if ((k == "bantime" || k == "findtime") && t >= 0 && t < 600 && on("limits")) new = k " = 600"
          else if (k == "maxretry" && v ~ /^[0-9]+$/ && v + 0 > 5 && on("limits")) new = "maxretry = 5"
          else if (k == "ignorecommand" && index(badc, "\n" sec "\n") && on("command")) off = 1
          else if (k == "destemail" && dest != "" && v != dest && on("destemail")) new = "destemail = " dest
          else if (k == "dbfile" && tolower(v) ~ /^(:memory:|none)$/ && on("dbfile")) new = "dbfile = /var/lib/fail2ban/fail2ban.sqlite3"
          else if (k == "enabled" && sec == "sshd" && sshjail == "yes" && tolower(v) ~ /^(false|no|0|off)$/ && on("sshd")) new = "enabled = true"
        }
        if (new != "") print new
        for (i = 1; i <= nl; i++) {
          if (c[i] || (new == "" && !off)) print L[i]
          else if (off) print "# disabled by cp scripts (a program decides whom to spare): " L[i]
        }
      }
      k = ""; nl = 0 }
    m == 1 { split($0, a, "\t"); st[a[1] "\t" a[2]] = a[3]; next }
    { raw = $0; sub(/\r$/, ""); match($0, /^[ \t]*/); n = RLENGTH }
    /^[ \t]*([#;]|$)/ { if (k != "") { L[++nl] = raw; c[nl] = 1 } else print raw; next }
    k != "" && n > ind { v = v " " val($0); L[++nl] = raw; c[nl] = 0; next }
    /^[ \t]*\[[^]]+\]/ { flush(); sec = $0; sub(/^[ \t]*\[/, "", sec); sub(/\].*/, "", sec); print raw; next }
    match($0, /[=:]/) { r = RSTART; flush(); k = tolower(trim(substr($0, 1, r - 1))); v = val(substr($0, r + 1)); ind = n; nl = 1; L[1] = raw; c[1] = 0; next }
    { flush(); print raw }
    END { flush() }' m=1 "${6:-/dev/null}" m=2 "$1" </dev/null
}
# f2b_weak_now SSHJAIL STOCK SSHJAILS: what is still weak in the settings fail2ban itself puts together from all its
# files (fail2ban-client -d), one line each, a time only fail2ban can read ("1 # note", "2*30") and an address of
# F2B_IGNOREIP that is missing included; nothing when all is well or fail2ban-client cannot tell.
f2b_weak_now() {
  local o; command -v fail2ban-client >/dev/null 2>&1 || return 0
  o=$(fail2ban-client -d 2>/dev/null) && [[ -n $o ]] || return 0
  sed -E "s/^\[//; s/\]\$//; s/', '/'\t'/g; s/', ([^'])/'\t\1/g; s/'//g" <<<"$o" | awk -F'\t' -v ign=" ${F2B_IGNOREIP[*]} " -v sshjail="$1" -v sshj=" ${3:-sshd} " "$F2B_AWK"'
    function say(x) { print "jail " $2 ": " x (index(sshj, " " $2 " ") ? " - set by a file or a value these scripts cannot edit" : " - left: it is that jail\047s own value, and a limit on all visits may need it. Read it") }
    m == 1 { st[$1 "\t" $2] = $3; next }
    $1 == "add" { jail[$2] = 1 }
    $1 == "set" && $2 == "dbfile" && tolower($3) ~ /^(:memory:|none)$/ { print "dbfile = " $3 " (bans are forgotten at a restart)" }
    $1 == "set" && NF >= 4 {
      if ($3 ~ /^(bantime|findtime|maxretry)$/ && $4 ~ /\\n/) { say($3 " = " $4 " (cannot be read)"); next }
      if ($2 != "sshd" && (($2 "\t" $3) in st) && st[$2 "\t" $3] == $4) next
      if (($3 == "bantime" || $3 == "findtime") && secs($4) == -2) say($3 " = " $4 " (cannot be read)")
      else if (($3 == "bantime" || $3 == "findtime") && secs($4) >= 0 && secs($4) < 600) say($3 " = " $4)
      if ($3 == "maxretry" && $4 ~ /^[0-9]+$/ && $4 + 0 > 5) say("maxretry = " $4)
      if ($3 == "addignoreip" && ign != "  ") for (i = 4; i <= NF; i++) { got[$2, $i] = 1; if (!index(ign, " " $i " ")) print "jail " $2 ": still spares " $i " (ignoreip), which is not in F2B_IGNOREIP" }
    }
    END { if (sshjail == "yes" && !jail["sshd"]) print "the sshd jail is off"
      n = split(ign, a, " "); for (j in jail) for (i = 1; i <= n; i++) if (!((j, a[i]) in got)) print "jail " j ": does not spare " a[i] " (F2B_IGNOREIP)" }' m=1 "${2:-/dev/null}" m=2 -
}
# f2b_live: the jails the running fail2ban has set up completely (a jail whose settings failed half-way has no action).
f2b_live() {
  local j; for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ','); do
    fail2ban-client get "$j" actions 2>/dev/null | grep -q 'following actions' && echo "$j"; done
  return 0
}
# fail2ban_harden: fail2ban_conf_stream over jail.local, jail.d/*, fail2ban.local and fail2ban.d/*. A weak value in the
# package's own jail.conf / fail2ban.conf ([DEFAULT] and [sshd]) that no other file sets is overridden in
# jail.d/zz-cp-hardening.local / fail2ban.d/zz-cp-hardening.local, and F2B_IGNOREIP is written there when no file sets
# ignoreip for all jails. fail2ban-client -t must accept the result: when it does not, each
# kind of change is tried alone and only the refused ones are left. fail2ban is restarted when it ran, and the files
# put back when it does not come back with every jail it had. What is in effect afterwards is read again.
fail2ban_harden() {
  local d=/etc/fail2ban f files=() chg=() sj=no stock wstock sshj opts badc="" l a sec k v t why unk toks ov="" kinds="ignoreip limits command destemail dbfile sshd" new x ovf all
  [[ -d $d ]] || return 0
  is_protected_service ssh && sj=yes
  for f in "$d"/jail.local "$d"/jail.d/*.conf "$d"/jail.d/*.local "$d"/fail2ban.local "$d"/fail2ban.d/*.conf "$d"/fail2ban.d/*.local; do [[ -f $f ]] && files+=("$f"); done
  stock=$(mktemp) || return 1; [[ -f $d/jail.conf ]] && f2b_opts "$d/jail.conf" >"$stock"
  # what fail2ban reports as in effect is compared with the package's own values only while jail.conf still is the package's
  wstock=$stock; [[ $(dpkg-query -W -f='${Conffiles}\n' fail2ban 2>/dev/null | awk '$1 == "/etc/fail2ban/jail.conf" { print $2 }') == "$(md5sum "$d/jail.conf" 2>/dev/null | cut -d' ' -f1)" ]] || wstock=/dev/null
  # every option in the order fail2ban reads the files, a later one wins; the jails that use the sshd filter
  opts=$(for f in "$d"/jail.conf "$d"/jail.d/*.conf "$d"/jail.local "$d"/jail.d/*.local; do [[ -f $f ]] && f2b_opts "$f"; done)
  sshj="sshd $(awk -F'\t' '$2 == "filter" { v[$1] = $3 } END { for (s in v) if (s != "DEFAULT" && v[s] ~ /^sshd([[]|$)/) printf "%s ", s }' <<<"$opts")"
  # addresses and programs the README does not name are reported, never changed without its values
  for f in "${files[@]}" "$d/jail.conf"; do
    [[ -f $f ]] || continue
    while IFS=$'\t' read -r sec k v; do
      case $k in
        ignoreip) (( ${#F2B_IGNOREIP[@]} == 0 )) && for a in ${v//,/ }; do [[ $a =~ ^(127\.|::1$|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|fe80:|f[cd]|localhost$) ]] || report "fail2ban: $f [$sec] spares $a (ignoreip) - an outside address? set F2B_IGNOREIP to the README's list"; done ;;
        destemail) l=${v//[[:space:]]/}; [[ -z $F2B_DESTEMAIL && $l == *@* && $l != *@localhost && $l != *@localhost.localdomain ]] && report "fail2ban: $f [$sec] sends its reports to $l (destemail) - set F2B_DESTEMAIL to the README's address" ;;
        ignorecommand)
          v=${v//"%(fail2ban_confpath)s"/$d}; v=${v//"%(ignorecommands_dir)s"/$d/filter.d/ignorecommands}; unk=(); why=$(prog_bad_why /nonexistent "$v")
          read -ra toks <<<"$v"; for t in "${toks[@]}"; do [[ $t == /* ]] || continue; is_pkg_file "$t" && continue; unk+=("$t"); [[ -n $why ]] || why=$(prog_bad_why "$t" "$v"); done
          if [[ -n $why ]]; then badc+="$sec"$'\n'; report "fail2ban: $f [$sec] asks a program whom to spare: $v ($why)"
          elif (( ${#unk[@]} )) && [[ ${F2B_IGNORECOMMAND:-} == remove ]]; then badc+="$sec"$'\n'; report "fail2ban: $f [$sec] asks ${unk[0]} (from no package) whom to spare (ignorecommand); F2B_IGNORECOMMAND=remove, so it goes"
          elif (( ${#unk[@]} )); then report "fail2ban: $f [$sec] asks ${unk[0]} (from no package) whom to spare (ignorecommand) - read it; it may be the business's own, so it stays (F2B_IGNORECOMMAND=remove takes it out)"; fi ;;
      esac
    done < <(f2b_opts "$f")
  done
  f2b_new() { fail2ban_conf_stream "$1" "${F2B_IGNOREIP[*]}" "$F2B_DESTEMAIL" "$sj" "$badc" "$stock" "$2" "$sshj"; }   # file kinds
  for f in "${files[@]}"; do cmp -s <(f2b_new "$f" "$kinds") <(awk 1 "$f") || chg+=("$f"); done
  # ov: "jail|fail2ban<TAB>kind<TAB>section<TAB>key<TAB>value" for the override files
  for x in jail fail2ban; do
    [[ -f $d/$x.conf ]] || continue; all=$(for f in "${files[@]}"; do [[ $f == "$d/$x".* ]] && f2b_opts "$f"; done)
    for k in $kinds; do
      while IFS= read -r l; do
        IFS=$'\t' read -r sec t v <<<"$l"; grep -qF -- "$sec"$'\t'"$t"$'\t' <<<"$all" && continue
        new=$(f2b_opts <(f2b_new "$d/$x.conf" "$k") | grep -F -- "$sec"$'\t'"$t"$'\t' | tail -1); ov+="$x"$'\t'"$k"$'\t'"$sec"$'\t'"$t"$'\t'"${new##*$'\t'}"$'\n'
      done < <(diff <(f2b_opts "$d/$x.conf") <(f2b_opts <(f2b_new "$d/$x.conf" "$k")) | sed -n 's/^< //p')
    done
    if [[ $x == jail ]]; then
      (( ${#F2B_IGNOREIP[@]} )) && ! grep -q $'^DEFAULT\tignoreip\t' <<<"$opts" && ov+=$'jail\tignoreip\tDEFAULT\tignoreip\t'"${F2B_IGNOREIP[*]}"$'\n'
      # a jail with its own high maxretry that counts over [DEFAULT]'s short findtime keeps that time when [DEFAULT]'s goes up
      ov+=$(awk -F'\t' -v sshj=" $sshj " "$F2B_AWK"' $2 == "findtime" { ft[$1] = $3 } $2 == "maxretry" { mr[$1] = $3 }
        END { t = secs(ft["DEFAULT"]); if (t >= 0 && t < 600) for (s in mr) if (s != "DEFAULT" && !(s in ft) && mr[s] + 0 > 5 && !index(sshj, " " s " ")) print "jail\tlimits\t" s "\tfindtime\t" ft["DEFAULT"] }' <<<"$opts")
      [[ -z $ov || $ov == *$'\n' ]] || ov+=$'\n'
    fi
    [[ $x == jail && $sj == yes ]] && ! cat - "$stock" <<<"$all" | grep -qiE $'^sshd\tenabled\t|^DEFAULT\tenabled\t(true|yes|1|on)$' && ov+=$'jail\tsshd\tsshd\tenabled\ttrue\n'
  done
  if (( ${#chg[@]} == 0 )) && [[ -z $ov ]]; then
    x=$(f2b_weak_now "$sj" "$wstock" "$sshj"); rm -f "$stock"
    if [[ -z $x ]]; then ok "fail2ban: bantime, findtime, maxretry, dbfile and the sshd jail are as they should be"
    else while IFS= read -r l; do report "fail2ban: in effect: $l"; done <<<"$x"; fi
    return 0
  fi
  for f in "${chg[@]}"; do diff <(f2b_new "$f" "$kinds") <(awk 1 "$f") | sed -n 's/^< //p' | while IFS= read -r l; do report "fail2ban: $f: $l"; done; done
  while IFS=$'\t' read -r x k sec t v; do [[ -n $x ]] && report "fail2ban: $d/$x.conf has a weak or no value, or one a jail relies on: $d/$x.d/zz-cp-hardening.local gets [$sec] $t = $v"; done <<<"$ov"
  F2B_REFUSED=""
  fail2ban_fix() {
    local b was=0 before="" j i w good="" had=()
    b=$(mktemp -d) || return 1; files_save "$b" "${chg[@]}" "$d"/{jail,fail2ban}.d/zz-cp-hardening.local || { rm -rf "$b"; return 1; }
    for ovf in "$d"/{jail,fail2ban}.d/zz-cp-hardening.local; do [[ -f $ovf ]] && had+=("$ovf"); done
    f2b_back() { files_back "$b" "${chg[@]}" "${had[@]}"; for ovf in "$d"/{jail,fail2ban}.d/zz-cp-hardening.local; do [[ -f $b/$(tr / _ <<<"$ovf") ]] || rm -f "$ovf"; done; }
    f2b_write() { # kinds
      local n s lx; f2b_back
      for f in "${chg[@]}"; do n=$(mktemp) || return 1; f2b_new "$b/$(tr / _ <<<"$f")" "$1" >"$n" && put_back "$n" "$f" || return 1; done
      for s in jail fail2ban; do
        lx=$(awk -F'\t' -v x="$s" -v kinds=" $1 " '$1 == x && index(kinds, " " $2 " ") { print $3 "\t" $4 "\t" $5 }' <<<"$ov"); [[ -n $lx ]] || continue
        ovf=$d/$s.d/zz-cp-hardening.local; mkdir -p "$d/$s.d"
        { echo "# cp scripts: values that $s.conf has too weak"; { [[ -f $ovf ]] && f2b_opts "$ovf"; printf '%s\n' "$lx"; } | sort -s -t $'\t' -k1,1 | awk -F'\t' '$1 != p { print "[" $1 "]"; p = $1 } { print $2 " = " $3 }'; } >"$ovf.cp-new" && cat "$ovf.cp-new" >"$ovf"; rm -f "$ovf.cp-new"
      done
    }
    f2b_test() { ! command -v fail2ban-client >/dev/null 2>&1 || fail2ban-client -t >/dev/null 2>&1; }
    systemctl is-active --quiet fail2ban 2>/dev/null && { was=1; before=$(f2b_live); }
    f2b_write "$kinds" || { f2b_back; rm -rf "$b"; return 1; }
    if ! f2b_test; then
      f2b_back; if ! f2b_test; then rm -rf "$b"; echo "fail2ban-client -t refuses the settings as they were before - nothing changed"; return 1; fi
      for k in $kinds; do if f2b_write "$good $k" && f2b_test; then good+=" $k"; else F2B_REFUSED+="$k "; fi; done
      f2b_write "$good"; [[ -n $good ]] || { f2b_back; rm -rf "$b"; return 1; }
    fi
    if (( was )); then
      systemctl restart fail2ban 2>/dev/null; w=1
      for i in 1 2 3 4 5 6 7 8 9 10; do
        sleep 1; w=0; systemctl is-active --quiet fail2ban || { w=1; continue; }
        j=" $(f2b_live | tr '\n' ' ') "; while IFS= read -r l; do [[ -z $l || $j == *" $l "* ]] || w=1; done <<<"$before"; (( w )) || break
      done
      if (( w )); then f2b_back; systemctl restart fail2ban 2>/dev/null; rm -rf "$b"; echo "fail2ban did not come back with all its jails - files put back"; return 1; fi
    fi
    rm -rf "$b"
  }
  if forensics_gate "edit fail2ban's settings"; then
    fix "fail2ban: the settings reported above (${chg[*]}${ov:+ and zz-cp-hardening.local})" fail2ban_fix
    if is_apply; then
      for k in $F2B_REFUSED; do report "fail2ban-client -t refuses the change of '$k' - left as it was$([[ $k == sshd ]] && echo " (the sshd jail needs a log it can read: logpath, or backend = systemd)")"; done
      x=$(f2b_weak_now "$sj" "$wstock" "$sshj"); [[ -z $x ]] || while IFS= read -r l; do report "fail2ban: still in effect: $l"; done <<<"$x"
    fi
  fi
  rm -f "$stock"
}

# tinc_get KEY FILE...: the value of KEY's first active line.
tinc_get() { local key=$1; shift; awk -v key="${key,,}" "$TINC_AWK"' !/^[ \t]*#/ && k($0) == key { print v($0); exit }' "$@" </dev/null; }
# tinc_name FILE...: this node's name as tincd works it out: "$HOST" is the host name, every other sign than a letter
# or digit as "_". Nothing for another $VARIABLE (only tincd's own environment has it).
tinc_name() {
  local n; n=$(tinc_get Name "$@")
  if [[ $n == '$HOST' ]]; then n=$(hostname); n=${n:0:31}; n=${n//[^A-Za-z0-9]/_}; elif [[ $n == '$'* ]]; then n=""; fi
  printf '%s' "$n"
}
# dnsdist_conf_stream FILE KEEPSPOOF WHAT OFFLOGGERS: dnsdist.conf (Lua, "--" comments; a statement may go over several
# lines) with these statements commented out:
# - controlSocket(...) and webserver(...) on an address other than the machine itself (console and web API for anyone);
# - setACL/addACL that let in every address (0.0.0.0/0, ::/0, a half of all with /1); the other networks of the
#   statement stay. Without setACL dnsdist answers this machine and the private networks;
# - TeeAction (a copy of every question to another server) and remote loggers that send to an address outside the
#   private networks, with the actions that use such a logger;
# - SpoofAction to an outside address and SpoofCNAME/Raw/SVCAction (dnsdist answering a name itself) unless KEEPSPOOF is
#   yes (DNSDIST_KEEP_SPOOF, when the README wants local answers). 0.0.0.0, :: and 127.x block a name and stay.
# WHAT: "" the new file; "open" the same for the first two only; "report" a line for each statement that stays and
# should be looked at; "loggers" the names of the loggers turned off (OFFLOGGERS of the other files); "include" the
# folders of includeDirectory.
dnsdist_conf_stream() {
  awk -v keepspoof="${2,,}" -v what="${3:-}" -v off=" ${4:-} " '
    function lo(a) { return a ~ /^(\[?::1\]?(:[0-9]+)?$|127\.|localhost)/ }
    function priv(a) { return lo(a) || a ~ /^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[?f[cd][0-9a-fA-F][0-9a-fA-F]:|\[?fe80:)/ }
    # The code of a line: comments out; D is the depth of open brackets after it, INC an open --[[ comment.
    function code(l,   i, c, q, o) { o = ""; q = ""
      for (i = 1; i <= length(l); i++) { c = substr(l, i, 1)
        if (INC) { if (substr(l, i, 2) == "]]") { INC = 0; i++ }; continue }
        if (q != "") { o = o c; if (c == "\\") { i++; o = o substr(l, i, 1) } else if (c == q) q = ""; continue }
        if (substr(l, i, 4) == "--[[") { INC = 1; i += 3; continue }
        if (substr(l, i, 2) == "--") break
        if (c == "\"" || c == "\047") q = c; else if (c ~ /[({]/) D++; else if (c ~ /[)}]/) D--
        o = o c }
      return o }
    # The number of calls that stand side by side in a statement (setKey only serves the console).
    function calls(t,   i, c, d, n) { gsub(/"[^"]*"|\047[^\047]*\047/, "", t); gsub(/setKey[ \t]*\([^)]*\)/, "", t); d = n = 0
      for (i = 1; i <= length(t); i++) { c = substr(t, i, 1); if (c == "(") d++; else if (c == ")" && --d == 0) n++ }
      return n }
    function args(t, f,   i, c, d, r) { if (!match(t, f "[ \t]*\\(")) return ""; t = substr(t, RSTART + RLENGTH); d = 1; r = ""
      for (i = 1; i <= length(t); i++) { c = substr(t, i, 1); if (c ~ /[({]/) d++; else if (c ~ /[)}]/ && --d == 0) break; r = r c }
      return r }
    # The first argument as a text: a string, or a variable set to a string before; UNKNOWN when it is neither.
    function first(a) { sub(/^[ \t]+/, "", a); UNKNOWN = 0
      if (a ~ /^"[^"]*"[ \t]*(,|$)/ || a ~ /^\047[^\047]*\047[ \t]*(,|$)/) { a = substr(a, 2); sub(/["\047].*/, "", a); return a }
      sub(/[ \t]*,.*/, "", a); sub(/[ \t]+$/, "", a); if (a in VAL) return VAL[a]; UNKNOWN = 1; return "" }
    function strings(a, S,   n) { n = 0; while (match(a, /"[^"]*"|\047[^\047]*\047/)) { S[++n] = substr(a, RSTART + 1, RLENGTH - 2); a = substr(a, RSTART + RLENGTH) } return n }
    function name(t) { sub(/^[ \t]*(local[ \t]+)?/, "", t); if (t !~ /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=[^=]/) return ""; sub(/[ \t]*=.*/, "", t); return t }
    function usesoff(t,   n, i, w) { n = split(off, w, /[ \t]+/); for (i = 1; i <= n; i++) if (w[i] != "" && t ~ ("(^|[^A-Za-z0-9_])" w[i] "([^A-Za-z0-9_]|$)")) return 1; return 0 }
    function judge(t,   a, n, i, S, x, out) {
      why = look = repl = ""
      if ((x = name(t)) != "") { a = t; sub(/^[^=]*=[ \t]*/, "", a); a = first(a); if (!UNKNOWN) VAL[x] = a }
      if (t ~ /controlSocket[ \t]*\(/) { a = first(args(t, "controlSocket")); if (UNKNOWN) look = "the address of the console cannot be read here"; else if (!lo(a)) why = "console reachable from other machines" }
      else if (t ~ /(^|[^A-Za-z])webserver[ \t]*\(/) { a = first(args(t, "webserver")); if (UNKNOWN) look = "the address of the web server cannot be read here"; else if (!lo(a)) why = "web server reachable from other machines" }
      else if (t ~ /(set|add)ACL(FromFile)?[ \t]*\(/) { a = args(t, "(set|add)ACL(FromFile)?"); n = strings(a, S)
        x = first(a); if (!UNKNOWN && n == 0) { n = 1; S[1] = x }
        if (n == 0 || t ~ /ACLFromFile/) look = "the networks of this ACL cannot be read here"
        out = ""; for (i = 1; i <= n; i++) if (S[i] ~ /^[0-9A-Fa-f:.]+\/[01]$/) why = "lets in every address"; else out = out (out == "" ? "" : ", ") "\"" S[i] "\""
        if (why != "" && out != "") repl = "setACL({" out "})" }
      if (what != "open" && why == "" && look == "") {
        if (t ~ /TeeAction[ \t]*\(/) { a = first(args(t, "TeeAction")); if (UNKNOWN || (priv(a) && !lo(a))) look = "a copy of the questions goes to another server"; else if (!lo(a)) why = "sends a copy of every question to another server" }
        else if (t ~ /(newRemoteLogger|newFrameStreamTcpLogger)[ \t]*\(/) { a = first(args(t, "(newRemoteLogger|newFrameStreamTcpLogger)"))
          if (UNKNOWN) look = "the address of this logger cannot be read here"; else if (!priv(a)) { why = "sends questions to an outside server"; if ((x = name(t)) != "") { off = off x " "; if (what == "loggers") print x } } }
        else if (t ~ /(RemoteLog|DnstapLog)[A-Za-z]*Action[ \t]*\(/ && usesoff(t)) why = "sends questions to an outside server"
        else if (keepspoof != "yes" && t ~ /Spoof(CNAME|Raw|SVC)Action[ \t]*\(/) why = "answers a name with an address of its own"
        else if (keepspoof != "yes" && t ~ /SpoofAction[ \t]*\(/) { a = args(t, "SpoofAction"); n = strings(a, S); x = first(a); if (n == 0 && !UNKNOWN) { n = 1; S[1] = x }
          if (n == 0) look = "the address of this answer cannot be read here"
          for (i = 1; i <= n; i++) if (S[i] !~ /^(0\.0\.0\.0|::)$/ && !lo(S[i])) { if (priv(S[i])) look = "answers a name with an address of its own (DNSDIST_KEEP_SPOOF=yes when the README wants it)"; else why = "answers a name with an address of its own" }
          if (why != "") look = "" }
      }
      if (t ~ /(^|[^A-Za-z_])(dofile|loadfile|require)[ \t]*\(?/) look = "reads another file that is not checked"
      if (why != "" && calls(t) > 1) { look = why ", on a line with other statements"; why = repl = "" }
    }
    { L[NR] = $0 }
    END {
      for (i = 1; i <= NR; i = j + 1) {
        D = 0; t = ""
        for (j = i; j <= NR; j++) { t = t " " code(L[j]); if (D <= 0 && !INC) break }
        if (j > NR) j = NR
        judge(t)
        if (what == "include") { if (t ~ /includeDirectory[ \t]*\(/) { a = first(args(t, "includeDirectory")); if (!UNKNOWN) print a } }
        else if (what == "report") { if (look != "") { gsub(/[ \t]+/, " ", t); print look ":" t } }
        else if (what != "loggers") {
          for (n = i; n <= j; n++) print (why == "" || L[n] ~ /^[ \t]*(--.*)?$/) ? L[n] : (repl != "" ? "-- cp scripts: was " : "-- disabled by cp scripts (" why "): ") L[n]
          if (repl != "") print repl }
      }
    }' "$1" </dev/null
}

# dnsdist_harden CONF: dnsdist_conf_stream on CONF and the *.conf files of its includeDirectory folders; dnsdist
# --check-config must accept the result (else only the console, web server and ACL are closed, and the run says what is
# left); dnsdist is restarted when it ran, and the files put back if it does not come back.
dnsdist_harden() {
  local c=$1 d f l left=0 files=() chg=() ks=${DNSDIST_KEEP_SPOOF:-no} dis=""
  [[ -f $c ]] || return 0
  files=("$c"); while IFS= read -r d; do for f in "$d"/*.conf; do [[ -f $f ]] && files+=("$f"); done; done < <(dnsdist_conf_stream "$c" "$ks" include)
  for f in "${files[@]}"; do dis+=" $(dnsdist_conf_stream "$f" "$ks" loggers | tr '\n' ' ')"; done
  for f in "${files[@]}"; do
    cmp -s <(dnsdist_conf_stream "$f" "$ks" "" "$dis") "$f" || chg+=("$f")
    while IFS= read -r l; do left=1; report "dnsdist: $f: $l"; done < <(dnsdist_conf_stream "$f" "$ks" report "$dis")
  done
  if (( ${#chg[@]} == 0 )); then (( left )) || ok "dnsdist $c: console and web server only on this machine, no ACL for everyone, no copied or spoofed answers"; return 0; fi
  for f in "${chg[@]}"; do diff <(dnsdist_conf_stream "$f" "$ks" "" "$dis") "$f" | grep '^<' | while IFS= read -r d; do report "dnsdist: $f: ${d#< }"; done; done
  dnsdist_check() { ! command -v dnsdist >/dev/null 2>&1 || dnsdist --check-config -C "$c" >/dev/null 2>&1; }
  dnsdist_write() { local f; for f in "${chg[@]}"; do edit_file_with "$f" dnsdist_conf_stream "$f" "$ks" "$1" "$dis" || return 1; done; }
  dd_left=0
  dnsdist_fix() {
    local b was=0; b=$(mktemp -d) || return 1; files_save "$b" "${chg[@]}" || { rm -rf "$b"; return 1; }
    systemctl is-active --quiet dnsdist 2>/dev/null && was=1
    if ! dnsdist_write "" || ! dnsdist_check; then
      files_back "$b" "${chg[@]}"; dd_left=1
      if ! dnsdist_write open || ! dnsdist_check; then files_back "$b" "${chg[@]}"; rm -rf "$b"; dd_left=2; echo "dnsdist --check-config rejects the edited settings - files put back"; return 1; fi
    fi
    if (( was )); then
      systemctl restart dnsdist 2>/dev/null; sleep 2
      if ! systemctl is-active --quiet dnsdist; then files_back "$b" "${chg[@]}"; rm -rf "$b"; dd_left=2; systemctl restart dnsdist 2>/dev/null; echo "dnsdist did not come back with the new settings - files put back"; return 1; fi
    fi
    rm -rf "$b"
  }
  if forensics_gate "edit dnsdist's settings in $c"; then
    fix "dnsdist ${chg[*]}: open console/web server, ACL for everyone, TeeAction, outside loggers and spoofed answers off" dnsdist_fix
    case $dd_left in
      1) end_warn "dnsdist: copied questions, outside loggers and spoofed answers listed above are STILL in effect (--check-config fails without them) - take them out of $c by hand; the console, web server and ACL are closed" ;;
      2) end_warn "dnsdist: everything listed above is STILL in effect - edit $c by hand (dnsdist --check-config shows errors)" ;;
    esac
  fi
}

# tacplus_conf_stream FILE BADPROGS KEEP: tac_plus.conf with
# - "default authentication = file /etc/passwd" commented out (it lets every Unix account of the server log in to the
#   devices), but only when every user block that stays has a login of its own, or its group has: a user without one
#   logs in through that line. Another file than /etc/passwd holds device users only and stays;
# - "before/after authorization" lines whose program is in BADPROGS (newline list; no package installed it) commented
#   out;
# - with KEEP (space list, TACPLUS_USERS) every other user block commented out. "DEFAULT" (the settings of users
#   without a block) and "$enab15$" and the like (the enable passwords) are not accounts and stay.
# With WHAT=report nothing of the file is printed, only a line for each thing that stays and should be looked at.
tacplus_conf_stream() {
  TP_BAD="$2" awk -v keep=" $3 " -v what="${4:-}" '
    function bare(l) { gsub(/"[^"]*"/, "", l); sub(/#.*/, "", l); return l }            # without strings and comments
    function count(l, c) { l = bare(l); return gsub(c, "", l) }
    function val(l, w,   t) { t = l; if (!match(t, "(^|[ \t{;])" w "[ \t]*=[ \t]*")) return ""; t = substr(t, RSTART + RLENGTH)
      if (t ~ /^"/) { t = substr(t, 2); sub(/".*/, "", t) } else sub(/[ \t{}#].*/, "", t); return t }
    function on(l) { return l !~ /^[ \t]*#/ }
    { L[NR] = $0; B[NR] = 0 }
    END {
      # blocks: B[line] = block number; kind, name, own login, member
      nb = 0; cur = 0
      for (i = 1; i <= NR; i++) {
        l = L[i]
        if (!cur && on(l) && l ~ /^[ \t]*(user|group)[ \t]*=/) { cur = ++nb; kind[cur] = (l ~ /^[ \t]*user/) ? "user" : "group"; name[cur] = val(l, kind[cur]); depth = 0; seen = 0 }
        if (cur) { B[i] = cur
          if (on(l)) { if (l ~ /(^|[ \t{;])login[ \t]*=/) { login[cur] = 1; if (l ~ /login[ \t]*=[ \t]*cleartext/) clear[cur] = 1 }
            if (l ~ /(^|[ \t{;])member[ \t]*=/) member[cur] = val(l, "member")
            if (count(l, "[{]")) seen = 1; depth += count(l, "[{]") - count(l, "[}]"); if (seen && depth <= 0) cur = 0 } } }
      for (b = 1; b <= nb; b++) if (kind[b] == "group" && login[b]) glogin[name[b]] = 1
      nolog = ""; users = 0
      for (b = 1; b <= nb; b++) if (kind[b] == "user") {
        if (name[b] ~ /^\$enab.*\$$/) continue
        if (name[b] != "DEFAULT" && keep != "  " && !index(keep, " " name[b] " ")) { drop[b] = 1; continue }
        users++; if (!login[b] && !(member[b] in glogin)) nolog = nolog " " name[b]
        if (what == "report" && clear[b]) print "user " name[b] " has its password in clear text - give it a \"login = des\" one (tac_pwd)"
      }
      bad = "\n" ENVIRON["TP_BAD"] "\n"
      for (i = 1; i <= NR; i++) {
        l = L[i]; why = ""
        if (on(l)) {
          if (l ~ /^[ \t]*default[ \t]+authentication[ \t]*=/) {
            if (l !~ /=[ \t]*file[ \t]+"?\/etc\/passwd"?[ \t]*(#.*)?$/) why2 = "logs in every user of another file"
            else if (users == 0 || nolog != "") why2 = "lets every account of this server log in, and is the only login of:" (nolog == "" ? " everybody (no user blocks)" : nolog)
            else { why = "lets every account of this server log in"; why2 = "" }
            if (what == "report" && why2 != "") { t = l; sub(/^[ \t]+/, "", t); print "\"" t "\" stays: it " why2 }
          }
          if (match(l, /(before|after)[ \t]+authorization[ \t]+"?\/[^ \t"]+/)) {
            p = substr(l, RSTART, RLENGTH); sub(/^.*authorization[ \t]+"?/, "", p); if (index(bad, "\n" p "\n")) why = "runs a program from no package" }
          if (B[i] && drop[B[i]]) why = "tac_plus user not set up"
        }
        if (what != "report") print (why != "") ? "# disabled by cp scripts (" why "): " l : l
      }
    }' "$1" </dev/null
}

# tacplus_harden CONF RESTARTCMD: tacplus_conf_stream on CONF, then mode 600; RESTARTCMD (eval) restarts tac_plus
# when it was running. The file is put back when it does not come back.
tacplus_harden() {
  local c=$1 rs=$2 bad="" p keep m new left=0
  [[ -f $c ]] || return 0
  while IFS= read -r p; do
    [[ -n $p && -f $p ]] || continue
    is_pkg_file "$p" || is_protected_path "$p" || bad+="$p"$'\n'
  done < <(grep -vE '^[[:space:]]*#' "$c" | grep -oE '(before|after)[[:space:]]+authorization[[:space:]]+"?/[^[:space:]"]+' | sed -E 's/.*authorization[[:space:]]+"?//')
  keep="${TACPLUS_USERS[*]}"
  new=$(mktemp) || return 1
  tacplus_conf_stream "$c" "$bad" "$keep" >"$new"
  m=$(stat -Lc %a "$c" 2>/dev/null || stat -Lf %Lp "$c")
  while IFS= read -r p; do left=1; report "tac_plus: $c: $p"; done < <(tacplus_conf_stream "$c" "$bad" "$keep" report)
  if cmp -s "$new" "$c" && (( (8#$m & 8#077) == 0 )); then rm -f "$new"; (( left )) || ok "tac_plus $c: no default authentication, no unknown authorization program, no clear-text password, mode $m"; return 0; fi
  diff "$new" "$c" | grep '^<' | while IFS= read -r p; do report "tac_plus: $c: ${p#< }"; done
  (( (8#$m & 8#077) )) && report "tac_plus: $c is mode $m (others can read its keys and passwords)"
  [[ -z $keep ]] && report "tac_plus $c: set TACPLUS_USERS to the README's device users, and any other user block is turned off"
  tacplus_fix() {
    local b; b=$(mktemp -d) || return 1; files_save "$b" "$c" || { rm -rf "$b"; return 1; }
    put_back "$new" "$c" || { rm -rf "$b"; return 1; }
    chmod 600 "$c"
    if ! eval "$rs"; then files_back "$b" "$c"; chmod "$m" "$c"; rm -rf "$b"; eval "$rs" >/dev/null 2>&1; echo "tac_plus did not come back with the new settings - file put back"; return 1; fi
    rm -rf "$b"
  }
  if forensics_gate "edit tac_plus's settings in $c"; then fix "tac_plus $c: default authentication, unknown authorization programs and users not in TACPLUS_USERS off, mode 600" tacplus_fix; fi
  rm -f "$new"
}

# tinc_harden DIR RESTART: one tinc network folder (tinc.conf, conf.d/, hosts/, *-up/*-down scripts). tinc.conf and
# this node's host file get the streams above, private keys mode 600, script lines that run a program from no package
# are commented out, and with TINC_NODES (the README's node names) any other host file is moved to the backup folder;
# without it, or when this node's own host file is not found, the host files are only listed. RESTART is a command
# that restarts tincd when it runs and fails when it does not come back; then every file is put back. Shared by Linux
# and FreeBSD 50-services.sh.
tinc_harden() {
  local d=$1 rs=$2 tc=$1/tinc.conf name f l p n keep strict=no lack="" left=0 chg=() scr=() keys=() extra=() hosts=() conf=()
  [[ -f $tc ]] || return 0
  conf=("$tc"); for f in "$d"/conf.d/*.conf; do [[ -f $f ]] && conf+=("$f"); done
  name=$(tinc_name "${conf[@]}")
  if [[ -z $name || ! -f $d/hosts/$name ]]; then left=1; report "tinc $d: this node's own host file is not found (Name = $(tinc_get Name "${conf[@]}")) - its Cipher, Digest and MACLength are not checked, and no host file is moved aside"; fi
  for n in "${TINC_NODES[@]}"; do [[ $n == "$name" ]] || [[ -f $d/hosts/$n && -n $(tinc_get Subnet "$d/hosts/$n") ]] || lack+=" $n"; done
  (( ${#TINC_NODES[@]} )) && [[ -z $lack ]] && strict=yes
  l=$(tinc_get StrictSubnets "${conf[@]}")
  if [[ -n $l && ${l,,} != yes && $strict == no ]]; then left=1
    report "tinc $d: StrictSubnets is $l, so a node may claim any network - set it to yes by hand when every node's host file with its Subnet lines is here (${lack:+missing:$lack}${lack:-TINC_NODES is not set})"
  fi
  tinc_new() { if [[ $1 == "$d"/hosts/* ]]; then tinc_host_stream "$1"; else tinc_conf_stream "$1" "$strict"; fi; }
  for f in "${conf[@]}"; do cmp -s <(tinc_new "$f") "$f" || chg+=("$f"); done
  [[ -n $name && -f $d/hosts/$name ]] && ! cmp -s <(tinc_host_stream "$d/hosts/$name") "$d/hosts/$name" && chg+=("$d/hosts/$name")
  for f in "$d"/rsa_key.priv "$d"/ed25519_key.priv; do [[ -f $f ]] && (( 8#$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f") & 8#077 )) && keys+=("$f"); done
  for f in "$d"/tinc-up "$d"/tinc-down "$d"/host-up "$d"/host-down "$d"/subnet-up "$d"/subnet-down "$d"/hosts/*-up "$d"/hosts/*-down; do
    [[ -f $f ]] || continue
    n=0; while IFS= read -r l; do
      n=$((n+1)); [[ $l =~ ^[[:space:]]*# ]] && continue
      for p in $(grep -oE '(^|[[:space:];&|(`])/[^[:space:];&|)`"'"'"']+' <<<"$l" | sed -E 's/^[[:space:];&|(`]//'); do
        [[ -f $p && -x $p ]] || continue
        is_pkg_file "$p" || is_protected_path "$p" && continue
        scr+=("$f:$n:$p"); break
      done
    done <"$f"
  done
  for f in "$d"/hosts/*; do
    [[ -f $f ]] || continue
    [[ ${f##*/} == *-up || ${f##*/} == *-down || ${f##*/} == "$name" ]] && continue
    hosts+=("${f##*/}")
    if (( ${#TINC_NODES[@]} )) && [[ -n $name && -f $d/hosts/$name ]]; then keep=0; for n in "${TINC_NODES[@]}"; do [[ $n == "${f##*/}" ]] && keep=1; done; (( keep )) || extra+=("$f"); fi
  done
  (( ${#TINC_NODES[@]} )) || { (( ${#hosts[@]} )) && report "tinc $d: these nodes may join: ${hosts[*]} - set TINC_NODES to the README's, and any other host file is moved aside"; }
  if (( ${#chg[@]} + ${#keys[@]} + ${#scr[@]} + ${#extra[@]} == 0 )); then (( left )) || ok "tinc $d: KeyExpire, cipher and digest, private keys 600, no unknown program in its scripts"; return 0; fi
  for f in "${chg[@]}"; do diff <(tinc_new "$f") "$f" | grep '^>' | while IFS= read -r l; do report "tinc: $f: ${l#> }"; done; done
  for f in "${keys[@]}"; do report "tinc: private key $f is readable by others"; done
  for f in "${scr[@]}"; do report "tinc: ${f%%:*} line ${f#*:} runs a program from no package"; done
  for f in "${extra[@]}"; do report "tinc: host file of a node not in TINC_NODES: $f"; done
  tinc_fix() {
    local b f x; b=$(mktemp -d) || return 1
    files_save "$b" "${chg[@]}" "${extra[@]}" "${scr[@]%%:*}" || { rm -rf "$b"; return 1; }
    for f in "${chg[@]}"; do edit_file_with "$f" tinc_new "$f" || { files_back "$b" "${chg[@]}"; rm -rf "$b"; return 1; }; done
    for f in "${keys[@]}"; do backup_file "$f"; chmod 600 "$f"; done
    for f in "${scr[@]}"; do x=${f%%:*}; n=${f#*:}; n=${n%%:*}; backup_file "$x"; sed -i.cp-bak "${n}s/^/# disabled by cp scripts (runs a program from no package): /" "$x" && rm -f "$x.cp-bak"; done
    for f in "${extra[@]}"; do backup_file "$f"; rm -f "$f"; done
    if ! eval "$rs"; then
      files_back "$b" "${chg[@]}" "${extra[@]}" "${scr[@]%%:*}"
      rm -rf "$b"; eval "$rs" >/dev/null 2>&1; echo "tincd did not come back with the new settings - files put back"; return 1
    fi
    rm -rf "$b"
  }
  if forensics_gate "edit tinc's settings in $d"; then fix "tinc $d: KeyExpire <= 3600, no Cipher/Digest none, MACLength >= 4, keys 600, unknown programs in its scripts off${extra[*]:+, host files moved aside: ${extra[*]}}" tinc_fix; fi
}
# collectd_conf_stream FILE BAD SERVERS LEVEL: one collectd config file with, in <Plugin network>, Forward false, a
# Server (line or block) outside this network commented out when SERVERS (space-separated, the README's) is set and
# does not name it (with SERVERS empty it stays: collectd_outside_servers lists it), and, in a <Listen> block that has
# an AuthFile, SecurityLevel None raised to LEVEL (default Sign) or a lower level or none at all raised to the
# README's LEVEL (without an AuthFile collectd would not open the socket at all: collectd_open_listens lists those);
# in <Plugin unixsock>, SocketPerms without bits for others (0660); in <Plugin exec>, Exec and NotificationExec lines
# that run a program in BAD (newline-separated paths) commented out. collectd reads its option names in any case,
# with or without quotes, and true/yes/on alike.
COLLECTD_AWK='
    function unq(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); gsub(/"/, "", x); return x }
    function private(h) {
      h = tolower(h)
      if (h ~ /:/) return h ~ /^(::1$|f[cdf]|fe[89ab])/                      # loopback, private, multicast, link-local
      if (h ~ /^(127\.|10\.|192\.168\.|169\.254\.|2(2[4-9]|3[0-9])\.)/ || h ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) return 1
      return h ~ /\.(lan|local|internal|home\.arpa|localdomain)$/ || h !~ /\./ }
    function named(h,   i, n, S) { n = split(srv, S, /[ \t]+/); for (i = 1; i <= n; i++) if (S[i] != "" && tolower(S[i]) == tolower(h)) return 1; return 0 }
    function outside(h) { return !private(h) && !named(h) }
    function arg(l, n,   a, i) { sub(/^[ \t]*<?/, "", l); sub(/>[ \t]*$/, "", l); split(l, a, /[ \t]+/); return unq(a[n]) }
    function key(l) { if (l ~ /^[ \t]*#/) return ""; sub(/^[ \t]*/, "", l); sub(/[ \t>].*$/, "", l); return tolower(l) }
    function set(l, v,   p) { p = l; sub(/[^ \t].*$/, "", p); sub(/^[ \t]*/, "", l); sub(/[ \t].*$/, "", l); return p l " " v }
    function yes(v) { return tolower(v) ~ /^(true|yes|on)$/ }
    function track(l) { k = key(l); if (k == "<plugin") plug = tolower(arg(l, 2)); else if (k == "</plugin") plug = "" }'
collectd_conf_stream() {
  awk -v bad="$2" -v srv="$3" -v lvl="$4" "$COLLECTD_AWK"'
    function rank(v) { v = tolower(v); return v == "encrypt" ? 2 : v == "sign" ? 1 : 0 }
    BEGIN { m = split(bad, b, "\n"); for (i = 1; i <= m; i++) if (b[i] != "") B[b[i]] = 1 }
    { lines[++N] = $0 }
    END {
      for (i = 1; i <= N; i++) {
        l = lines[i]; track(l)
        if (k == "") { print l; continue }
        if (plug == "network") {
          if (inserver) { print "# disabled by cp scripts: " l; if (k == "</server") inserver = 0; continue }
          if ((k == "server" || k == "<server") && srv != "" && outside(arg(l, 2))) { print "# disabled by cp scripts (sends every reading to a server outside): " l; inserver = (k == "<server"); continue }
          if (k == "forward" && yes(arg(l, 2))) { print set(l, "false"); continue }
          if (k == "<listen") { hasauth = haslevel = 0
            for (j = i + 1; j <= N && key(lines[j]) != "</listen"; j++) { if (key(lines[j]) == "authfile") hasauth = 1; if (key(lines[j]) == "securitylevel") haslevel = 1 }
            print l; if (hasauth && !haslevel && lvl != "") print "    SecurityLevel " lvl; inlisten = 1; continue }
          if (k == "</listen") inlisten = 0
          if (inlisten && hasauth && k == "securitylevel") { want = (lvl == "") ? "Sign" : lvl
            if (rank(arg(l, 2)) < rank(want) && (lvl != "" || rank(arg(l, 2)) == 0)) { print set(l, want); continue } }
        }
        if (plug == "unixsock" && k == "socketperms" && arg(l, 2) !~ /^0?[0-7][0-7]0$/) { print set(l, "\"0660\""); continue }
        if (plug == "exec" && k ~ /^(notification)?exec$/ && (arg(l, 3) in B)) { print "# disabled by cp scripts (runs a program from no package): " l; continue }
        print l
      }
    }' "$1" </dev/null
}
# collectd_outside_servers SERVERS FILE...: the active Server lines whose host is outside this network and not named.
collectd_outside_servers() { local s=$1; shift; awk -v srv="$s" "$COLLECTD_AWK"' { track($0) } plug == "network" && (k == "server" || k == "<server") && outside(arg($0, 2)) { print FILENAME ": " $0 }' "$@" </dev/null; }
# collectd_open_listens FILE...: the <Listen> blocks and Listen lines other machines reach that check no sender (no AuthFile).
collectd_open_listens() {
  awk "$COLLECTD_AWK"' { track($0) } plug != "network" { next }
    k == "listen" && arg($0, 2) !~ /^(127\.|::1$|localhost$)/ { print FILENAME ": " $0 }
    k == "<listen" { a = 0; at = $0; h = arg($0, 2) } k == "authfile" { a = 1 }
    k == "</listen" && !a && h !~ /^(127\.|::1$|localhost$)/ { print FILENAME ": " at }' "$@" </dev/null
}
# collectd_exec_programs FILE...: the program of every active Exec/NotificationExec line, one per line.
collectd_exec_programs() { awk "$COLLECTD_AWK"' { track($0) } plug == "exec" && k ~ /^(notification)?exec$/ { v = arg($0, 3); if (v != "") print v }' "$@" </dev/null; }
# collectd_includes FILE: the files its Include lines and blocks read (a folder: its *.conf files), without FILE itself.
collectd_includes() {
  local p f; while IFS= read -r p; do
    if [[ -d $p ]]; then for f in "$p"/*.conf; do [[ -f $f ]] && echo "$f"; done
    else compgen -G "$p" | while IFS= read -r f; do [[ -f $f ]] && echo "$f"; done; fi
  done < <(awk "$COLLECTD_AWK"' { k = key($0) } k == "include" || k == "<include" { print arg($0, 2) }' "$1" </dev/null) | sort -u
}
# auditd_conf_stream FILE: auditd.conf with the settings that let records be lost put back to Debian's own values:
# write_logs yes, local_events yes, log_format not NOLOG (the old way to write nothing), flush not NONE, num_logs at
# least 5, max_log_file_action ROTATE when it would stop or ignore, space_left_action SYSLOG and
# admin_space_left_action/disk_full_action/disk_error_action SUSPEND when IGNORE (ROTATE and SYSLOG stay: with them
# auditd goes on writing), log_group
# root or adm (adm when another group may read the records), plugin_dir /etc/audit/plugins.d. log_file is never touched.
auditd_conf_stream() {
  awk '
    function kv(k, v) { print k " = " v }
    /^[ \t]*#/ || $0 !~ /=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v); u = toupper(v); k = tolower(k) }
    k == "write_logs" && u != "YES" { kv(k, "yes"); next }
    k == "local_events" && u != "YES" { kv(k, "yes"); next }
    k == "log_format" && u == "NOLOG" { kv(k, "ENRICHED"); next }
    k == "flush" && u == "NONE" { kv(k, "INCREMENTAL_ASYNC"); next }
    k == "num_logs" && (v !~ /^[0-9]+$/ || v + 0 < 5) { kv(k, 5); next }
    k == "max_log_file_action" && u != "ROTATE" && u != "KEEP_LOGS" { kv(k, "ROTATE"); next }
    k == "space_left_action" && u == "IGNORE" { kv(k, "SYSLOG"); next }
    (k == "admin_space_left_action" || k == "disk_full_action" || k == "disk_error_action") && u == "IGNORE" { kv(k, "SUSPEND"); next }
    k == "log_group" && v != "root" && v != "adm" { kv(k, "adm"); next }
    k == "plugin_dir" && v !~ /^\/etc\/audit\/plugins\.d\/?$/ { kv(k, "/etc/audit/plugins.d"); next }
    { print }' "$1" </dev/null
}
# apcupsd_conf_stream FILE: apcupsd.conf with BATTERYLEVEL and MINUTES raised to at least APCUPSD_BATTERYLEVEL and
# APCUPSD_MINUTES (defaults 5 and 3, Debian's own: 0 means it never shuts the machine down before the battery dies),
# SCRIPTDIR back to /etc/apcupsd (apccontrol runs every event script from that folder as root) and NISIP, the address
# its status server listens on, set to APCUPSD_NISIP (default 127.0.0.1); a file without NISIP gets the line, because
# apcupsd then listens on every address. Other settings the file does not have are left out.
apcupsd_conf_stream() {
  awk -v bl="${APCUPSD_BATTERYLEVEL:-5}" -v mi="${APCUPSD_MINUTES:-3}" -v nis="${APCUPSD_NISIP:-127.0.0.1}" '
    /^[ \t]*#/ || NF < 2 { print; next }
    { k = toupper($1); v = $2 }
    k == "BATTERYLEVEL" && (v !~ /^[0-9]+$/ || v + 0 < bl + 0) { print "BATTERYLEVEL " bl; next }
    k == "MINUTES" && (v !~ /^[0-9]+$/ || v + 0 < mi + 0) { print "MINUTES " mi; next }
    k == "SCRIPTDIR" && v !~ /^\/etc\/apcupsd\/?$/ { print "SCRIPTDIR /etc/apcupsd"; next }
    k == "NISIP" { ip = 1 }
    k == "NISIP" && v != nis { print "NISIP " nis; next }
    { print }
    END { if (!ip && nis != "0.0.0.0") print "NISIP " nis }' "$1" </dev/null
}
# mpd_conf_stream FILE: mpd.conf with follow_outside_symlinks and zeroconf_enabled "no", max_connections at most
# MPD_MAX_CONNECTIONS (default 100, MPD's own), user "mpd" instead of root when the account exists, and, when a password
# line gives clients their rights, default_permissions "read" for clients without the password (MPD_DEFAULT_PERMISSIONS).
# Only top-level lines are changed (not those inside audio_output { } blocks); missing ones are added at the end.
mpd_conf_stream() {
  local mu=""; id mpd >/dev/null 2>&1 && mu=mpd
  awk -v mu="$mu" -v maxc="${MPD_MAX_CONNECTIONS:-100}" -v perm="${MPD_DEFAULT_PERMISSIONS:-read}" '
    function key(l) { sub(/^[ \t]+/, "", l); sub(/[ \t].*/, "", l); return l }
    function val(l) { if (match(l, /"[^"]*"/)) return substr(l, RSTART + 1, RLENGTH - 2); return "" }
    { lines[++n] = $0 }
    /\{[ \t]*$/ { depth++ } /^[ \t]*\}/ { depth-- }
    depth == 0 && $0 !~ /^[ \t]*#/ && key($0) == "password" { haspw = 1 }
    END {
      depth = 0
      for (i = 1; i <= n; i++) {
        l = lines[i]
        if (l ~ /\{[ \t]*$/) { depth++; print l; continue }
        if (l ~ /^[ \t]*\}/) { depth--; print l; continue }
        if (depth > 0 || l ~ /^[ \t]*#/) { print l; continue }
        k = key(l); v = val(l)
        if (k == "follow_outside_symlinks" || k == "zeroconf_enabled") { seen[k] = 1; if (v != "no") l = k " \"no\"" }
        else if (k == "max_connections") { seen[k] = 1; if (v !~ /^[0-9]+$/ || v + 0 > maxc + 0) l = k " \"" maxc "\"" }
        else if (k == "user") { seen[k] = 1; if (mu != "" && v == "root") l = "user \"" mu "\"" }
        else if (k == "default_permissions" && haspw) { seen[k] = 1; if (v != perm) l = k " \"" perm "\"" }
        print l
      }
      if (!seen["follow_outside_symlinks"]) print "follow_outside_symlinks \"no\""
      if (!seen["zeroconf_enabled"]) print "zeroconf_enabled \"no\""
      if (haspw && !seen["default_permissions"]) print "default_permissions \"" perm "\""
    }' "$1"
}

nrpe_cfg_stream() {
  awk -v main="${2:-0}" -v keep=" ${NRPE_ALLOWED_HOSTS[*]} " -v args="${NRPE_ARGS:-no}" '
    function k(l) { sub(/^[ \t]+/, "", l); sub(/[ \t]*=.*/, "", l); return l }
    /^[ \t]*#/ || !/=/ { print; next }
    { key = k($0) }
    key == "dont_blame_nrpe" || key == "allow_bash_command_substitution" || key == "allow_weak_random_seed" {
      if ($0 !~ /=[ \t]*0[ \t]*$/) $0 = key "=0"; print; next }
    key == "ssl_version" { seen = 1; v = $0; sub(/^[^=]*=[ \t]*/, "", v)
      if (v !~ /^TLSv1\.[23]\+?$/) $0 = "ssl_version=TLSv1.2+"; print; next }
    key == "allowed_hosts" { v = $0; sub(/^[^=]*=[ \t]*/, "", v); n = split(v, h, /[ \t]*,[ \t]*/); out = ""
      for (i = 1; i <= n; i++) {
        if (h[i] == "" || h[i] ~ /^(0\.0\.0\.0(\/0)?|::\/0|\*)$/) continue
        if (keep != "  " && index(keep, " " h[i] " ") == 0 && h[i] !~ /^(127\.0\.0\.1|::1|localhost)$/) continue
        out = out (out == "" ? "" : ",") h[i] }
      print "allowed_hosts=" out; next }
    key ~ /^command\[/ && args != "yes" && $0 ~ /\$ARG[0-9]+\$/ { print "# disabled by cp scripts: " $0; next }
    { print }
    END { if (main == 1 && !seen) print "ssl_version=TLSv1.2+" }' "$1"
}

bacula_fd_stream() {
  awk -v keep=" ${BACULA_DIRECTORS[*]} " -v mons=" ${BACULA_MONITORS[*]} " '
    function flush(   i, drop, ismon, hasmon) {
      drop = (keep != "  " && index(keep, " " name " ") == 0)
      ismon = (mons != "  " && index(mons, " " name " ") > 0)
      for (i = 1; i <= n; i++) {
        l = buf[i]
        if (drop) { print "# disabled by cp scripts: " l; continue }
        if (ismon && tolower(l) ~ /^[ \t]*monitor[ \t]*=/) { if (tolower(l) !~ /=[ \t]*yes[ \t]*$/) l = "  Monitor = yes"; hasmon = 1 }
        if (ismon && i == n && !hasmon) print "  Monitor = yes"
        print l
      }
      n = 0; name = ""; inb = 0
    }
    !inb && tolower($0) ~ /^[ \t]*director[ \t]*\{/ { inb = 1; n = 0 }
    inb {
      buf[++n] = $0
      if (tolower($0) ~ /^[ \t]*name[ \t]*=/) { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[" \t]/, "", v); name = v }
      if ($0 ~ /^[ \t]*\}/) flush()
      next
    }
    { print }
    END { if (inb) flush() }' "$1"
}

influx_conf_stream() {
  local f=$1 sets=() kv
  for kv in "http|pprof-enabled|false" "http|flux-enabled|false" "http|log-enabled|true" "subscriber|insecure-skip-verify|false"; do sets+=("$kv"); done
  [[ ${INFLUXDB_AUTH:-yes} == [Nn][Oo] ]] || sets=("http|auth-enabled|true" "${sets[@]}")
  # Only sections the file has, and keys with another value there, are changed; [http] is added when missing.
  local want=() s k v cur
  for kv in "${sets[@]}"; do
    IFS='|' read -r s k v <<<"$kv"
    cur=$(awk -v s="$s" -v k="$k" '/^[ \t]*\[/ {c=$0; gsub(/^[ \t]*\[+|\]+[ \t]*$/,"",c)} c==s {kk=$0; sub(/[ \t]*=.*/,"",kk); gsub(/^[ \t]+/,"",kk); if (kk==k && $0 !~ /^[ \t]*#/) {vv=$0; sub(/^[^=]*=[ \t]*/,"",vv); sub(/[ \t]*#.*$/,"",vv); print vv}}' "$f" | tail -1)
    [[ ${cur,,} == "$v" ]] || want+=("$kv")
  done
  if (( ${#want[@]} )); then ini_set_stream "$f" "${want[@]}"; else cat "$f"; fi
}

# A Gitea custom template line that loads a script, style or frame from another server (every page would run it), to
# stdout with such lines removed. $1 the template.
gitea_template_stream() { grep -viE '<(script|link|iframe)[^>]*(src|href)=["'"'"']?(https?:)?//' "$1"; }

# thttpd.conf, to stdout. $1 the file, $2 the web folder to serve when dir= is / (the whole disk).
#  - dir=/ becomes dir=$2; nochroot becomes chroot (thttpd locks itself inside its folder);
#  - cgipat keeps only patterns under /cgi-bin/ (a pattern like **.sh runs any script anywhere as a program); none
#    left becomes /cgi-bin/*;
#  - logfile=/dev/null (no record of any request) becomes THTTPD_LOG (default /var/log/thttpd.log);
#  - user=root becomes www.
thttpd_stream() {
  awk -v web="$2" -v logf="${THTTPD_LOG:-/var/log/thttpd.log}" '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    /^[ \t]*(#|$)/ { print; next }
    { l = trim($0); k = l; sub(/=.*/, "", k); v = (l ~ /=/) ? l : ""; sub(/^[^=]*=/, "", v); v = trim(v) }
    k == "dir" && v ~ /^\/+$/ && web != "" { print "dir=" web; next }
    l == "nochroot" { print "chroot"; next }
    k == "cgipat" { n = split(v, pa, /\|/); out = ""
      for (i = 1; i <= n; i++) if (pa[i] ~ /^\/cgi-bin\//) out = out (out == "" ? "" : "|") pa[i]
      if (out == "") out = "/cgi-bin/*"
      if (out != v) { print "cgipat=" out; next } }
    k == "logfile" && v ~ /^\/dev\/null$/ { print "logfile=" logf; next }
    k == "user" && v == "root" { print "user=www"; next }
    { print }' "$1"
}

# Netatalk's afp.conf, to stdout. $1 the file.
#  - "uam list" loses uams_guest.so (anyone in as guest) and uams_clrtxt.so (passwords in plain text); uams_dhx2.so
#    is left (or put in, if nothing else is left);
#  - "save password = yes" becomes no (Macs keep the password in their keychain), "follow symlinks = yes" becomes no
#    (a link out of the shared folder is followed);
#  - "admin group" is commented out unless its value is NETATALK_ADMIN_GROUP (members act as root on every volume);
#  - "hosts allow" with 0.0.0.0/0 (any address) becomes NETATALK_HOSTS_ALLOW, or is commented out when that is empty;
#    with NETATALK_HOSTS_ALLOW set and no "hosts allow" in [Global], one is added there;
#  - a volume section whose "path" is / (the whole disk) is commented out from its header to the next section.
afp_conf_stream() {
  awk -v hosts="${NETATALK_HOSTS_ALLOW:-}" -v admin="${NETATALK_ADMIN_GROUP:-}" '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    function key(l,  k) { k = l; sub(/=.*/, "", k); return tolower(trim(k)) }
    function val(l,  v) { v = l; sub(/^[^=]*=/, "", v); return trim(v) }
    FNR == NR { if ($0 ~ /^[ \t]*\[/) { sec = tolower(trim($0)) }
                else if ($0 !~ /^[ \t]*[#;]/ && $0 ~ /=/) { if (key($0) == "path" && val($0) ~ /^\/+$/ && sec != "[global]") root[sec] = 1
                  if (sec == "[global]" && key($0) == "hosts allow") hh = 1 }
                next }
    function flush_hosts() { if (inglobal && hosts != "" && !hh && !added) { print "hosts allow = " hosts; added = 1 } }
    /^[ \t]*\[/ { flush_hosts(); sec = tolower(trim($0)); inglobal = (sec == "[global]"); off = (sec in root)
                   if (off) { print "# disabled by cp scripts (a volume that shares the whole disk): " $0; next } print; next }
    off { print ($0 ~ /^[ \t]*$/ ? $0 : "# disabled by cp scripts (a volume that shares the whole disk): " $0); next }
    /^[ \t]*[#;]/ || !/=/ { print; next }
    { k = key($0); v = val($0) }
    k == "uam list" { n = split(v, u, /[ \t,]+/); out = ""
      for (i = 1; i <= n; i++) if (u[i] != "" && u[i] !~ /^uams_(guest|clrtxt)(\.so)?$/) out = out (out == "" ? "" : " ") u[i]
      if (out == "") out = "uams_dhx2.so"
      if (out != v) { print "uam list = " out; next } }
    k == "save password" && tolower(v) ~ /^(yes|true|1)$/ { print "save password = no"; next }
    k == "follow symlinks" && tolower(v) ~ /^(yes|true|1)$/ { print "follow symlinks = no"; next }
    k == "admin group" && v != admin { print "# disabled by cp scripts (its members act as root on every volume): " $0; next }
    k == "hosts allow" && v ~ /(^|[ ,])0\.0\.0\.0\/0([ ,]|$)/ {
      if (hosts != "") print "hosts allow = " hosts; else print "# disabled by cp scripts (every address allowed): " $0; next }
    { print }
    END { flush_hosts() }' "$1" "$1"
}

# A PowerDNS Recursor settings file (recursor.conf or a file in its include-dir), to stdout. $1 the file.
#  - allow-from with 0.0.0.0/0 or ::/0 (answers the whole internet) becomes PDNS_ALLOW_FROM (default the Recursor's own
#    private-network list);
#  - dnssec=off becomes process; quiet=no becomes yes (no log of every name looked up); a version-string with a number
#    becomes "anonymous";
#  - webserver=yes becomes no unless PDNS_WEBSERVER="yes"; webserver-address not on this machine becomes 127.0.0.1,
#    webserver-allow-from with 0.0.0.0/0 or ::/0 becomes "127.0.0.1, ::1";
#  - a forward-zones / forward-zones-recurse entry that sends a zone to a public address (a name server not on the
#    local networks) is dropped unless its zone is in PDNS_FORWARD_KEEP; entries to private addresses stay.
pdns_recursor_stream() {
  awk -v allow="${PDNS_ALLOW_FROM:-127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 192.168.0.0/16, 172.16.0.0/12, ::1/128, fc00::/7, fe80::/10}" \
      -v web="${PDNS_WEBSERVER:-no}" -v keep=" ${PDNS_FORWARD_KEEP[*]} " '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    function private(t) { t = trim(t); sub(/^\[/, "", t); sub(/\](:[0-9]+)?$/, "", t); if (t !~ /:.*:/) sub(/:[0-9]+$/, "", t)
      return t ~ /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/ || t ~ /^(::1$|[fF][cdCD]|[fF][eE]80:)/ || t == "localhost" }
    /^[ \t]*(#|$)/ { print; next }
    { k = $0; sub(/^[ \t]*/, "", k); sub(/[ \t]*=.*/, "", k); v = $0; sub(/^[^=]*=/, "", v); v = trim(v); kk = k; sub(/^\+/, "", kk) }
    kk == "allow-from" && v ~ /(^|[ ,])(0\.0\.0\.0\/0|::\/0)([ ,]|$)/ { print "# changed by cp scripts (answered every address): " $0; print "allow-from=" allow; next }
    kk == "dnssec" && v == "off" { print "# changed by cp scripts (DNSSEC was not checked): " $0; print "dnssec=process"; next }
    kk == "quiet" && v ~ /^(no|off|false)$/ { print "quiet=yes"; next }
    kk == "version-string" && v ~ /[0-9]/ { print "# changed by cp scripts (told everyone the version): " $0; print "version-string=anonymous"; next }
    kk == "webserver" && v ~ /^(yes|on|true)$/ && tolower(web) != "yes" { print "webserver=no"; next }
    kk == "webserver-address" && v !~ /^(127\.0\.0\.1|::1|localhost)$/ { print "webserver-address=127.0.0.1"; next }
    kk == "webserver-allow-from" && v ~ /(^|[ ,])(0\.0\.0\.0\/0|::\/0)([ ,]|$)/ { print "webserver-allow-from=127.0.0.1, ::1"; next }
    kk ~ /^forward-zones(-recurse)?$/ {
      n = split(v, e, /,/); out = ""; drop = 0
      for (i = 1; i <= n; i++) { z = trim(e[i]); if (z == "") continue; zone = z; sub(/=.*/, "", zone); zone = trim(zone); sub(/\.$/, "", zone)
        t = z; sub(/^[^=]*=/, "", t); m = split(t, ts, /;/); pub = 0
        for (j = 1; j <= m; j++) if (trim(ts[j]) != "" && !private(ts[j])) pub = 1
        if (pub && index(keep, " " zone " ") == 0) drop = 1; else out = out (out == "" ? "" : ", ") z }
      if (!drop) { print; next }
      print "# disabled by cp scripts (a zone sent to a name server outside the local networks): " $0
      if (out != "") print k "=" out
      next }
    { print }' "$1"
}

# torrc, to stdout. $1 the file. Tor's own defaults are the safe ones, so a line that turns one off goes:
#  - SafeLogging 0, ConnectionPadding 0 / ReducedConnectionPadding 1, DisableDebuggerAttachment 0 are commented out;
#    SafeSocks 1 is set (refuses SOCKS requests that leak which names are looked up; TOR_SAFESOCKS="no" leaves it);
#  - HTTPTunnelPort lines (a web proxy for any program) are commented out unless TOR_HTTP_TUNNEL="yes";
#  - ControlPort / ControlSocket with no HashedControlPassword and no CookieAuthentication 1 are commented out (anyone
#    who reaches it controls Tor), and so is one that listens on anything but this machine;
#  - Bridge lines and UseBridges 1 are commented out unless TOR_BRIDGES="yes" (a bridge chosen by someone else sees
#    every connection);
#  - "SocksPolicy accept *" is commented out; with TOR_SOCKS_ALLOW ("10.58.0.0/16 ...") those networks are accepted and
#    everything else rejected ("SocksPolicy reject *") when the SocksPort listens on more than this machine.
torrc_stream() {
  awk -v allow="${TOR_SOCKS_ALLOW[*]}" -v tunnel="${TOR_HTTP_TUNNEL:-no}" -v bridges="${TOR_BRIDGES:-no}" -v safesocks="${TOR_SAFESOCKS:-yes}" '
    function key(l,  k) { k = l; sub(/^[ \t]+/, "", k); sub(/[ \t].*/, "", k); return tolower(k) }
    function val(l,  v) { v = l; sub(/^[ \t]*[^ \t]+[ \t]*/, "", v); sub(/[ \t]*#.*/, "", v); return v }
    FNR == NR { if ($0 !~ /^[ \t]*#/) { k = key($0); v = val($0)
                  if (k == "hashedcontrolpassword" || (k == "cookieauthentication" && v == "1")) auth = 1
                  if (k == "socksport" && v !~ /^(0|auto)([ \t]|$)/ && v !~ /^(127\.|localhost|\[::1\]|unix:)/ && v !~ /^[0-9]+([ \t]|$)/) wide = 1
                  if (k == "sockspolicy" && v ~ /reject[ \t]+\*/) hasreject = 1
                  if (k == "safesocks") hassafe = 1 }
                next }
    /^[ \t]*#/ || /^[ \t]*$/ { print; next }
    { k = key($0); v = val($0) }
    k == "safelogging" && v == "0" { print "# disabled by cp scripts (Tor keeps addresses out of its logs by default): " $0; next }
    k == "connectionpadding" && v == "0" { print "# disabled by cp scripts (padding against traffic analysis is on by default): " $0; next }
    k == "reducedconnectionpadding" && v == "1" { print "# disabled by cp scripts (full padding): " $0; next }
    k == "disabledebuggerattachment" && v == "0" { print "# disabled by cp scripts (no debugger may attach to Tor): " $0; next }
    k == "safesocks" && v == "0" && tolower(safesocks) != "no" { print "SafeSocks 1"; next }
    k == "httptunnelport" && tolower(tunnel) != "yes" && v != "0" { print "# disabled by cp scripts (HTTP tunnel port: a web proxy for any program): " $0; next }
    (k == "controlport" || k == "controlsocket") && v != "0" && (!auth || (k == "controlport" && v !~ /^(127\.|localhost|\[::1\]|unix:)/ && v !~ /^[0-9]+$/ && v !~ /^auto$/)) {
      print "# disabled by cp scripts (a control port with no password, or open to other machines): " $0; next }
    (k == "bridge" || (k == "usebridges" && v == "1")) && tolower(bridges) != "yes" { print "# disabled by cp scripts (a bridge the README did not choose): " $0; next }
    k == "sockspolicy" && v ~ /^accept[ \t]+\*([ \t]|$)/ { print "# disabled by cp scripts (every address may use the SOCKS port): " $0; next }
    { print }
    END { if (tolower(safesocks) != "no" && !hassafe) print "SafeSocks 1"
          if (wide && !hasreject && allow != "") { n = split(allow, a, /[ \t]+/); for (i = 1; i <= n; i++) if (a[i] != "") print "SocksPolicy accept " a[i]; print "SocksPolicy reject *" } }' "$1" "$1"
}

# saned.conf (the SANE network scanner daemon's access list), to stdout. $1 the file. A "+" line lets every host scan,
# and 0.0.0.0/0 or ::/0 is every address: those lines are commented out; the README's networks and data_portrange stay.
saned_conf_stream() {
  awk '/^[ \t]*#/ { print; next }
    { v = $0; gsub(/^[ \t]+|[ \t]+$/, "", v) }
    v == "+" || v ~ /^(0\.0\.0\.0\/0|::\/0|\[::\]\/0)$/ { print "# disabled by cp scripts (every host may scan): " $0; next }
    { print }' "$1"
}

# net.conf of the SANE "net" backend, to stdout. $1 the file. Each host line makes every scan program on this machine
# look for scanners on that host, so a host the README does not name (SANE_NET_KEEP) is commented out; the machine
# itself and the connect_timeout setting stay.
sane_net_stream() {
  awk -v keep=" ${SANE_NET_KEEP[*]} localhost 127.0.0.1 ::1 [::1] " '/^[ \t]*#/ || /^[ \t]*$/ { print; next }
    { v = $0; gsub(/^[ \t]+|[ \t]+$/, "", v) }
    v ~ /^connect_timeout[ \t]*=/ { print; next }
    index(keep, " " v " ") == 0 { print "# disabled by cp scripts (a scanner host the README does not name): " $0; next }
    { print }' "$1"
}

minidlna_stream() {
  awk -v keep=" ${MINIDLNA_MEDIA_DIRS[*]} " '
    function norm(p) { sub(/\/+$/, "", p); return p == "" ? "/" : p }
    /^[ \t]*#/ { print; next }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    k == "wide_links" && tolower(v) ~ /^(yes|true|1|on)$/ { print "wide_links=no"; next }
    k == "user" && (v == "root" || v ~ /^0(:|$)/) { print "user=minidlna"; next }
    k == "media_dir" && keep != "  " {
      d = v; if (d ~ /^[AVPavp]+,/) sub(/^[^,]*,/, "", d)
      if (index(keep, " " norm(d) " ") == 0) { print "# disabled by cp scripts (not a media folder the README names): " $0; next } }
    { print }' "$1"
}

# netdata (/etc/netdata/netdata.conf), to stdout. $1 the file.
#  - [global]/[web] "run as user" root becomes netdata (the package's own account);
#  - [web] "allow connections from" and "allow dashboard from": a bare "*" (every address) becomes NETDATA_ALLOW
#    (default: this machine and the private ranges); "allow management from" and "allow netdata.conf from" become
#    "localhost" (netdata's own default for management);
#  - [directories] "plugins": only the package's plugins.d and /etc/netdata/custom-plugins.d stay, so a hidden or other
#    folder is no longer searched for plugins.
# "default port", "bind to" and everything else stay.
netdata_conf_stream() {
  awk -v allow="${NETDATA_ALLOW:-localhost 10.* 192.168.* 172.16.* 172.17.* 172.18.* 172.19.* 172.2* 172.30.* 172.31.*}" '
    function key(l,   k) { k = l; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); return tolower(k) }
    function val(l,   v) { v = l; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); return v }
    function ind(l,   i) { i = l; sub(/[^ \t].*/, "", i); return i }
    /^[ \t]*\[/ { sec = tolower($0); gsub(/[ \t\[\]]/, "", sec); print; next }
    /^[ \t]*#/ || !/=/ { print; next }
    {
      k = key($0); v = val($0)
      if (k == "run as user" && v == "root") { print ind($0) "run as user = netdata"; next }
      if (sec == "web" && (k == "allow connections from" || k == "allow dashboard from") && (" " v " ") ~ / \* /) {
        print ind($0) k " = " allow; next }
      if (sec == "web" && (k == "allow management from" || k == "allow netdata.conf from") && v != "localhost") {
        print ind($0) k " = localhost"; next }
      if (sec == "directories" && k == "plugins") {
        n = split(v, a, /[ \t]+/); out = ""
        for (i = 1; i <= n; i++) { d = a[i]; gsub(/"/, "", d)
          if (d == "/usr/lib/netdata/plugins.d" || d == "/usr/libexec/netdata/plugins.d" || d == "/etc/netdata/custom-plugins.d")
            out = out (out == "" ? "" : " ") "\"" d "\"" }
        if (out == "") out = "\"/usr/lib/netdata/plugins.d\""
        print ind($0) "plugins = " out; next }
      print
    }' "$1"
}
# netdata stream.conf, to stdout: an API key section ([UUID]) with "enabled = yes" accepts metrics streamed from any
# machine that knows the key; it becomes "enabled = no" unless the key is in NETDATA_STREAM_KEYS. The [stream] section
# (sending to a parent) stays.
netdata_stream_stream() {
  awk -v keep=" ${NETDATA_STREAM_KEYS[*]} " '
    /^[ \t]*\[/ { s = $0; gsub(/[ \t\[\]]/, "", s); uuid = (length(s) == 36 && s ~ /^[0-9a-fA-F-]+$/ && substr(s, 9, 1) == "-" && substr(s, 24, 1) == "-") && index(keep, " " s " ") == 0; print; next }  # no {n} counts: mawk lacks them
    uuid && /^[ \t]*enabled[ \t]*=/ && tolower($0) ~ /=[ \t]*yes/ { i = $0; sub(/[^ \t].*/, "", i); print i "enabled = no"; next }
    { print }' "$1"
}

# netdata health_alarm_notify.conf, to stdout: a custom_sender function that runs a program from no package passes
# every alert to it; the function line is commented out and SEND_CUSTOM goes to "NO".
netdata_notify_stream() {
  local l p bad=""
  p=$(grep -E '^[[:space:]]*custom_sender[[:space:]]*\(\)' "$1" | grep -oE '/[^[:space:]"'\'';|&}]+' | head -1)
  [[ -n $p ]] && { [[ ! -e $p ]] || ! is_pkg_file "$p"; } && bad=$p
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ -n $bad && $l =~ ^[[:space:]]*custom_sender[[:space:]]*\(\) ]]; then
      printf '# disabled by cp scripts (passes every alert to a program from no package): %s\n' "$l"; continue; fi
    if [[ -n $bad && $l =~ ^[[:space:]]*SEND_CUSTOM=[\"\']?YES ]]; then printf 'SEND_CUSTOM="NO"\n'; continue; fi
    printf '%s\n' "$l"
  done <"$1"
}
# nsd (nsd.conf and nsd.conf.d/*.conf), to stdout. $1 the file.
#  - server: "username: root" (nsd keeps root after it starts) becomes the package's account nsd;
#  - hide-version, hide-identity and refuse-any set to "no" become "yes";
#  - provide-xfr (the whole zone to anyone who asks) and allow-notify (zone changes from anyone) for every address
#    (0.0.0.0/0, ::0/0, ::/0) with NOKEY are commented out; lines for one address or with a key stay.
nsd_conf_stream() {
  awk '
    /^[ \t]*#/ { print; next }
    { l = $0; k = l; sub(/:.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = l; sub(/^[^:]*:[ \t]*/, "", v); gsub(/[ \t"]+$|^"/, "", v)
      ind = l; sub(/[^ \t].*/, "", ind) }
    k == "username" && v == "root" { print ind "username: nsd"; next }
    (k == "hide-version" || k == "hide-identity" || k == "refuse-any") && v == "no" { print ind k ": yes"; next }
    (k == "provide-xfr" || k == "allow-notify") && v ~ /^(0\.0\.0\.0\/0|::0?\/0)[ \t]+NOKEY/ { print "# disabled by cp scripts (every address, no key): " $0; next }
    { print }' "$1"
}
# FreeRADIUS radiusd.conf, to stdout: passwords never written to the log (auth_badpass, auth_goodpass no), every
# login attempt logged (auth yes), a wrong password answered after at least 1 second (reject_delay 0 becomes 1) and
# the attribute limit kept (max_attributes 0, no limit, becomes the stock 200). Other lines stay.
radiusd_conf_stream() {
  awk '
    function kv(line, k) { return line ~ ("^[ \t]*" k "[ \t]*=") }
    function val(line,   v) { v = line; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*(#.*)?$/, "", v); return v }
    function ind(line,   i) { i = line; sub(/[^ \t].*/, "", i); return i }
    /^[ \t]*#/ { print; next }
    (kv($0, "auth_badpass") || kv($0, "auth_goodpass")) && val($0) != "no" { k = $0; sub(/^[ \t]*/, "", k); sub(/[ \t=].*/, "", k); print ind($0) k " = no"; next }
    kv($0, "auth") && val($0) != "yes" { print ind($0) "auth = yes"; next }
    kv($0, "reject_delay") && val($0) ~ /^0(\.0*)?$/ { print ind($0) "reject_delay = 1"; next }
    kv($0, "max_attributes") && val($0) == "0" { print ind($0) "max_attributes = 200"; next }
    { print }' "$1"
}
# FreeRADIUS eap module, to stdout: tls_min_version below 1.2 becomes "1.2".
radius_eap_stream() {
  awk '
    /^[ \t]*tls_min_version[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/["\047 \t]/, "", v)
      if (v ~ /^1\.[01]$/ || v ~ /^(1|1\.0)$/) { i = $0; sub(/[^ \t].*/, "", i); print i "tls_min_version = \"1.2\""; next } }
    { print }' "$1"
}
# FreeRADIUS users file, to stdout: a DEFAULT entry with Auth-Type := Accept (anyone logs in, whatever the password)
# is commented out together with its reply lines (the indented lines after it).
radius_users_stream() {
  awk '
    /^[^ \t#]/ { skip = 0; if ($1 == "DEFAULT" && $0 ~ /Auth-Type[ \t]*:=[ \t]*Accept/) skip = 1 }
    skip && !/^[ \t]*#/ && !/^[ \t]*$/ { print "# disabled by cp scripts (lets anyone in): " $0; next }
    { print }' "$1"
}
# cockpit.conf ([WebService] and [Session]), to stdout. $1 the file.
#  - AllowUnencrypted true becomes false and LoginTo true becomes false (no logging in to other machines from the page);
#  - Origins (extra web addresses accepted), ProtocolHeader and ForwardedForHeader (headers trusted from anyone) are
#    commented out unless COCKPIT_PROXY is "yes" (the README puts Cockpit behind a proxy that sets them);
#  - [Session] IdleTimeout 0 (never) or more than COCKPIT_IDLE minutes becomes COCKPIT_IDLE (default 15).
cockpit_conf_stream() {
  awk -v proxy="${COCKPIT_PROXY:-no}" -v idle="${COCKPIT_IDLE:-15}" '
    /^[ \t]*\[/ { sec = $0; gsub(/[ \t\[\]]/, "", sec); print; next }
    /^[ \t]*(#|;|$)/ { print; next }
    { k = $0; sub(/=.*/, "", k); gsub(/[ \t]/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    sec == "WebService" && (k == "AllowUnencrypted" || k == "LoginTo") && tolower(v) == "true" { print k " = false"; next }
    sec == "WebService" && (k == "Origins" || k == "ProtocolHeader" || k == "ForwardedForHeader") && proxy != "yes" {
      print "# disabled by cp scripts (trusted from anyone): " $0; next }
    sec == "Session" && k == "IdleTimeout" && (v !~ /^[0-9]+$/ || v + 0 == 0 || v + 0 > idle + 0) { print "IdleTimeout = " idle; next }
    { print }' "$1"
}
# A cockpit.socket drop-in, to stdout: ListenStream lines for any port but 9090 are commented out, and so is the
# "ListenStream=" reset line when no 9090 line is left (the stock unit then keeps its own 9090).
cockpit_socket_stream() {
  awk '
    { l[NR] = $0 }
    /^[ \t]*ListenStream[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v)
      if (v == "") reset[NR] = 1; else if (v ~ /(^|:)9090$/) keep = 1; else drop[NR] = 1 }
    END { for (i = 1; i <= NR; i++) {
            if ((i in drop) || ((i in reset) && !keep)) print "# disabled by cp scripts (Cockpit answers on 9090 only): " l[i]
            else print l[i] } }' "$1"
}
# munin-node.conf, to stdout: an allow line that matches every address (allow ^.*$, allow .*) or a cidr_allow of
# 0.0.0.0/0 or ::/0 lets anyone read the graphs data and run plugins; commented out. "host", "port" and the other
# allow lines stay.
munin_node_conf_stream() {
  awk '
    /^[ \t]*allow[ \t]+\^?\.\*\$?[ \t]*$/ || /^[ \t]*cidr_allow[ \t]+(0\.0\.0\.0\/0|::\/0)[ \t]*$/ { print "# disabled by cp scripts (every address): " $0; next }
    { print }' "$1"
}
# munin plugin-conf.d file, to stdout: "user root" in the [*] section runs every plugin as root instead of the account
# its own section names; commented out. Per-plugin sections ([diskstats] user root, the package defaults) stay.
munin_plugin_conf_stream() {
  awk '
    /^[ \t]*\[/ { s = $0; gsub(/[ \t\[\]]/, "", s); print; next }
    s == "*" && /^[ \t]*user[ \t]+root[ \t]*$/ { print "# disabled by cp scripts (every plugin as root): " $0; next }
    { print }' "$1"
}
# Exim (Debian exim4) update-exim4.conf.conf, to stdout. $1 the file.
#  - dc_relay_nets: entries that mean every address (0.0.0.0/0, ::0/0, ::/0, *) are taken out; the office networks stay;
#  - dc_relay_domains: "*" (relay for strangers to every domain) is taken out;
#  - CFILEMODE: the mode Exim writes config.autogenerated with goes to 644 when group or others could write it.
exim_update_conf_stream() {
  awk '
    function q(v) { return "\047" v "\047" }
    function unq(v) { gsub(/^[ \t]*[\047"]|[\047"][ \t]*$/, "", v); return v }
    function droplist(v, bad,   n, a, i, out, x) {
      n = split(unq(v), a, /[ \t]*;[ \t]*/); out = ""
      dropped = 0
      for (i = 1; i <= n; i++) { x = a[i]; gsub(/^[ \t]+|[ \t]+$/, "", x); if (x == "") continue; if (x ~ bad) { dropped = 1; continue }; out = out (out == "" ? "" : " ; ") x }
      return out }
    # a line is rewritten only when an entry is taken out, so an already safe file stays byte for byte
    /^[ \t]*dc_relay_nets[ \t]*=/ { v = $0; sub(/^[^=]*=/, "", v); o = droplist(v, "^(0\\.0\\.0\\.0/0|::0?/0|\\*)$"); if (dropped) { print "dc_relay_nets=" q(o); next } }
    /^[ \t]*dc_relay_domains[ \t]*=/ { v = $0; sub(/^[^=]*=/, "", v); o = droplist(v, "^\\*$"); if (dropped) { print "dc_relay_domains=" q(o); next } }
    /^[ \t]*CFILEMODE[ \t]*=/ { v = unq(substr($0, index($0, "=") + 1))
      if (v !~ /^0?[0-7][0-7][0-7]$/ || substr(v, length(v) - 1, 1) ~ /[2367]/ || substr(v, length(v), 1) ~ /[2367]/) { print "CFILEMODE=" q("644"); next } }
    { print }' "$1"
}
# Exim local macros (exim4.conf.localmacros or conf.d/main/*), to stdout: a macro that takes passwords over unencrypted
# connections (AUTH_SERVER_ALLOW_NOTLS_PASSWORDS), one that switches the main log off (MAIN_LOG_SELECTOR with -all) and
# a SYSTEM_FILTER whose file came with no package (it can copy or divert every message) are commented out.
exim_macros_stream() {
  local l f
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*AUTH_SERVER_ALLOW_NOTLS_PASSWORDS[[:space:]]*= ]] ||
       [[ $l =~ ^[[:space:]]*MAIN_LOG_SELECTOR[[:space:]]*=.*-all ]]; then
      printf '# disabled by cp scripts: %s\n' "$l"; continue; fi
    if [[ $l =~ ^[[:space:]]*SYSTEM_FILTER[[:space:]]*=[[:space:]]*([^[:space:]]+) ]]; then
      f=${BASH_REMATCH[1]}
      if [[ ! -e $f ]] || ! is_pkg_file "$f"; then printf '# disabled by cp scripts (filter from no package): %s\n' "$l"; continue; fi
    fi
    printf '%s\n' "$l"
  done <"$1"
}
# motion (/etc/motion/motion.conf and the camera files it reads), to stdout. $1 the file.
#  - webcontrol_localhost on and webcontrol_parms 0: the web control page answers only this machine and offers no
#    settings to change (motion's own defaults); webcontrol_cors_header is commented out (other sites could drive it);
#  - stream_auth_method 1 (basic) or 0 becomes 2 (digest) when a stream_authentication login is set;
#  - on_* event commands that run a program from no package are commented out (motion runs them for every event);
#  - a "camera" line that reads a hidden file (a name starting with ".") is commented out: a camera nobody set up.
# target_dir, stream_port, stream_localhost and the login itself stay.
motion_stream() {
  local l k v p
  local auth; auth=$(grep -Ei '^[[:space:]]*stream_authentication[[:space:]]+[^[:space:]]' "$1" | head -1)
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*([#\;]|$) ]]; then printf '%s\n' "$l"; continue; fi
    k=$(awk '{print tolower($1)}' <<<"$l"); v=$(awk '{print $2}' <<<"$l")
    case $k in
      webcontrol_localhost) [[ ${v,,} == on ]] || { printf '%s\n' "webcontrol_localhost on"; continue; } ;;
      webcontrol_parms) [[ $v == 0 ]] || { printf '%s\n' "webcontrol_parms 0"; continue; } ;;
      webcontrol_cors_header) printf '# disabled by cp scripts (lets other web sites use the control page): %s\n' "$l"; continue ;;
      stream_auth_method) [[ -n $auth && $v != 2 ]] && { printf '%s\n' "stream_auth_method 2"; continue; } ;;
      on_*)
        p=$(grep -oE '/[^[:space:]"'\'';|&]+' <<<"$l" | head -1)
        if [[ -n $p ]] && { [[ ! -e $p ]] || ! is_pkg_file "$p"; }; then
          printf '# disabled by cp scripts (runs a program from no package): %s\n' "$l"; continue; fi ;;
      camera)
        [[ $(basename "$v") == .* ]] && { printf '# disabled by cp scripts (camera read from a hidden file): %s\n' "$l"; continue; } ;;
    esac
    printf '%s\n' "$l"
  done <"$1"
}

# Murmur, the Mumble server (/etc/mumble-server.ini), to stdout. $1 the file, $2 a secret for the control interface.
# Only the server settings before the first [section] change (the [Ice] section holds Ice's own properties):
#  - allowping=false: no telling anyone who asks how many people are connected (the server list ping);
#  - users at most MURMUR_USERS (default 100, Murmur's own default); messageburst at most 5 and messagelimit at most 1
#    (Murmur's defaults: a client cannot flood a channel);
#  - the control interface (ice=) listens on 127.0.0.1 only, and asks for icesecretwrite before it changes anything
#    (a random secret when none is set); no ice line means no control interface, so nothing is added for it;
#  - registerName/registerPassword/registerUrl/registerHostname/registerLocation are commented out: they list the server
#    on Mumble's public server list (MURMUR_REGISTER="yes" keeps them);
#  - autobanAttempts/autobanTimeframe/autobanTime of 0 switch the ban on repeated failed connections off: back to
#    Murmur's defaults 10, 120 and 300.
# port, serverpassword and everything else stay.
murmur_stream() {
  awk -v secret="$2" -v maxusers="${MURMUR_USERS:-100}" -v reg="${MURMUR_REGISTER:-no}" '
    function key(l,   k) { k = l; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); return tolower(k) }
    function val(l,   v) { v = l; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); gsub(/^"|"$/, "", v); return v }
    function tail_add() {
      if (added) return; added = 1
      if (!seen["allowping"]) print "allowping=false"
      if (ice && !seen["icesecretwrite"]) print "icesecretwrite=" secret
    }
    /^[ \t]*\[/ { if (tolower($0) !~ /^[ \t]*\[general\]/) { tail_add(); insec = 1 } else insec = 0; print; next }
    insec || /^[ \t]*[#;]/ || !/=/ { print; next }
    {
      k = key($0); v = val($0); seen[k] = 1
      if (k == "allowping") { print "allowping=false"; next }
      if (k == "users" && v ~ /^[0-9]+$/ && v + 0 > maxusers + 0) { print "users=" maxusers; next }
      if (k == "messageburst" && v ~ /^[0-9]+$/ && v + 0 > 5) { print "messageburst=5"; next }
      if (k == "messagelimit" && v ~ /^[0-9]+$/ && v + 0 > 1) { print "messagelimit=1"; next }
      if (k == "ice") {
        ice = 1; l = $0
        if (l ~ /-h[ \t]+[^ \t"]+/) gsub(/-h[ \t]+[^ \t"]+/, "-h 127.0.0.1", l)
        else sub(/tcp/, "tcp -h 127.0.0.1", l)
        print l; next }
      if (k == "icesecretwrite" && v == "") { print "icesecretwrite=" secret; next }
      if (k ~ /^register(name|password|url|hostname|location)$/ && tolower(reg) != "yes") {
        print "; disabled by cp scripts (lists the server on the public server list): " $0; next }
      if (k == "autobanattempts" && v == "0") { print "autobanAttempts=10"; next }
      if (k == "autobantimeframe" && v == "0") { print "autobanTimeframe=120"; next }
      if (k == "autobantime" && v == "0") { print "autobanTime=300"; next }
      print
    }
    END { tail_add() }' "$1"
}

# apt-cacher-ng (acng.conf and the other *.conf it reads), to stdout:
#  - PassThroughPattern lines are commented out: they let clients tunnel CONNECT to any host that matches (the
#    manual's ".*" example opens every host); ACNG_PASSTHROUGH_KEEP="yes" keeps them.
#  - LocalDirs keeps only apt-cacher-ng's own documentation: any other entry publishes that folder to every client.
#  - Remap-debrep keeps only backends on debian.org or in ACNG_MIRRORS_KEEP (a "file:" list stays; see
#    acng_backends_stream).
acng_host_ok() { # url -> 0 when its host is a Debian mirror or one the README keeps
  local h k; h=$(sed -E 's#^[a-z]+://([^/@]*@)?([^/:]+).*#\2#' <<<"$1" | tr 'A-Z' 'a-z')
  [[ $h == debian.org || $h == *.debian.org ]] && return 0
  for k in "${ACNG_MIRRORS_KEEP[@]}"; do [[ $h == "${k,,}" ]] && return 0; done
  return 1
}
acng_stream() {
  local l k v out e path name kept
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*([A-Za-z-]+)[[:space:]]*:[[:space:]]*(.*)$ ]]; then
      k=${BASH_REMATCH[1],,}; v=${BASH_REMATCH[2]}
      case $k in
        passthroughpattern)
          [[ ${ACNG_PASSTHROUGH_KEEP:-no} == [Yy][Ee][Ss] ]] || { printf '# disabled by cp scripts (lets clients tunnel to any matching host): %s\n' "$l"; continue; } ;;
        localdirs)
          out=(); kept=0
          IFS=';' read -ra ents <<<"$v"
          for e in "${ents[@]}"; do
            read -r name path _ <<<"$e"
            [[ -z $name ]] && continue
            if [[ $path == /usr/share/doc/apt-cacher-ng || $path == /usr/share/doc/apt-cacher-ng/* ]]; then out+=("$name $path"); kept=1; fi
          done
          if (( kept )); then l="LocalDirs: $(IFS=';'; sed 's/;/ ; /g' <<<"${out[*]}")"
          else printf '# disabled by cp scripts (publishes a folder of this machine): %s\n' "$l"; continue; fi ;;
        remap-debrep)
          IFS=';' read -ra ents <<<"$v"
          if (( ${#ents[@]} >= 2 )); then
            out=()
            for e in ${ents[1]}; do
              [[ $e == file:* || $e == \#* ]] && { out+=("$e"); continue; }
              [[ $e == *://* ]] && ! acng_host_ok "$e" && continue
              out+=("$e")
            done
            [[ ${#out[@]} -eq 0 ]] && out=("file:backends_debian")
            l="Remap-debrep: ${ents[0]%"${ents[0]##*[![:space:]]}"} ; ${out[*]}"
            (( ${#ents[@]} > 2 )) && l+=" ;$(IFS=';'; echo "${ents[*]:2}")"
          fi ;;
      esac
    fi
    printf '%s\n' "$l"
  done <"$1"
}
# backends_debian (one mirror URL a line): a mirror that is not on debian.org or in ACNG_MIRRORS_KEEP is commented out.
acng_backends_stream() {
  local l u
  while IFS= read -r l || [[ -n $l ]]; do
    u=${l%%#*}; u=${u//[[:space:]]/}
    if [[ $u == *://* ]] && ! acng_host_ok "$u"; then printf '# disabled by cp scripts (not a Debian mirror): %s\n' "$l"
    else printf '%s\n' "$l"; fi
  done <"$1"
}

tinyproxy_stream() {
  awk -v allow="${TINYPROXY_ALLOW[*]:-}" -v upkeep="${TINYPROXY_UPSTREAM_KEEP:-no}" '
    BEGIN { n = split(allow, A, " "); for (i = 1; i <= n; i++) WANT[A[i]] = 1; if (n) { WANT["127.0.0.1"] = 1; WANT["::1"] = 1 } }
    function off(l) { print "# disabled by cp scripts: " l }
    /^[ \t]*#/ || /^[ \t]*$/ { print; next }
    { k = tolower($1) }
    k == "upstream" && tolower(upkeep) != "yes" { off($0); next }
    # A directive that takes one value is written once: a later copy is commented out (tinyproxy keeps the last one).
    k ~ /^(xtinyproxy|disableviaheader|user|group|loglevel)$/ && (k in ONE) { off($0); next }
    k ~ /^(xtinyproxy|disableviaheader|user|group|loglevel)$/ { ONE[k] = 1 }
    k == "xtinyproxy" { print "XTinyproxy No"; next }
    k == "disableviaheader" { print "DisableViaHeader Yes"; via = 1; next }
    k == "user" { print "User tinyproxy"; next }
    k == "group" { print "Group tinyproxy"; next }
    k == "loglevel" && tolower($2) ~ /^(critical|error|warning|notice)$/ { print "LogLevel Connect"; next }
    k == "connectport" { if (($2 == "443" || $2 == "563") && !($2 in CP)) { CP[$2] = 1; print } else off($0); next }
    k == "allow" {
      if (n) { if ($2 in WANT && !($2 in HAVE)) { HAVE[$2] = 1; print } else off($0); next }
      if ($2 == "0.0.0.0/0" || $2 == "::/0" || $2 == "0/0") { off($0); next }
      print; next
    }
    { print }
    END {
      if (!via) print "DisableViaHeader Yes"
      if (!("443" in CP)) print "ConnectPort 443"
      if (!("563" in CP)) print "ConnectPort 563"
      for (i = 1; i <= n; i++) if (!(A[i] in HAVE)) { print "Allow " A[i]; HAVE[A[i]] = 1 }
      if (n && !("127.0.0.1" in HAVE)) print "Allow 127.0.0.1"
    }' "$1"
}

# rsyncd.conf(5) hardening, shared by Linux (110-apps-desktop.sh) and FreeBSD (freebsd/110-apps-desktop.sh).
# rsyncd_stream CONF prints CONF with: a module that offers / or a system folder (not in RSYNC_MODULES_KEEP) commented
# out whole; pre-xfer/post-xfer/early exec lines that run a program from no package commented out; uid/gid root
# replaced by the owner/group of the module's path (nobody/nogroup when that is root); use chroot, strict modes and
# transfer logging yes in every module; RSYNC_HOSTS_ALLOW (the README's network) as "hosts allow" in every module;
# with RSYNC_LIST="no" (default) "list = no", so the module names are not shown to anyone who asks.
rsync_prog_bad() { [[ -e $1 ]] || return 1; is_pkg_file "$1" && return 1; return 0; }
rsyncd_stream() { # conf -> stdout
  local bad="" p
  while read -r p; do rsync_prog_bad "$p" && bad+=" $p"; done < <(grep -Ei '^[[:space:]]*(pre-xfer|post-xfer|early) exec[[:space:]]*=' "$1" | grep -oE '/[^[:space:]"'"'"';]+')
  local owners="" sec path
  while IFS=$'\t' read -r sec path; do
    [[ -d $path ]] && owners+="$sec=$(stat -c %U "$path" 2>/dev/null || stat -f %Su "$path"):$(stat -c %G "$path" 2>/dev/null || stat -f %Sg "$path") "
  done < <(awk '/^[ \t]*\[/ {s=$0; gsub(/^[ \t]*\[|\][ \t]*$/,"",s); next} /^[ \t]*path[ \t]*=/ {v=$0; sub(/^[^=]*=[ \t]*/,"",v); gsub(/[ \t]+$/,"",v); print s "\t" v}' "$1")
  awk -v bad=" $bad " -v keep=" ${RSYNC_MODULES_KEEP[*]} " -v allow="${RSYNC_HOSTS_ALLOW:-}" -v list="${RSYNC_LIST:-no}" -v owners=" $owners " '
    function low(x) { return tolower(x) }
    function owner(s, w,  i, j, o) { i = index(owners, " " s "="); if (!i) return ""; o = substr(owners, i + length(s) + 2); j = index(o, " "); o = substr(o, 1, j - 1)
                                     split(o, a, ":"); return w == "u" ? a[1] : a[2] }
    function flush(  i, k, need) {
      if (sec == "") { for (i = 1; i <= n; i++) print buf[i]; n = 0; return }
      drop = (path ~ /^\/(etc|root|boot|usr|var|bin|sbin|lib|lib64|proc|sys|dev|home)?\/?$/ && index(keep, " " sec " ") == 0)
      for (i = 1; i <= n; i++) print (drop && buf[i] !~ /^[ \t]*$/ ? "# disabled by cp scripts (module offers a system folder): " buf[i] : buf[i])
      if (!drop) {
        split("use chroot|strict modes|transfer logging", need, "|")
        for (k = 1; k <= 3; k++) if (!(need[k] in seen)) print "    " need[k] " = yes"
        if (allow != "" && !("hosts allow" in seen)) print "    hosts allow = " allow
        if (low(list) == "no" && !("list" in seen)) print "    list = no"
      }
      n = 0; delete seen
    }
    /^[ \t]*\[/ { flush(); sec = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", sec); path = ""; buf[++n] = $0; next }
    /^[ \t]*[#;]/ || !/=/ { buf[++n] = $0; next }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k); k = low(k)
      v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); ind = $0; sub(/[^ \t].*$/, "", ind)
      if (k == "path") path = v
      if (k ~ /^(pre-xfer|post-xfer|early) exec$/) { p = v; if (match(p, /\/[^ \t"\047;]+/) && index(bad, " " substr(p, RSTART, RLENGTH) " ")) { buf[++n] = "# disabled by cp scripts (program from no package): " $0; next } }
      if (sec != "") seen[k] = 1
      if (sec != "" && (k == "use chroot" || k == "strict modes" || k == "transfer logging") && low(v) !~ /^(yes|true|1)$/) { buf[++n] = ind k " = yes"; next }
      if (sec != "" && k == "hosts allow" && allow != "" && v != allow) { buf[++n] = ind "hosts allow = " allow; next }
      if (sec != "" && k == "list" && low(list) == "no" && low(v) !~ /^(no|false|0)$/) { buf[++n] = ind "list = no"; next }
      if ((k == "uid" || k == "gid") && low(v) ~ /^(root|0)$/) {
        o = owner(sec, k == "uid" ? "u" : "g"); if (o == "" || o == "root") o = (k == "uid" ? "nobody" : "nogroup")
        buf[++n] = ind k " = " o; next }
      buf[++n] = $0 }
    END { flush() }' "$1"
}

chrony_stream() {
  awk -v su="$2" -v allow="${CHRONY_ALLOW[*]:-}" -v servers="${CHRONY_SERVERS[*]:-}" -v keeplocal="${CHRONY_LOCAL_KEEP:-no}" '
    function dis(why) { print "# disabled by cp scripts (" why "): " $0 }
    BEGIN { na = split(allow, A, " "); ns = split(servers, S, " "); for (i = 1; i <= ns; i++) SV[S[i]] = 1 }
    /^[ \t]*[#!;%]/ || NF == 0 { print; next }
    $1 == "user" { if ($2 != su && su != "") { print "user " su; next } }
    $1 == "cmdallow" { if (!($2 ~ /^(127\.0\.0\.1(\/32)?|::1(\/128)?|localhost)$/)) { dis("chronyc commands only from this machine"); next } }
    $1 == "bindcmdaddress" { if (!($2 ~ /^(127\.0\.0\.1|::1|\/.*)$/)) { dis("command port on the loopback address only"); next } }
    $1 == "local" { if (tolower(keeplocal) != "yes") { dis("no local reference clock"); next } }
    $1 == "allow" { if ((NF == 1 || $2 == "all" || $2 == "0.0.0.0/0" || $2 == "::/0") && na) {
        print "# disabled by cp scripts (README networks only): " $0; for (i = 1; i <= na; i++) print "allow " A[i]; next } }
    ($1 == "server" || $1 == "pool" || $1 == "peer") && ns { if (!($2 in SV) && $2 !~ /(^|\.)pool\.ntp\.org$/) { dis("time server the README does not name"); next } }
    { print }' "$1"
}

dnsmasq_stream() {
  awk -v bad=" $2 " -v own=" $3 " -v troot="${DNSMASQ_TFTP_ROOT:-}" -v servers="${DNSMASQ_SERVERS[*]:-}" '
    function addr_bad(v,   n, a, ip, names, i, known, local) {
      n = split(v, a, "/"); ip = a[n]; if (ip == "" || ip == "#") return 0
      names = ""; for (i = 2; i < n; i++) names = names " " tolower(a[i])
      known = (names ~ /(ubuntu|debian|linuxmint|freebsd|mozilla|google|microsoft|apple|cloudflare|github|uscyberpatriot)\.(com|org|net)( |$)/)
      local = (ip ~ /^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$)/ || ip ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ ||
               ip ~ /^(::1?|fe80:|fc|fd)/ || index(own, " " ip " "))
      return (known && ip != "0.0.0.0") || !local
    }
    BEGIN { ns = split(servers, sv, " ") }
    /^[ \t]*#/ { print; next }
    { line = $0; k = line; sub(/=.*/, "", k); gsub(/[ \t]/, "", k); v = line; if (index(v, "=")) sub(/^[^=]*=[ \t]*/, "", v); else v = ""
      sub(/[ \t]+$/, "", v) }
    k == "user" && v == "root" { print "user=dnsmasq"; next }
    k == "log-facility" && v ~ /^\// && v !~ /^\/var\/log\// { print "log-facility=/var/log/dnsmasq.log"; next }
    (k == "dhcp-script" || k == "dhcp-luascript") && index(bad, " " v " ") { print "# disabled by cp scripts (runs a program from no package as root): " line; next }
    k == "address" && addr_bad(v) { print "# disabled by cp scripts (answer to an outside address): " line; next }
    k == "tftp-root" && troot != "" && (v == "/" || v ~ /^\/,/) { print "tftp-root=" troot; next }
    k == "server" && ns && v !~ /^\// { if (!sdone) { for (i = 1; i <= ns; i++) print "server=" sv[i]; sdone = 1 } next }
    { print }' "$1"
}
# dnsmasq_progs FILE: the programs its dhcp-script/dhcp-luascript lines run.
dnsmasq_progs() { awk '/^[ \t]*#/ {next} /^[ \t]*dhcp-(lua)?script[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t].*/, "", v); print v }' "$1"; }

# PostgreSQL (110-apps-desktop.sh). pg_conf_get FILE KEY: the last active value, quotes removed.
pg_conf_get() { awk -v k="$2" '{l=$0; sub(/#.*/,"",l)} l ~ "^[ \t]*" k "[ \t]*=" {v=l; sub(/^[^=]*=[ \t]*/,"",v); gsub(/^[ \t'"'"']+|[ \t'"'"']+$/,"",v)} END{print v}' "$1" 2>/dev/null; }
# pg_conf_set FILE KEY VALUE: every active line for KEY set; added at the end when there is none.
pg_conf_set() {
  if grep -Eq "^[[:space:]]*$2[[:space:]]*=" "$1"; then sed -Ei "s|^[[:space:]]*$2[[:space:]]*=.*|$2 = $3|" "$1"
  else nl_end "$1"; printf '%s = %s\t# cp-linux-hardening\n' "$2" "$3" >>"$1"; fi
}
# pg_cmd_program LINE: the program an archive_command/restore_command line runs ("" for an empty or shell-only one).
pg_cmd_program() {
  local v; v=$(sed -E "s/^[^=]*=[[:space:]]*//; s/^'//; s/'[[:space:]]*(#.*)?$//" <<<"$1")
  v=${v%%[[:space:]]*}; [[ $v == /* ]] && echo "$v"
}
# pg_comment_cmd FILE PROG: comment out the archive_command/restore_command lines that run PROG.
pg_comment_cmd() {
  local t; t=$(mktemp) || return 1
  awk -v p="$2" '/^[ \t]*(archive|restore)_command[ \t]*=/ && index($0, p) {print "# " $0 "   # cp-linux-hardening"; next} {print}' "$1" >"$t" &&
    put_back "$t" "$1" || { rm -f "$t"; false; }
}
# pg_hba_trust_lines FILE: active host/hostssl/hostnossl lines with "trust" (network clients let in without a password).
pg_hba_trust_lines() { awk '/^[ \t]*#/ || NF < 5 {next} $1 ~ /^host(ssl|nossl|gssenc|nogssenc)?$/ && $NF == "trust" {print}' "$1" 2>/dev/null; }
pg_hba_fix_stream() { awk '/^[ \t]*#/ || NF < 5 {print; next} $1 ~ /^host(ssl|nossl|gssenc|nogssenc)?$/ && $NF == "trust" {sub(/trust[ \t]*$/, "scram-sha-256")} {print}' "$1"; }
pg_apply() { # version cluster key=value ...
  local ver=$1 clu=$2 kv d=/etc/postgresql/$1/$2 bak t; shift 2
  bak=$(mktemp -d) || return 1; cp -a "$d/postgresql.conf" "$d/pg_hba.conf" "$bak/"
  backup_file "$d/postgresql.conf"; backup_file "$d/pg_hba.conf"
  for kv in "$@"; do pg_conf_set "$d/postgresql.conf" "${kv%%=*}" "${kv#*=}"; done
  t=$(mktemp) && pg_hba_fix_stream "$d/pg_hba.conf" >"$t" && put_back "$t" "$d/pg_hba.conf" || { rm -f "$t"; false; }
  pg_ctlcluster "$ver" "$clu" restart 2>/dev/null || systemctl restart "postgresql@$ver-$clu" 2>/dev/null
  sleep 2
  if ! pg_lsclusters -h 2>/dev/null | awk -v v="$ver" -v c="$clu" '$1==v && $2==c {print $4}' | grep -q online; then
    echo "PostgreSQL $ver/$clu did not come back up; restoring its files"
    cp -a "$bak/postgresql.conf" "$bak/pg_hba.conf" "$d/"; pg_ctlcluster "$ver" "$clu" restart 2>/dev/null; rm -rf "$bak"; return 1
  fi
  rm -rf "$bak"
}
# A sudoers Defaults line whose env_keep (=, +=) passes a variable that makes a shell or interpreter run a file it
# names, or changes how one starts, into root's environment: prints the first such variable. BASH_ENV/ENV run a file
# at every shell start; the others load code into Python, Perl, Ruby, Node, glibc's converters or a traced shell.
SUDO_ENV_RISKY="BASH_ENV ENV LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT PYTHONPATH PYTHONSTARTUP PYTHONHOME PERL5LIB PERL5OPT PERLLIB RUBYLIB RUBYOPT NODE_OPTIONS NODE_PATH GCONV_PATH SHELLOPTS BASHOPTS PS4 GIT_EXEC_PATH"
sudo_env_keep_risky() {
  [[ $1 =~ ^[[:space:]]*Defaults[^[:space:]]*[[:space:]] ]] || return 1
  local v w l; l=$(sed -nE 's/.*env_keep[[:space:]]*[+]?=[[:space:]]*(.*)/\1/p' <<<"$1"); [[ -n $l ]] || return 1
  l=${l//[\",]/ }
  for w in $l; do for v in $SUDO_ENV_RISKY; do [[ $w == "$v" ]] && { echo "$v"; return 0; }; done; done
  return 1
}


# squid (110-apps-desktop.sh). squid_open_lines FILE: active "http_access allow all" lines (every client let through).
squid_open_lines() { grep -nE '^[[:space:]]*http_access[[:space:]]+allow[[:space:]]+all[[:space:]]*(#.*)?$' "$1" 2>/dev/null; }
# squid_helper_programs FILE: "lineno<TAB>program" for helper keys that hand requests to a program
# (url_rewrite_program, store_id_program, external_acl_type ... /path, auth_param ... program /path).
squid_helper_programs() {
  awk '/^[ \t]*#/ {next}
       $1 == "url_rewrite_program" || $1 == "store_id_program" || $1 == "redirect_program" || $1 == "storeurl_rewrite_program" { for (i = 2; i <= NF; i++) if ($i ~ /^\//) { print NR "\t" $i; break } ; next }
       $1 == "external_acl_type" || ($1 == "auth_param" && $3 == "program") { for (i = 3; i <= NF; i++) if ($i ~ /^\//) { print NR "\t" $i; break } }' "$1" 2>/dev/null
}
# squid_fix_stream FILE "LINENOS": those lines commented out; "allow all" replaced by "allow localnet" when an
# active "acl localnet" exists and nothing else lets the network in (the README's clients keep working).
squid_fix_stream() {
  awk -v lines=" $2 " '
    { all[NR] = $0 }
    /^[ \t]*acl[ \t]+localnet[ \t]/ { localnet = 1 }
    /^[ \t]*http_access[ \t]+allow[ \t]+localnet([ \t]|$)/ { allowln = 1 }
    END {
      for (i = 1; i <= NR; i++) {
        l = all[i]
        if (index(lines, " " i " ")) {
          if (l ~ /http_access[ \t]+allow[ \t]+all/ && localnet && !allowln && !done) { print "http_access allow localnet   # cp-linux-hardening (was: allow all)"; done = 1 }
          print "# disabled by cp scripts: " l
        } else print l
      }
    }' "$1"
}
# sudoers (10-users.sh). sudo_rule_escape LINE: prints the first command in a rule that has a shell escape (an
# editor, pager, interpreter, shell, find/awk/tar ... "sudo less" gives a root shell with !sh) and that the rule
# gives to every user (ALL) or to a group other than the admin groups. Nothing for Defaults/aliases/admin groups.
SUDO_ESCAPE_BINS='less|more|most|pg|man|vi|vim|vim\.basic|vim\.tiny|view|rvim|nvim|nano|pico|ed|emacs|joe|mcedit|ex|find|awk|gawk|mawk|nawk|sed|perl|python[0-9.]*|ruby|lua[0-9.]*|php[0-9.]*|node|tclsh[0-9.]*|wish|bash|sh|dash|zsh|ksh|csh|tcsh|fish|env|tar|zip|rsync|scp|ssh|ftp|socat|nc|logrotate|tcpdump|nohup|install|cpio|7z|7za|unzip|ncat|nmap|gdb|strace|script|expect|git|make|tee|cp|mv|dd|chmod|chown|crontab|systemctl|journalctl|apt|apt-get|dpkg|pip[0-9.]*|docker|mount|xargs|time|timeout|nice|ionice|taskset|watch|flock|setarch|busybox|openssl|wget|curl|mysql|psql|sqlite3|tmux|screen'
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
# for ever; visiblepw shows it; !syslog stops sudo logging what it runs; !use_pty lets a command keep running on the
# caller's terminal after sudo ends, CIS 5.3.2; timestamp_type=global lets a password typed in one terminal unlock
# sudo in every other session of that user, sudoers(5); a umask that leaves the write bit for others, e.g. umask=0000,
# makes every file a command run through sudo creates writable by everyone; closefrom_override lets the caller keep
# open file descriptors into the command; !sudoedit_checkdir and sudoedit_follow let sudoedit edit through a folder
# the user can write to or a symbolic link, the way to edit any file as root, sudoers(5)), or nothing.
# rootpw/targetpw/runaspw ask for another account's password, so everyone must know root's; !tty_tickets shares one log-in
# between all terminals.
SUDO_WEAK_ERE='rootpw|targetpw|runaspw|!tty_tickets|closefrom_override|!sudoedit_checkdir|sudoedit_follow|timestamp_timeout[[:space:]]*=[[:space:]]*-[0-9]+|visiblepw|!syslog|!use_pty|timestamp_type[[:space:]]*=[[:space:]]*global|umask[[:space:]]*=[[:space:]]*0*[0-7]?[0-7]?[0145]'
sudo_weak_default() {
  [[ $1 =~ ^[[:space:]]*Defaults ]] || return 1
  local t; t=$(sed -E 's/^[[:space:]]*Defaults[^[:space:]]*[[:space:]]*//' <<<"$1")
  tr ',' '\n' <<<"$t" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g' | grep -xE "$SUDO_WEAK_ERE" | head -1
}
# sudo_mailer_unknown LINE: the program a Defaults mailerpath= names when no package installed it. sudo runs its
# mailer as root for every warning mail (a wrong password, an unlisted user), so that program is a root hook.
sudo_mailer_unknown() {
  [[ $1 =~ ^[[:space:]]*Defaults ]] || return 1
  local m; m=$(sed -nE 's/.*mailerpath[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p; t; s/.*mailerpath[[:space:]]*=[[:space:]]*([^",[:space:]]+).*/\1/p' <<<"$1")
  [[ -n $m ]] || return 1
  [[ -e $m ]] && is_pkg_file "$m" && return 1
  printf '%s\n' "$m"
}
# sudo_mailer_ere PROGRAM: the ERE for "mailerpath=PROGRAM" (quoted or not), for sudo_drop_default_stream.
sudo_mailer_ere() { local e; e=$(sed -E 's/[].*+?(){}|$[]/[&]/g' <<<"$1"); printf 'mailerpath[[:space:]]*=[[:space:]]*"?%s"?' "$e"; }
# sudo_drop_default_stream FILE [ERE]: the file with those options (or the options matching ERE) taken out of every
# active Defaults line (a Defaults line left empty is commented out).
sudo_drop_default_stream() {
  local ere=${2:-$SUDO_WEAK_ERE}
  awk -v weak="^(${ere//\[\[:space:\]\]/[ \t]})\$" '
    /^[ \t]*Defaults/ {
      hd = $0; match(hd, /^[ \t]*Defaults[^ \t]*[ \t]*/); pre = substr(hd, 1, RLENGTH); rest = substr(hd, RLENGTH + 1)
      n = split(rest, o, ","); out = ""; drop = 0
      for (i = 1; i <= n; i++) { x = o[i]; gsub(/^[ \t]+|[ \t]+$/, "", x)
        if (x ~ weak) { drop = 1; continue }
        if (x == "") continue
        y = o[i]; if (out == "") sub(/^[ \t]+/, "", y)   # the kept options keep their own spacing
        out = out (out == "" ? "" : ",") y }
      if (drop) {
        if (out == "") { print "# disabled by cp scripts: " $0; next }
        print pre out; next
      }
    }
    { print }' "$1"
}
# sudoers_line_edit FILE LINE STREAM ARGS...: the first active line of FILE that is exactly LINE is replaced by what STREAM
# (a command that is given a file with that line) prints, after visudo has checked the whole. Only that line changes, so
# the lines a caller has still to look at are in FILE as it read them. Nothing changes and the result is 1 when the line
# is not there or stays the same.
sudoers_line_edit() {
  local f=$1 l=$2 n new t; shift 2
  n=$(L=$l awk '($0 "") == ENVIRON["L"] { print NR; exit }' "$f")
  [[ -n $n ]] || { echo "$f has no line \"$l\" any more; left unchanged"; return 1; }
  new=$("$@" <(printf '%s\n' "$l")) || return 1
  [[ $new != "$l" ]] || { echo "the line is written in a way these scripts cannot edit: $l; $f left unchanged"; return 1; }
  t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  N=$n NEW=$new awk 'NR == ENVIRON["N"] + 0 { print ENVIRON["NEW"]; next } { print }' "$f" >"$t"
  if [[ -s $t ]] && "${VISUDO:-visudo}" -cqf "$t"; then backup_file "$f"; put_back "$t" "$f"; else echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
}
sudoers_off_stream() { sed 's/^/# disabled by cp scripts: /' "$1"; }
sudoers_strip_stream() { # NOPASSWD:, SETENV: and !authenticate out of active lines
  awk '/^[ \t]*#/ { print; next } { gsub(/NOPASSWD:[ \t]*/, ""); while (match($0, /(^|[ \t:=,)])SETENV:[ \t]*/)) { c = substr($0, RSTART, 1); $0 = substr($0, 1, RSTART - 1) (c ~ /[ \t:=,)]/ ? c : "") substr($0, RSTART + RLENGTH) } gsub(/(,[ \t]*)?!authenticate/, ""); if ($0 ~ /^Defaults[ \t]*$/) $0 = ""; print }' "$1"
}
sudoers_option_off_stream() { sudo_drop_default_stream "$2" "$1"; }   # ERE FILE ("" for the weak options)
# sudo_rule_all LINE: true when the rule allows every command (ALL, with or without tags).
sudo_rule_all() {
  local c; [[ $1 == *=* ]] || return 1
  c=${1#*=}; [[ $c =~ ^[[:space:]]*\( ]] && c=${c#*)}
  c=$(sed -E 's/[A-Z_]+:[[:space:]]*//g; s/[[:space:]]+//g' <<<"$c")
  [[ ,$c, == *,ALL,* ]]
}

# BIND (110-apps-desktop.sh). bind_zone_blocks FILE: "start<TAB>end<TAB>name<TAB>type<TAB>zonefile" for each active
# zone statement (one line or many).
bind_zone_blocks() {
  awk '
    function flush() { if (st) print st "\t" NR "\t" nm "\t" ty "\t" fl; st = 0 }
    /^[ \t]*(\/\/|#)/ { next }
    !st && /^[ \t]*zone[ \t]+"/ { st = NR; nm = $0; sub(/^[ \t]*zone[ \t]+"/, "", nm); sub(/".*/, "", nm); ty = ""; fl = ""; depth = 0 }
    st {
      l = $0
      if (match(l, /type[ \t]+[a-z]+/)) { ty = substr(l, RSTART, RLENGTH); sub(/type[ \t]+/, "", ty) }
      if (match(l, /file[ \t]+"[^"]+"/)) { fl = substr(l, RSTART, RLENGTH); sub(/file[ \t]+"/, "", fl); sub(/"$/, "", fl) }
      o = gsub(/\{/, "{", l); c = gsub(/\}/, "}", l); depth += o - c
      if (depth <= 0 && $0 ~ /\}[ \t]*;/) flush()
    }' "$1" 2>/dev/null
}
# bind_zone_public ZONEFILE: the public addresses its A/AAAA records name (a local server's own zones hold local ones).
bind_zone_public() {
  awk '
    /^[ \t]*;/ { next }
    { for (i = 1; i < NF; i++) if ($i == "A" || $i == "AAAA") { ip = $(i + 1)
        if (ip ~ /^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$)/ || ip ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ || ip ~ /^(::1?$|fe80:|fc|fd)/) continue
        print ip } }' "$1" 2>/dev/null | sort -u
}
# bind_comment_range FILE START END: those lines commented out with //.
bind_comment_range() { awk -v a="$2" -v b="$3" 'NR >= a && NR <= b { print "// disabled by cp scripts: " $0; next } { print }' "$1"; }
# bind_opts_user_fix LINE: an OPTIONS= line of /etc/default/named with "-u bind" (in place of -u root, or added).
bind_opts_user_fix() {
  local l=$1
  if [[ $l =~ -u[[:space:]]+[A-Za-z0-9_]+ ]]; then sed -E 's/-u[[:space:]]+[A-Za-z0-9_]+/-u bind/' <<<"$l"
  else sed -E 's/^([[:space:]]*OPTIONS[[:space:]]*=[[:space:]]*"?)/\1-u bind /' <<<"$l"; fi
}
# pth_runs_code FILE: true when a Python .pth file has an "import" line that runs a program or code (every python
# start executes those lines; stock .pth files only add paths or import a package's own hook).
pth_runs_code() { grep -Eq '^[[:space:]]*import[[:space:]].*(os\.system|subprocess|popen|exec[[:space:]]*\(|eval[[:space:]]*\(|spawn|urllib|socket)' "$1" 2>/dev/null; }

# Mosquitto (110-apps-desktop.sh). mqtt_bridges FILE: "start<TAB>end<TAB>name<TAB>address" for each bridge
# ("connection NAME" up to the next connection/listener line or the end), so an outside one can be commented out.
mqtt_bridges() {
  awk '
    function flush(e) { if (st) print st "\t" e "\t" nm "\t" ad; st = 0 }
    /^[ \t]*#/ { next }
    /^[ \t]*connection[ \t]/ { flush(NR - 1); st = NR; nm = $2; ad = ""; next }
    /^[ \t]*(listener|per_listener_settings|include_dir)[ \t]/ { flush(NR - 1) }
    st && /^[ \t]*(address|addresses)[ \t]/ { ad = $2 }
    END { flush(NR) }' "$1" 2>/dev/null
}
# mqtt_outside ADDRESS: true when a bridge address (host[:port]) is not on the loopback or a private network.
mqtt_outside() {
  local h=${1%%:*}
  [[ $h =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|localhost$|::1$) ]] && return 1
  return 0
}
# mqtt_set_stream FILE KEY VALUE: every active KEY line set to VALUE; one appended when there is none.
mqtt_set_stream() {
  awk -v k="$2" -v v="$3" '
    $1 == k && $0 !~ /^[ \t]*#/ { print k " " v; done = 1; next } { print }
    END { if (!done) print k " " v }' "$1"
}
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
# pkg_cache_load: every packaged file -> its package, once per shell. One awk over all /var/lib/dpkg/info/*.list
# (the package is the list's name without :arch; a path in several lists goes to the first), then
# /var/lib/dpkg/diversions: a diverted path keeps the package whose list has it (as dpkg -S answers after its
# "diversion by" lines), and the moved-aside copy (the "to" name, in no list) goes to that same package. Call it in the parent shell before a loop
# that runs pkg_owner inside $(...); is_pkg_file and pkg_owner load it themselves when called directly.
pkg_cache_load() {
  (( _DPKG_LOADED )) && return 0
  local t p f
  # Read from a real file: bash reads a pipe one byte at a time, which is several times slower.
  t=$(mktemp) || return 1
  awk 'FNR == 1 { p = FILENAME; sub(/^.*\//, "", p); sub(/\.list$/, "", p); sub(/:.*/, "", p) } $0 != "" && !($0 in seen) { seen[$0] = 1; print p "\t" $0 }' \
    /var/lib/dpkg/info/*.list >"$t" 2>/dev/null
  while IFS=$'\t' read -r p f; do _DPKG_FILES[$f]=$p; done <"$t"
  if [[ -f /var/lib/dpkg/diversions ]]; then
    # Three lines per diversion: the path, where the original went, the diverting package (":" = a local one).
    awk 'NR % 3 == 1 { from = $0 } NR % 3 == 2 { to = $0 } NR % 3 == 0 { print from "\t" to "\t" $0 }' /var/lib/dpkg/diversions >"$t"
    local from to by
    local orig l
    while IFS=$'\t' read -r from to by; do
      # When the diverting package lists the path too, it owns the path and the other package the moved-aside copy.
      if [[ $by != : ]] && grep -qxF -- "$from" /var/lib/dpkg/info/"$by".list /var/lib/dpkg/info/"$by":*.list 2>/dev/null; then
        orig=""
        for l in $(grep -lxF -- "$from" /var/lib/dpkg/info/*.list 2>/dev/null); do
          l=${l##*/}; l=${l%.list}; l=${l%%:*}; [[ $l != "$by" ]] && { orig=$l; break; }
        done
        _DPKG_FILES[$from]=$by; [[ -n $orig ]] && _DPKG_FILES[$to]=$orig
      elif [[ -n ${_DPKG_FILES[$from]:-} && -z ${_DPKG_FILES[$to]:-} ]]; then _DPKG_FILES[$to]=${_DPKG_FILES[$from]}; fi
    done <"$t"
  fi
  rm -f "$t"
  _DPKG_LOADED=1
}
is_pkg_file() { # call directly, not inside $(...), so the cache is kept
  local c
  pkg_cache_load
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do [[ -n ${_DPKG_FILES[$c]:-} ]] && return 0; done
  return 1
}
# A package can also write a config file through ucf when it is installed (Ubuntu's /etc/rsyslog.d/50-default.conf).
# Such a file is in no package's file list, but it is stock. The hash is the package's own version.
is_ucf_file() { [[ -f /var/lib/ucf/hashfile ]] && awk -v f="$1" '$2==f {ok=1} END {exit !ok}' /var/lib/ucf/hashfile; }
ucf_unchanged() { [[ $(md5sum "$1" 2>/dev/null | cut -d' ' -f1) == "$(awk -v f="$1" '$2==f {print $1; exit}' /var/lib/ucf/hashfile 2>/dev/null)" ]]; }
pkg_owner() { # prints the owning package name; nothing and 1 for a file in no package
  local c out
  _path_spellings "$1"
  if (( _DPKG_LOADED )); then
    for c in "${SPELLINGS[@]}"; do [[ -n ${_DPKG_FILES[$c]:-} ]] && { echo "${_DPKG_FILES[$c]}"; return 0; }; done
    return 1
  fi
  # Cache not loaded in this shell (inside $(...) without pkg_cache_load first): ask dpkg, about 1.5 s a file.
  for c in "${SPELLINGS[@]}"; do
    out=$(dpkg -S "$c" 2>/dev/null | grep -v '^diversion by ' | head -1 | cut -d: -f1)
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
  nl_end "$DEB_SRC"; cat >>"$DEB_SRC" <<EOF
deb http://deb.debian.org/debian $code main contrib non-free non-free-firmware
deb http://deb.debian.org/debian $code-updates main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security $code-security main contrib non-free non-free-firmware
EOF
}
debian_security_add() {
  local code; code=$(. /etc/os-release; echo "${VERSION_CODENAME:-bookworm}")
  backup_file "$DEB_SRC"
  nl_end "$DEB_SRC"; echo "deb http://security.debian.org/debian-security $code-security main contrib non-free non-free-firmware" >>"$DEB_SRC"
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
  backup_file "$f" && put_back "$tmp" "$f"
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
    nl_end "$f"; printf '%s\t%s\n' "$k" "$v" >>"$f"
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
    nl_end "$f"; printf '%s=%s\n' "$k" "$v" >>"$f"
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

# sshd AcceptEnv: variables a client may send into the login session. Names a program loads code or settings from
# (the dynamic linker's LD_*, PYTHON*, PERL5*, RUBY*, NODE_*, BASH_ENV, ENV, IFS, PATH, ...) let a user who may
# only run one forced command run anything; a wildcard that matches one of them counts too. Those names are
# taken out of every AcceptEnv line; a line left with no names is commented out. LANG, LC_* and the like stay.
ssh_acceptenv_bad() { # names... -> the dangerous ones, space separated
  awk -v names="$*" '
    function g2re(t,  r, i, c) { r = "^"; for (i = 1; i <= length(t); i++) { c = substr(t, i, 1)
        if (c == "*") r = r ".*"; else if (c == "?") r = r "."; else if (c ~ /[A-Za-z0-9_]/) r = r c; else r = r "\\" c }
      return r "$" }
    BEGIN { ns = split("LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT PYTHONPATH PYTHONSTARTUP PYTHONHOME PERL5LIB PERL5OPT PERLLIB RUBYOPT RUBYLIB NODE_OPTIONS NODE_PATH BASH_ENV ENV SHELLOPTS BASHOPTS PS4 PROMPT_COMMAND IFS PATH GCONV_PATH JAVA_TOOL_OPTIONS _JAVA_OPTIONS", s, " ")
      n = split(names, a, /[ \t]+/); out = ""
      for (i = 1; i <= n; i++) { t = a[i]; gsub(/"/, "", t); if (t == "") continue; bad = 0
        if (toupper(t) ~ /^(LD_|PYTHON|PERL5|PERLLIB|RUBY|NODE_|JAVA_TOOL|_JAVA)/) bad = 1
        else { re = g2re(t); for (j = 1; j <= ns; j++) if (s[j] ~ re) { bad = 1; break } }
        if (bad) out = out (out == "" ? "" : " ") t }
      print out }'
}
# ssh_acceptenv_names FILE: every name on the file's AcceptEnv lines ("AcceptEnv A B", "AcceptEnv=A", any case),
# up to a trailing # comment, space separated.
ssh_acceptenv_names() {
  awk '{ t = $0; sub(/^[ \t]+/, "", t); k = t; sub(/[ \t=].*/, "", k) }
    tolower(k) == "acceptenv" { rest = substr(t, length(k) + 1); sub(/^[ \t]*=?[ \t]*/, "", rest); sub(/[ \t]*#.*/, "", rest); print rest }' "$1" | tr '\n' ' '
}
ssh_acceptenv_stream() { # sshd_config file -> stdout without the dangerous AcceptEnv names
  awk -v bad=" $2 " '
    { t = $0; sub(/^[ \t]+/, "", t); k = t; sub(/[ \t=].*/, "", k) }
    tolower(k) != "acceptenv" { print; next }
    { rest = substr(t, length(k) + 1); sub(/^[ \t]*=?[ \t]*/, "", rest)
      cmt = ""; c = index(rest, "#"); if (c) { cmt = substr(rest, c); rest = substr(rest, 1, c - 1) }
      n = split(rest, a, /[ \t]+/); keep = ""; drop = ""
      for (i = 1; i <= n; i++) { x = a[i]; gsub(/"/, "", x); if (x == "") continue
        if (index(bad, " " x " ")) drop = drop " " x; else keep = keep " " x }
      if (drop == "") { print; next }
      if (keep == "") { print "# disabled by cp scripts: " $0; next }
      print "# cp scripts took" drop " out of: " $0
      print "AcceptEnv" keep (cmt != "" ? " " cmt : "") }' "$1"
}

# cron_install <cron file> <new content file>
# User crontabs go through crontab(1): cron only rereads the spool when it is told to, so writing the file
# directly leaves the old job running (the Debian netcat backdoor kept respawning for this reason).
cron_install() {
  local f=$1 new=$2
  [[ -s $new || ! -s $f ]] || { echo "the edit of $f came out empty - left unchanged"; return 1; }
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

# ---------- text filters both the Linux and the FreeBSD modules use (file -> new content on stdout) ----------
# sshd_config: PermitRootLogin yes / PermitEmptyPasswords yes inside Match blocks, and outdated algorithms.
SSH_OLD='(3des|blowfish|cast128|aes(128|192|256))-cbc|arcfour(128|256)?|rijndael-cbc@lysator[.]liu[.]se|hmac-md5(-96)?(-etm@openssh[.]com)?|hmac-sha1-96(-etm@openssh[.]com)?|hmac-ripemd160(@openssh[.]com|-etm@openssh[.]com)?|diffie-hellman-group(1|14)-sha1|diffie-hellman-group-exchange-sha1|ssh-dss(-cert-v01@openssh[.]com)?|none'
ssh_weak_stream() {
  awk -v old="^($SSH_OLD)\$" -v only="${2:-}" '
    { t = $0; sub(/^[ \t]+/, "", t); n = split(t, a, /[ \t=]+/); k = tolower(a[1]) }
    k == "match" { inm = 1 }
    inm && (k == "permitrootlogin" || k == "permitemptypasswords") && tolower(a[2]) == "yes" { print "# disabled by cp scripts: " $0; next }
    only != "match" && k ~ /^(ciphers|macs|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|pubkeyacceptedkeytypes|casignaturealgorithms)$/ && a[2] !~ /^-/ {
      v = a[2]; p = ""; if (v ~ /^[+^]/) { p = substr(v, 1, 1); v = substr(v, 2) }
      m = split(v, w, ","); out = ""; hit = 0
      for (i = 1; i <= m; i++) { if (tolower(w[i]) ~ old) { hit = 1; continue } out = out (out == "" ? "" : ",") w[i] }
      if (hit) { if (out == "") print "# disabled by cp scripts: " $0; else print a[1] " " p out; next }
    }
    { print }' "$1"
}
# A start-up file with functions named sudo, su, passwd, ssh ... commented out.
# func_stream FILE [open]: braces are counted from the function's first { to its matching }, outside quotes and comments;
# what follows on that last line stays, unless it only exports the function. A function whose end is not found is left
# alone: "open" lists those lines instead ("line: text").
func_stream() {
  awk -v mode="${2:-}" '
    { L[NR] = $0 }
    function fend(i, s,   c, q, d, p, prev) {   # sets EL, EP: line and column of the matching }
      q = ""; d = 0
      for (; i <= NR; i++) {
        prev = " "
        for (p = (s > 0 ? s : 1); p <= length(L[i]); p++) {
          c = substr(L[i], p, 1)
          if (q == "\047") { if (c == "\047") q = "" }
          else if (c == "\\") p++
          else if (q == "\"") { if (c == "\"") q = "" }
          else if (c == "\047" || c == "\"") { if (!d) return 0; q = c }
          else if (c == "#" && prev ~ /[ \t;]/) break
          else if (c == "{") d++
          else if (c == "}") { if (d && --d == 0) { EL = i; EP = p; return 1 } }
          else if (!d && c !~ /[ \t]/) return 0
          prev = c
        }
        s = 0
      }
      return 0
    }
    END {
      W = "(sudo|su|passwd|ssh|doas|login)"
      for (i = 1; i <= NR; i++) {
        if (match(L[i], "^[ \t]*(function[ \t]+)?" W "[ \t]*[(][ \t]*[)]") || match(L[i], "^[ \t]*function[ \t]+" W "([ \t]|$)")) {
          name = substr(L[i], 1, RLENGTH); gsub(/^[ \t]*(function[ \t]+)?|[ \t]*[(].*$|[ \t]+$/, "", name)
          ok = fend(i, RLENGTH + 1)
          if (ok) { rest = substr(L[EL], EP + 1); sub(/^[ \t;]+/, "", rest); if (rest ~ /^[|&<>]/) ok = 0 }
          if (!ok) { if (mode == "open") print i ": " L[i]; else print L[i]; continue }
          if (mode == "open") { i = EL; continue }
          gone[name] = 1
          for (; i < EL; i++) print "# disabled by cp scripts: " L[i]
          if (rest == "" || rest ~ /^#/ || rest ~ ("^export[ \t]+-f[ \t]+" name "[ \t]*;?[ \t]*(#.*)?$")) print "# disabled by cp scripts: " L[EL]
          else { print "# disabled by cp scripts: " substr(L[EL], 1, EP); print rest }
          continue
        }
        if (mode == "open") continue
        if (match(L[i], "^[ \t]*export[ \t]+-f[ \t]+" W "[ \t]*;?[ \t]*(#.*)?$")) { n = split(L[i], a, /[ \t;]+/); name = (a[1] == "" ? a[4] : a[3]); if (name in gone) { print "# disabled by cp scripts: " L[i]; continue } }
        print L[i]
      }
    }' "$1"
}

# ---------- web shells ----------
# php_code FILE: only the code between <? (or <%) and ?> (%>), with every string emptied and comments dropped, so that SQL,
# signature lists and text cannot look like calls.
php_code() {
  awk '
    { T = T $0 "\n" }
    END {
      n = length(T); st = "h"
      for (i = 1; i <= n; i++) {
        c = substr(T, i, 1); d = substr(T, i, 2)
        if (st == "h") { if (d == "<?" || d == "<%") { st = "c"; i++; if (substr(T, i + 1, 3) == "php") i += 3; out = out " " } continue }
        if (st == "l") { if (c == "\n") { st = "c"; out = out "\n" } else if (d == "?>" || d == "%>") { st = "h"; i++ } continue }
        if (st == "b") { if (d == "*/") { st = "c"; i++ } continue }
        if (st == "\047" || st == "\"") { if (c == "\\") i++; else if (c == st) { out = out c; st = "c" } continue }
        if (d == "?>" || d == "%>") { st = "h"; i++; out = out ";\n"; continue }
        if (d == "//" || c == "#") { st = "l"; continue }
        if (d == "/*") { st = "b"; i++; continue }
        if (c == "\047" || c == "\"") st = c
        out = out c
      }
      gsub(/[ \t]*->[ \t\n]*/, "->", out); gsub(/[ \t]*::[ \t\n]*/, "::", out)
      print out
    }' "$1" 2>/dev/null
}
# webshell_kind FILE: "shell" only without reasonable doubt: a small file (4 KB, 15 lines) that is no part of an application
# (no SQL, classes, objects, includes) and whose code hands a request parameter straight to a command or eval. "maybe" for
# anything else that looks like it: a method called exec, a command line built from input, decoded code. Those are reported.
_WS_F='(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|eval|assert|create_function)'; _WS_R='\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)'
_WS_D='((base64_decode|stripslashes|urldecode|trim|str_rot13|gzinflate|strrev)[[:space:]]*\([[:space:]@]*)*'
WEBSHELL_RE="(^|[^[:alnum:]_>:.\$\\])$_WS_F[[:space:]]*\([[:space:]@]*$_WS_D$_WS_R|\`[[:space:]]*$_WS_R|$_WS_R[[:space:]]*\[[^]]*\][[:space:]]*\([[:space:]]*$_WS_R|getRuntime\(\)\.exec\([[:space:]]*request\.getParameter"
WEBSHELL_MAYBE_RE="(^|[^[:alnum:]_])$_WS_F[[:space:]]*\([^;]*$_WS_R|(^|[^[:alnum:]_])(eval|assert)[[:space:]]*\([[:space:]@]*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev)[[:space:]]*\(|$_WS_R[[:space:]]*\[[^]]*\][[:space:]]*\([[:space:]]*$_WS_R|(echo|print|=)[[:space:]]*\`[^\`]*$_WS_R|exec\([[:space:]]*request\.getParameter"
WEBAPP_RE='(^|[^[:alnum:]_])(select|insert[[:space:]]+into|update|delete[[:space:]]+from|order[[:space:]]+by|where|from)[[:space:]]|->|::|<<<|(^|[^[:alnum:]_$])(include|require|class|namespace|interface|trait|function|use|new)([[:space:](_]|$)'
webshell_kind() {
  grep -Eqi "$WEBSHELL_MAYBE_RE" "$1" 2>/dev/null || return 0
  if (( $(wc -c <"$1") <= 4096 && $(grep -c '[^[:space:]]' "$1") <= 15 )) && ! grep -Eqi "$WEBAPP_RE" "$1" && php_code "$1" | grep -Eqi "$WEBSHELL_RE"; then echo shell; else echo maybe; fi
}
webshell_scan() { # web roots... (70-media.sh of both systems)
  local f k n=0
  while IFS= read -r -d '' f; do
    is_protected_path "$f" && continue
    k=$(webshell_kind "$f"); [[ -n $k ]] || continue
    is_pkg_file "$f" && continue
    n=$((n+1))
    if [[ $k == maybe || ${WEBSHELL_FIX,,} == no ]]; then
      report "web page that $([[ $k == shell ]] && echo "runs what a visitor sends" || echo "may run what a visitor sends - read it"): $f: $(grep -Eim1 "$WEBSHELL_MAYBE_RE" "$f" | cut -c1-120)"
    elif ! is_apply; then would "delete $f (web shell: it runs what a visitor sends)"
    elif forensics_gate "delete $f"; then fix "delete $f (web shell: it runs what a visitor sends; copy in the backup folder)" remove_kept "$f"; fi
  done < <(find -H "$@" -xdev -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.inc' -o -iname '*.jsp' \) -print0 2>/dev/null)
  (( n )) || ok "no web shell in the web roots"
}

# ---------- removing and undoing ----------
# remove_kept FILE: delete it only when the backup folder holds an identical copy.
remove_kept() {
  local b=$CP_BACKUP$1
  backup_file "$1"
  cmp -s "$1" "$b" || { b=$b.before-removal; mkdir -p "$(dirname "$b")"; cp -p "$1" "$b" && cmp -s "$1" "$b"; } || { echo "no good copy of $1 in the backup folder - left in place"; return 1; }
  rm -f -- "$1"
}
# undo_save FILE...: keep the files as they are now (the backup folder has them as they were before the whole run, so
# restoring from there would also undo the run's earlier fixes). undo_back puts them back; undo_drop forgets them.
UNDO_DIR=""
# ser2net_conf_stream FILE MODE [PORTS]: ser2net.yaml (top-level "connection:", "admin:", "define:" blocks, block or
# flow style). MODE "fix" prints the file with:
#  - trace-read / trace-write / trace-both / tracefile options taken out (they copy everything on a serial line into
#    a file); a flow map left empty, or an "options:" key left with no option, is commented out;
#  - an admin: block (the control port: anyone who reaches it can change or read every port) commented out unless it
#    listens on the loopback address;
#  - with PORTS (the README's ports, space separated): a connection whose accepter port is not one of them commented
#    out, unless it listens on the loopback address or its anchor is used elsewhere in the file.
# MODE "report" prints one line per finding instead (also connections that relay to another machine and, without
# PORTS, connections the README may not name), and nothing else.
ser2net_conf_stream() {
  awk -v mode="$2" -v ports=" ${3:-} " '
    function flush(   i, txt, acc, con, host, port, anc, lo, drop, why, t, o, n, k) {
      if (nb == 0) return
      txt = ""; for (i = 1; i <= nb; i++) if (b[i] !~ /^[ \t]*#/) txt = txt " " b[i]
      gsub(/[ \t]+/, " ", txt)
      acc = ""; if (match(txt, /accepter: *"?[a-z0-9]+(,[^,"}]*)?,[0-9]+/)) { acc = substr(txt, RSTART, RLENGTH); sub(/accepter: *"?/, "", acc) }
      con = ""; if (match(txt, /connector: *"?[a-z]+ *, *[^,"}]+/)) { con = substr(txt, RSTART, RLENGTH); sub(/connector: *"?/, "", con); gsub(/ /, "", con) }
      n = split(acc, t, ","); port = (n ? t[n] : ""); host = (n == 3 ? t[2] : "")
      lo = (host ~ /^(127\.[0-9.]+|localhost|::1|\[::1\])$/)
      anc = ""; if (match(b[1], /&[A-Za-z0-9_-]+/)) anc = substr(b[1], RSTART + 1, RLENGTH - 1)
      drop = 0; why = ""
      if (key == "admin" && !lo) { drop = 1; why = "control port (admin) on " acc }
      if (key == "connection" && acc != "" && !lo) {
        if (ports != "  " && index(ports, " " port " ") == 0) {
          if (anc != "" && index(alltxt, "*" anc) > 0) { if (mode == "report") print "connection on port " port " (" con ") is not one of the README ports but its anchor *" anc " is used elsewhere - read it" }
          else { drop = 1; why = "connection on port " port " (" con ") is not one of the README ports" }
        } else if (mode == "report" && ports == "  ") print "connection on port " port " to " con " - set SER2NET_PORTS to the README ports"
        if (mode == "report" && con ~ /^(tcp|udp),/ && con !~ /,(127\.[0-9.]+|localhost|::1)$/ && index(ports, " " port " ") > 0) print "connection on port " port " relays to " con " (a README port: read it)"
      }
      if (drop) {
        if (mode == "report") print why " - commented out"
        else for (i = 1; i <= nb; i++) print (b[i] ~ /^[ \t]*(#|$)/ ? b[i] : "# disabled by cp scripts: " b[i])
      } else for (i = 1; i <= nb; i++) {
        o = b[i]
        if (o !~ /^[ \t]*#/ && o ~ /(trace-(read|write|both)|tracefile)[ \t]*:/) {
          if (mode == "report") { print "trace option copies a serial line into a file: " o " - taken out"; continue }
          if (o ~ /\{/) {
            while (match(o, /,?[ \t]*(trace-(read|write|both)|tracefile)[ \t]*:[ \t]*('"'"'[^'"'"']*'"'"'|"[^"]*"|[^,}]*)/)) o = substr(o, 1, RSTART - 1) substr(o, RSTART + RLENGTH)
            sub(/\{[ \t]*,[ \t]*/, "{", o)
            if (o ~ /^[ \t]*options:[ \t]*\{[ \t]*\}[ \t]*$/) o = "# disabled by cp scripts: " b[i]
            else gsub(/options:[ \t]*\{[ \t]*\}[ \t]*,?[ \t]*/, "", o)
            print o
          } else print "# disabled by cp scripts: " o
          continue
        }
        if (mode != "report") {
          # an "options:" key whose every option was a trace option would be left empty: comment it out too
          if (o ~ /^[ \t]+options:[ \t]*$/) {
            k = 0; ind = match(o, /[^ \t]/)
            for (j = i + 1; j <= nb; j++) { if (b[j] ~ /^[ \t]*(#|$)/) continue; if (match(b[j], /[^ \t]/) <= ind) break; if (b[j] !~ /(trace-(read|write|both)|tracefile)[ \t]*:/) k++ }
            if (k == 0) { print "# disabled by cp scripts: " o; continue }
          }
          print o
        }
      }
      nb = 0
    }
    FNR == NR { alltxt = alltxt " " $0; next }
    /^[A-Za-z][A-Za-z0-9_-]*[ \t]*:/ { flush(); key = $0; sub(/[ \t]*:.*/, "", key); b[++nb] = $0; next }
    /^(%|---|\.\.\.)/ { flush(); if (mode != "report") print; next }
    nb > 0 { b[++nb] = $0; next }
    { if (mode != "report") print }
    END { flush() }' "$1" "$1"
}
# ser2net_harden FILE: the fixes above, with SER2NET_PORTS; ser2net restarted when it was running, and the file put
# back (and ser2net restarted again) if ser2net does not come up with it.
ser2net_harden() {
  local f=$1 r t was=0
  is_protected_path "$f" && return 0
  r=$(ser2net_conf_stream "$f" report "${SER2NET_PORTS[*]}")
  if [[ -z $r ]]; then ok "ser2net ($f): no trace files, no open control port, every connection on a README port"; return 0; fi
  while IFS= read -r t; do report "ser2net ($f): $t"; done <<<"$r"
  cmp -s <(ser2net_conf_stream "$f" fix "${SER2NET_PORTS[*]}") "$f" && return 0
  ser2net_fix() {
    local t; t=$(mktemp) || return 1
    ser2net_conf_stream "$f" fix "${SER2NET_PORTS[*]}" >"$t"
    [[ -s $t ]] || { rm -f "$t"; return 1; }
    undo_save "$f" || { rm -f "$t"; return 1; }
    backup_file "$f"; [[ -L $f ]] && cp -L "$f" "$CP_BACKUP$f.content" 2>/dev/null
    put_back "$t" "$f" || { undo_drop; return 1; }
    systemctl is-active --quiet ser2net 2>/dev/null && was=1
    if (( was )); then
      systemctl restart ser2net 2>/dev/null; sleep 2
      if ! systemctl is-active --quiet ser2net; then
        echo "ser2net did not start with the edited $f - put back"; undo_back "$f"; systemctl restart ser2net 2>/dev/null; return 1
      fi
    fi
    undo_drop
    # read the result again: say done only when nothing the fix should take out is left
    [[ -z $(ser2net_conf_stream "$f" report "${SER2NET_PORTS[*]}" | grep -E ' - (commented out|taken out)$') ]]
  }
  fix "ser2net ($f): take out trace files, a control port open to the network and connections not on the README ports" ser2net_fix
}

undo_save() { local f; UNDO_DIR=$(mktemp -d) || return 1; for f; do mkdir -p "$UNDO_DIR$(dirname "$f")" && cp -p "$f" "$UNDO_DIR$f" || return 1; done; }
undo_back() { local f; for f; do [[ -f $UNDO_DIR$f ]] && cat "$UNDO_DIR$f" >"$f"; done; undo_drop; }
undo_drop() { [[ -n $UNDO_DIR && -d $UNDO_DIR ]] && rm -rf -- "${UNDO_DIR:?}"; UNDO_DIR=""; }

# key_other_config KEY DIR...: a config file under DIR that names this private key and belongs to a program that may read
# it as its own account (exim, slapd, mosquitto, a database ...). Web, mail and VPN servers that open the key as root
# before they give up root are left out. Closing such a key would stop that service.
key_other_config() {
  local k=$1; shift
  grep -rlsIF --exclude-dir=ssl --exclude-dir=nginx --exclude-dir=apache2 --exclude-dir=apache24 --exclude-dir=httpd --exclude-dir=lighttpd --exclude-dir=postfix \
    --exclude-dir=dovecot --exclude-dir=ssh --exclude-dir=letsencrypt --exclude-dir=haproxy --exclude-dir=stunnel --exclude-dir=openvpn --exclude='vsftpd*' \
    -- "$k" "$@" 2>/dev/null | head -1
}

# ---------- listeners and shells on the network (Linux and FreeBSD) ----------
# LISTEN_RE, for one line. nc, ncat or netcat with -l, -e or -c among its own options (a later command's "-c" does not
# count, nor do letters inside a host name such as db-live); socat with LISTEN, EXEC or SYSTEM; a shell wired to /dev/tcp.
# "ssh -i KEY" is not "sh -i", "wget -nc -l 2" is not nc, and wait loops (nc -z host port, </dev/tcp/host/port) are clients.
_NC='(^|[^[:alnum:]_-])(nc(\.traditional|\.openbsd)?|ncat|netcat)([[:space:]]+[^#;&|[:space:]]+)*[[:space:]]+'
_NCEND='([[:space:]=;&|"'"'"')]|$)'
_SH='(^|[^[:alnum:]_.-])(ba|da|z|k|c|tc)?sh'
_NCL="$_NC(-[[:alnum:]]*l[[:alnum:]]*|--listen)$_NCEND"
_NCX="$_NC(-[[:alnum:]]*[ec][[:alnum:]]*|--(exec|sh-exec|lua-exec))$_NCEND"
_SOX='(^|[^[:alnum:]_])socat[[:space:]][^#;&|]*([Ee][Xx][Ee][Cc]|[Ss][Yy][Ss][Tt][Ee][Mm]):'
_SOL='(^|[^[:alnum:]_])socat[[:space:]][^#;&|]*([Tt][Cc][Pp]|[Uu][Dd][Pp])[46]?-[Ll][Ii][Ss][Tt][Ee][Nn]'
_DEVSH="$_SH([[:space:]][^#;|&\"']*)?(>&|&>|<)[[:space:]]*/dev/(tcp|udp)/|<>[[:space:]]*/dev/(tcp|udp)/[^#]*[|][[:space:]]*(/[a-z/]*)?(ba|da|z|k)?sh([[:space:];)&]|\$)|/dev/(tcp|udp)/[^#;|]*[[:space:]]0[<>]&[0-9]"
_SHI="$_SH[[:space:]]+-i([^[:alnum:]_-]|\$)"
LISTEN_RE="$_NCL|$_NCX|$_SOX|$_SOL|$_DEVSH|$_SHI"
# script_kind FILE, for a whole script: "backdoor" when a line hands a shell or program to the network, or when two
# different weaker signs are there; "maybe" for one weaker sign (a plain nc -l, a downloaded or decoded script piped into
# a shell, an interactive shell); nothing otherwise. Only "backdoor" is acted on.
script_kind() {
  local b n=0 e; b=$(grep -Ev '^[[:space:]]*#' "$1" 2>/dev/null)
  grep -Eq "$_NCX|$_SOX|$_DEVSH|$_NCL.*[|][[:space:]]*(/[a-z/]*)?(ba|da|z|k)?sh([[:space:];)&]|\$)|$_SH([[:space:]][^;|]*)?[|][^;]*$_NCL|mkfifo[^#]*$_NCL" <<<"$b" && { echo backdoor; return; }
  for e in "$_NCL" "$_SOL" "$_SHI" "(curl|wget|fetch)[[:space:]][^|]*[|][[:space:]]*(ba|da)?sh([[:space:];)&]|\$)" "base64[[:space:]]+(-d|--decode)[^|]*[|][[:space:]]*(ba|da)?sh([[:space:];)&]|\$)"; do
    grep -Eq "$e" <<<"$b" && n=$((n+1))
  done
  (( n > 1 )) && echo backdoor; (( n == 1 )) && echo maybe; return 0
}
