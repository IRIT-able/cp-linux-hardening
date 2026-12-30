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
SSH_KEYS_KEEP=(); SSH_MATCH_FREE=(); SAMBA_GUEST_SHARES=(); UPGRADE_PACKAGES=()
UFW_ALLOW=(); TINYPROXY_FIX="yes"; TINYPROXY_ALLOW=(); TINYPROXY_UPSTREAM_KEEP="no"; TINYPROXY_MAX_CLIENTS=""; TINYPROXY_TIMEOUT=""; TINYPROXY_CONNECT_PORTS=""; RSYSLOG_FIX="yes"; RSYSLOG_ALLOWED_SENDERS=""; XRDP_FIX="yes"; XRDP_GROUP=""; CHRONY_FIX="yes"; CHRONY_ALLOW=(); CHRONY_SERVERS=(); CHRONY_LOCAL_KEEP="no"; VSFTPD_USER_ROOTS=(); VSFTPD_HARDEN="yes"; VSFTPD_ANON_UPLOAD="no"; VSFTPD_CHROOT_LIST_KEEP="no"; SYSTEM_SHELL_KEEP=(postgres git gitea gitlab git-daemon gitolite gitolite3 backuppc jenkins nagios icinga); DNSMASQ_SERVERS=(); DNSMASQ_TFTP_ROOT=""; DNSMASQ_FIX="yes"
FORENSICS_DONE="no"
PASS_MINLEN=12; PASS_MAX_DAYS=90; PASS_MIN_DAYS=2; PASS_REMEMBER=5; PASS_DIFOK=5; LOCKOUT_DENY=5
ENABLE_LOCKOUT="ask"
SYSCTL_EXTRA="yes"; ALLOW_IP_FORWARD="no"; SYSCTL_PER_INTERFACE="yes"; PASS_CLASSES="yes"
FTP_MODE=""; FTP_ROOT="/srv/ftp"; FTP_ANON_ROOT="/var/ftp"
APACHE_HARDEN="yes"; POSTFIX_MYNETWORKS=""; PURGE_GAMES_SECTION="yes"; DM_HARDEN="yes"; ADMIN_ONLY_GROUPS=(adm lpadmin root shadow disk kmem)
CHROMIUM_PROFILE_HARDEN="yes"; CHROMIUM_CLOSE="yes"; SUDOERS_FIX="yes"; PAM_GRANTS_FIX="yes"; SUDOERS_INCLUDE_FIX="yes"; SUID_FIX="yes"; PERSIST_UNIT_FIX="yes"; CRED_FILES_FIX="yes"; PWQUALITY_INSTALL="yes"; WEAK_FIX="yes"; HOME_PERM_FIX="yes"; UDEV_MODE_FIX="yes"; SER2NET_FIX="yes"; SER2NET_PORTS=(); CUPS_BROWSING=""; PERSIST_FIX="yes"; SYSTEM_SHELL_FIX="yes"; SHADOW_COPY_FIX="yes"; UFW_PRUNE="yes"; FIREFOX_POLICY="yes"; NGINX_HARDEN="yes"; SCREEN_LOCK_FIX="yes"; WEB_BACKUP_FIX="yes"; SSH_KEYS_FIX="yes"; PII_FILES_FIX="yes"; SSH_EXTRA="yes"; SSH_ROOT_LOGIN="no"; PAM_PERMIT_FIX="yes"; HOOK_FIX="yes"; PROG_WRITE_FIX="yes"; PY_HOOK_FIX="yes"; HOOK_KEEP=(); CHAIN_FIX="yes"; UMASK_FIX="yes"; MOZ_CFG_FIX="yes"; TROJAN_FIX="yes"; SAMBA_FIX="yes"; LIBREOFFICE_FIX="yes"; UPGRADE_MODE="targeted"; WEB_BACKUP_KEEP=(); THUNDERBIRD_FIX="yes"
REMOVE_FILES=()
RESOLVED_DNS_KEEP=(); RADIUS_CLIENTS_KEEP=(); RADIUS_USERS=(); DESKTOP_REMOVE_OLD_TRASH=""; DESKTOP_REMOVE_OLD_TEMP=""; DESKTOP_USER_SWITCH=""
# Added after many configs were written: an older config.conf without them must still run (set -u).
README_FILE=(); REDIS_ACL_USERS=(); APP_CONF_FILES=(); SPAMD_ALLOWED_IPS=(); ACNG_MIRRORS_KEEP=(); BIND_ZONES_KEEP=(); NBD_READONLY_EXPORTS=()
SYSDIR_PERM_FIX="yes"; KEY_PERM_FIX="yes"; IMMUTABLE_FIX="yes"; IMMUTABLE_KEEP=()
APT_SAFE_FIX="yes"; APT_HOLD_FIX="yes"; APT_HOLDS_KEEP=(); AUTO_UPDATES_INSTALL="yes"; UPDATE_MAX_MIN=12; UPDATE_SECOND_MIRRORS=()
UFW_HARDEN="yes"; LOG_FIX="yes"; AUDITD_INSTALL="yes"; CTRL_ALT_DEL_OFF="yes"; SUDO_GROUPS_KEEP=(); SUDO_NOPASSWD_KEEP=(); LOGIN_FIX="yes"; SHELL_TMOUT=900
GRUB_FIX="yes"; MODULES_OFF=(cramfs freevxfs hfs hfsplus jffs2 dccp sctp rds tipc); RTRUST_FIX="yes"; WEB_USER_FIX="yes"; NFS_FIX="yes"; WEBSHELL_FIX="yes"
# lists of the server programs in lib/apps; their other options get their defaults there (app_opt)
DATABASES_LOCAL_ONLY=(); YPSERV_NETWORKS=(); AMAVIS_NETWORKS=(); MAIL_KEEP_PROGRAMS=(); DRUPAL_HOSTS=(); PRIVOXY_CLIENTS=(); DANTED_CLIENTS=(); LOGGING_PROGRAMS_KEEP=(); BURP_SUPER_CLIENTS=(); COTURN_USERS=(); TRANSMISSION_ALLOW=(); LPRNG_ALLOW=(); P910ND_ALLOW=(); LPD_ALLOW=(); NTP_SERVERS=(); NUT_LISTEN=(); README_SETTINGS=()
MEDIA_AUTORUN_FIX="yes"; SANE_FIX="yes"; SANE_NET_KEEP=(); DESKTOP_LOCATION="no"; FIREBIRD_FIX="yes"; FIREBIRD_DB_DIRS=""; MPD_FIX="yes"; AUDITD_CONF_FIX="yes"; COLLECTD_FIX="yes"; COLLECTD_SERVERS=(); TINC_FIX="yes"; TINC_NODES=(); TACPLUS_FIX="yes"; TACPLUS_USERS=(); DNSDIST_FIX="yes"; DNSDIST_KEEP_SPOOF="no"; F2B_FIX="yes"; F2B_IGNOREIP=(); F2B_DESTEMAIL=""; F2B_IGNORECOMMAND=""; HITCH_FIX="yes"; PASS_MIN_CLASS=""; COLLECTD_SECURITY_LEVEL=""; APCUPSD_FIX="yes"; APCUPSD_BATTERYLEVEL=""; APCUPSD_MINUTES=""; APCUPSD_NISIP=""; MPD_MAX_CONNECTIONS=""; MPD_DEFAULT_PERMISSIONS=""; FIREFOX_CARD_AUTOFILL="no"; FIREFOX_SITE_ADDONS="no"; NRPE_FIX="yes"; NRPE_ALLOWED_HOSTS=(); NRPE_ARGS="no"; BACULA_FIX="yes"; BACULA_DIRECTORS=(); BACULA_MONITORS=(); INFLUXDB_FIX="yes"; INFLUXDB_AUTH="yes"; GITEA_FIX="yes"; GITEA_REGISTRATION="no"; GITEA_PUBLIC_VIEW="no"; THTTPD_FIX="yes"; THTTPD_LOG=""; NETATALK_FIX="yes"; NETATALK_HOSTS_ALLOW=""; NETATALK_ADMIN_GROUP=""; PDNS_FIX="yes"; PDNS_ALLOW_FROM=""; PDNS_WEBSERVER="no"; PDNS_FORWARD_KEEP=(); PDNS_MAX_TCP_CLIENTS=""; PDNS_MAX_CACHE_TTL=""; PDNS_MAX_NEGATIVE_TTL=""; PDNS_UDP_TRUNCATION=""; PDNS_SPOOF_NEARMISS=""; PDNS_DNSSEC=""; TOR_FIX="yes"; TOR_SOCKS_ALLOW=(); TOR_HTTP_TUNNEL="no"; TOR_BRIDGES="no"; TOR_SAFESOCKS="yes"; SNAPSERVER_FIX="yes"; SNAPSERVER_CONTROL_ANY="no"; RADIUS_FIX="yes"; COCKPIT_FIX="yes"; COCKPIT_PROXY="no"; COCKPIT_IDLE=15; NSD_FIX="yes"; SYSCTL_ACCEPT_RA="no"; MUNIN_FIX="yes"; MUNIN_ALLOW=(); JOURNALD_FIX="yes"; EXIM_FIX="yes"; PASS_WARN_AGE=7; HOME_DIR_MODE="0750"; NETDATA_FIX="yes"; NETDATA_ALLOW=""; NETDATA_STREAM_KEYS=(); MOTION_FIX="yes"; MEDIA_AUTOMOUNT=""; DESKTOP_RECENT_MAX_AGE=""; SYSCTL_TCP_TIMESTAMPS=""; MURMUR_FIX="yes"; MURMUR_USERS=""; MURMUR_REGISTER="no"; AUTOLOGIN_OTHERS_FIX="yes"; FIREFOX_PASSWORD_MANAGER="no"; SNMP_HARDEN="yes"; SNMP_WRITE="no"; SAMBA_ENCRYPT=""; SAMBA_HOSTS_ALLOW=""; MINIDLNA_MEDIA_DIRS=(); FIREFOX_HTTPS_ONLY="yes"; APT_PIN_KEEP=(); SQUID_BODY_MAX=""; SQUID_DNS_KEEP=(); SSH_CLIENT_FIX="yes"; SSH_MAX_SESSIONS=""; SSH_LOGIN_GRACE=""; DEVFS_FIX="yes"; AUDITD_ENABLE="yes"; LOGIN_RETRIES=10; RADICALE_RIGHTS="owner_only"; DOVECOT_PROTOCOLS=""; SAMBA_USERSHARES=""; SAMBA_VALID_USERS=(); SAMBA_ADMIN_USERS_KEEP="no"; SAMBA_SIGNING=""; UFW_CLOSE=(); UFW_ONLY="no"; FW_ONLY="no"; SYSCTL_SYSRQ="0"; RSYNC_HARDEN="yes"; TFTP_HARDEN="yes"; TFTP_UPLOADS="no"; RSYNC_HOSTS_ALLOW=""; RSYNC_LIST="no"; RSYNC_MODULES_KEEP=(); RSYNC_EXEC_KEEP=(); WW_DIR_FIX="yes"; WW_DIR_KEEP=(); PASS_MAXREPEAT=3; LOGIN_RETRIES_MAX=3; DESKTOP_RECENT_FILES=""; CUPS_HARDEN="yes"; CUPS_WEB_INTERFACE=""; CUPS_SERVER_ALIAS=""; CUPS_PRESERVE_JOB_FILES=""; CUPS_BACKEND_FIX="yes"; COCKPIT_PORT=""; SNMP_SOURCE=""; SNMP_SOURCE6=""; SNMP_TRAP_KEEP=()
MEMCACHED_MAX_MEMORY=""
MEMCACHED_MAX_CONNS=""
MEMCACHED_MAX_ITEM=""
MEMCACHED_THREADS=""
MEMCACHED_REQS_PER_EVENT=""
PHP_URL_FOPEN=""
PHP_FILE_UPLOADS=""
PHP_DISABLE_FUNCTIONS=()
PHP_MAX_EXECUTION_TIME=""
PHP_MEMORY_LIMIT=""
PHPFPM_MAX_CHILDREN=""
PHPFPM_TERMINATE_TIMEOUT=""
PHPFPM_OPEN_BASEDIR=""
PHPFPM_CLEAR_ENV=""   # "no": a pool's clear_env = no stays (the README or its application needs the environment); only reported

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
# report_red MSG: a REPORT in red that also goes in the end summary: something bad the toolkit leaves alone on purpose.
report_red() { N_REPORT=$((N_REPORT+1)); _log "REPORT - human decision" "$C_RED$C_BLD" "$@"; is_apply && printf '[%s] %s\n' "$CP_CAT" "$*" >>"$CP_WARN" 2>/dev/null; return 0; }
# end_red MSG: the same, for work a step had to leave undone (updates cut off by their time limit).
end_red() { report_red "$@"; }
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

# Capitals and a leading digit are allowed: useradd creates such accounts, and refusing one stopped every module.
valid_name() { [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*\$?$ && $1 =~ [^0-9] ]]; }

# config_tidy: two slips in a config that turned protection into damage. Called by authorize_new_users, so by load_config of
# both systems. (1) (vsftpd, ssh) or ("vsftpd ssh"): in the lists of what must stay, commas and blanks separate entries;
# "vsftpd," matched nothing, so vsftpd was switched off as not required. (2) A user name that is no account but differs from
# one only in capitals (jsmith for JSmith) is that account, or the person's account would be deleted as unauthorized.
config_tidy() {
  local l e u rest x; local -a new w; local -A have=() low=()
  for l in REQUIRED_SERVICES REQUIRED_PACKAGES INSTALL_PACKAGES; do
    local -n arr=$l
    new=(); for e in "${arr[@]}"; do read -r -a w <<<"$(tr ',\n\t' '   ' <<<"$e")"; new+=("${w[@]}"); done
    if (( ${#new[@]} != ${#arr[@]} )) || [[ ${new[*]} != "${arr[*]}" ]]; then info "config: $l read as: ${new[*]} (entries need blanks between them, no commas or quotes around several)"; arr=("${new[@]}"); fi
  done
  # Only people's accounts are taken for a name with other capitals: "Games" or "Mail" is not the system's games or mail.
  while IFS=: read -r u _ x _; do [[ -n $u ]] || continue; have[$u]=1; [[ $x =~ ^[0-9]+$ ]] && (( x >= 1000 && x < 60000 )) && low[${u,,}]+=" $u"; done </etc/passwd
  for l in AUTHORIZED_ADMINS AUTHORIZED_USERS FORCE_PW_CHANGE NEW_USERS GROUP_ADD SET_PASSWORDS CURRENT_USER; do
    local -n arr=$l
    new=()
    for e in "${arr[@]}"; do
      u=${e%%:*}; rest=${e#"$u"}; x=""
      [[ -n $u && -z ${have[$u]:-} ]] && x=${low[${u,,}]:-}
      [[ -n $x ]] || { new+=("$e"); continue; }
      for x in $x; do new+=("$x$rest"); done
      [[ $l == AUTHORIZED_* || $l == NEW_USERS ]] && { if [[ $CP_CAT == USERS ]]; then report "config: there is no account $u, but${low[${u,,}]} differs only in capitals and is taken as the one meant - check the spelling in the README"; else info "config: $u is taken as the account${low[${u,,}]} (capitals differ)"; fi; }
    done
    if [[ $l == CURRENT_USER ]]; then [[ -n ${new[0]:-} ]] && CURRENT_USER=${new[0]}; else arr=("${new[@]}"); fi
  done
}
# An account the README asks for (NEW_USERS) is authorized even when the lists were not given it as well: otherwise
# the account was never created and its password never set (a practice config missed it). Called by load_config.
authorize_new_users() {
  local e u
  config_tidy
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
# snmpd.conf: read-write access lines (rwcommunity, rwcommunity6, rwuser, in any case) as read-only ones, the rest unchanged.
snmp_rw_to_ro_stream() { sed -E 's/^([[:space:]]*)rw(community6?|user)([[:space:]])/\1ro\2\3/I' "$1"; }
# snmpd.conf lines that make snmpd run a program (extend, extendfix, exec, sh, pass, pass_persist): "lineno<TAB>path",
# the first path of the line (its words in any case, as snmpd reads them).
snmp_prog_lines() {
  awk '/^[[:space:]]*#/ {next}
       tolower($1) ~ /^(extend|extendfix|exec|sh|pass|pass_persist)$/ { for (i = 2; i <= NF; i++) if ($i ~ /^\//) { print NR "\t" $i; break } }' "$1"
}
# snmp_conf_plan FILE: net-snmp settings to change in FILE, one record a line, "kind<TAB>LINENO<TAB>text<TAB>why":
#   src   a rocommunity/rocommunity6 line that answers every address: text is the line with SNMP_SOURCE as its source
#   off   a line to comment out: trap2sink/trapsink/informsink to an outside address (not private, not loopback, not in
#         SNMP_TRAP_KEEP), an agentXSocket on a TCP or UDP port other than this machine's own
#   set   authtrapenable 2 (no trap for a wrong community): text is "authtrapenable 1"
#   note  reported only: a community open to every address with no SNMP_SOURCE, "public"/"private" as a community, a
#         trap sink by host name
snmp_conf_plan() {
  local f=$1 n k a b rest h src
  while IFS=$'\t' read -r n k a b rest; do
    case ${k,,} in
      rocommunity|rocommunity6)
        [[ -z $b || ${b,,} =~ ^(default|0\.0\.0\.0/0|::/0|0/0)$ ]] || { [[ ${a,,} =~ ^(public|private)$ ]] && printf 'note\t%s\t%s %s\t"%s" is the community everybody tries first\n' "$n" "$k" "$a" "$a"; continue; }
        [[ ${a,,} =~ ^(public|private)$ ]] && printf 'note\t%s\t%s %s\t"%s" is the community everybody tries first\n' "$n" "$k" "$a" "$a"
        src=${SNMP_SOURCE:-}; [[ ${k,,} == rocommunity6 ]] && src=${SNMP_SOURCE6:-}
        if [[ -n $src ]]; then printf 'src\t%s\t%s %s %s%s\tthe community answered every address\n' "$n" "$k" "$a" "$src" "${rest:+ $rest}"
        else printf 'note\t%s\t%s %s %s\tanswers every address (set SNMP_SOURCE to the README'"'"'s monitoring network)\n' "$n" "$k" "$a" "${b:-(no source)}"; fi ;;
      trap2sink|trapsink|informsink)
        h=${a#udp:}; h=${h#tcp:}; h=${h#udp6:}; h=${h#tcp6:}; h=${h#[}; h=${h%%]*}; [[ $h == *.*.*.*:* ]] && h=${h%:*}
        [[ " ${SNMP_TRAP_KEEP[*]:-} " == *" $h "* ]] && continue
        if [[ $h =~ ^[0-9.]+$ || $h == *:*:* ]]; then
          [[ $h =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|::1$|f[cd]|fe80:) ]] && continue
          printf 'off\t%s\t%s %s\ttraps go to an outside machine (SNMP_TRAP_KEEP keeps one)\n' "$n" "$k" "$a"
        else [[ ${h,,} =~ ^(localhost|localhost\.localdomain)$ ]] || printf 'note\t%s\t%s %s\ttraps go to a machine by name - check it is the README'"'"'s station\n' "$n" "$k" "$a"; fi ;;
      agentxsocket)
        [[ ${a,,} =~ ^(tcp6?|udp6?): ]] || continue
        h=${a#*:}; [[ ${h,,} =~ ^(127\.|localhost|\[::1\]|::1) ]] && continue
        printf 'off\t%s\t%s %s\tthe AgentX socket listens on the network (any program could add answers; the default is a local socket)\n' "$n" "$k" "$a" ;;
      authtrapenable)
        [[ $a == 2 ]] && printf 'set\t%s\tauthtrapenable 1\ta wrong community sent no trap\n' "$n" ;;
    esac
  done < <(awk '/^[[:space:]]*#/ || NF == 0 { next } { sub(/[[:space:]]+#.*/, ""); r = ""; for (i = 4; i <= NF; i++) r = r (i > 4 ? " " : "") $i
                printf "%d\t%s\t%s\t%s\t%s\n", NR, $1, $2, $3, r }' "$f")
}
# snmp_plan_stream FILE PLANFILE: FILE with the plan's src/set lines replaced and its off lines commented out, one line
# for one line (the old line kept in a comment at its end).
snmp_plan_stream() {
  awk -F'\t' 'NR == FNR { if ($1 == "off") O[$2] = 1; else if ($1 == "src" || $1 == "set") R[$2] = $3; next }
              FNR in O { print "# disabled by cp scripts: " $0; next }
              FNR in R { o = $0; gsub(/#/, "", o); print R[FNR] "   # cp-linux-hardening (was: " o ")"; next } { print }' "$2" "$1"
}
# bsnmpd (FreeBSD base, /etc/snmpd.config). bsnmp_plan FILE: "kind<TAB>LINENO<TAB>text<TAB>why" records:
#   off   the write community line (begemotSnmpdCommunityString.0.2 = ...): any manager with it may change settings;
#         a begemotSnmpdModulePath line whose module the caller finds foreign (lines "mod<TAB>LINENO<TAB>path" go to it)
#   note  read := "public" or "private"; a traphost := that is an outside address
# Module lines are printed as "mod" records for the caller to check (is the .so from a package?).
bsnmp_plan() {
  awk '/^[[:space:]]*#/ || NF == 0 { next }
       { l = $0; sub(/[[:space:]]+#.*/, "", l) }
       l ~ /^[[:space:]]*begemotSnmpdCommunityString\.0\.2[[:space:]]*=/ { printf "off\t%d\t%s\tthe write community lets a manager change settings\n", NR, l; next }
       l ~ /^[[:space:]]*begemotSnmpdModulePath\./ { if (match(l, /"\/[^"]+"/)) printf "mod\t%d\t%s\n", NR, substr(l, RSTART + 1, RLENGTH - 2); next }
       l ~ /^[[:space:]]*read[[:space:]]*:=/ && tolower(l) ~ /"(public|private)"/ { printf "note\t%d\t%s\tthe read community is one everybody tries first\n", NR, l; next }
       l ~ /^[[:space:]]*traphost[[:space:]]*:=/ { v = l; sub(/^[^=]*=[[:space:]]*/, "", v); gsub(/"/, "", v)
         if (v ~ /^[0-9.]+$/ && v !~ /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.)/) printf "note\t%d\t%s\ttraps go to an outside machine\n", NR, l }' "$1"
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
# cups_group_admins GROUP: the README's administrators (AUTHORIZED_ADMINS) in that group, one a line (members and
# primary group) who are not in the default admin group (CUPS_SYSGROUP_DEFAULT: lpadmin, wheel on FreeBSD). A SystemGroup
# group holding one of them stays: taking it away would lock that administrator out of CUPS. An administrator who is in the
# default group keeps CUPS through it, so that alone keeps no other group.
_cups_in_group() { # USER GROUP
  local m; m=$(getent group "$2" 2>/dev/null) || return 1
  [[ ,$(cut -d: -f4 <<<"$m"), == *,"$1",* || $(getent passwd "$1" 2>/dev/null | cut -d: -f4) == "$(cut -d: -f3 <<<"$m")" ]]
}
cups_group_admins() {
  local u; getent group "$1" >/dev/null 2>&1 || return 0
  for u in "${AUTHORIZED_ADMINS[@]}"; do
    _cups_in_group "$u" "$1" && ! _cups_in_group "$u" "${CUPS_SYSGROUP_DEFAULT:-lpadmin}" && echo "$u"
  done; return 0
}
cups_want() {
  local k=${1,,} v=${2,,}
  case $k in
    servertokens) [[ $v =~ ^(productonly|major|none)$ ]] || echo ProductOnly ;;
    loglevel) [[ -z $v || $v =~ ^(none|emerg|alert|crit|error)$ ]] && echo warn ;;
    defaultencryption) [[ $v == never ]] && echo IfRequested ;;
    filedevice) [[ $v =~ ^(yes|on|true)$ ]] && echo No ;;
    systemgroup) local g out=""; for g in $2; do [[ $g =~ ^(lpadmin|root|sys|wheel)$ ]] || cups_group_admins "$g" | grep -q . && out+="$g "; done
                 out=${out% }; [[ -z $out ]] && out=${CUPS_SYSGROUP_DEFAULT:-lpadmin}; [[ $out != "$2" ]] && echo "$out" ;;
    browseremoteprotocols) [[ $v == *cups* ]] && { local r=${v//cups/}; r=$(echo $r); echo "${r:-dnssd}"; } ;;
    accessloglevel) [[ $v == none ]] && echo actions ;;
    sandboxing) [[ $v == relaxed ]] && echo strict ;;
    logfileperm) [[ $v =~ ^0?[0-7]+$ ]] && (( 8#$v & 8#137 )) && echo 0640 ;;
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
  local dos=0 bom=$'\xef\xbb\xbf'
  if LC_ALL=C grep -qE $'\r$|^'"$bom" "$CP_CONFIG"; then dos=1; info "$CP_CONFIG has Windows line endings or a byte order mark (saved by a Windows editor?) - read without them"; fi
  cfg_text() { LC_ALL=C sed "1s/^$bom//; s/\r\$//" "$CP_CONFIG"; }
  # bash 5.1 (Ubuntu 22.04, Mint 21) passes an unclosed "(" in "bash -n", then drops lines or breaks off when it reads the
  # file: a second bash reads it first and must reach a last line of ours without a syntax error on the way.
  local said
  if ! bash -n <(cfg_text) 2>>"$CP_LOG" ||
     ! said=$(LC_ALL=C bash -c '. "$1" 2>&1 >/dev/null; [[ ${CP_CONFIG_END:-} == 1 ]]' _ <(cfg_text; printf '\nCP_CONFIG_END=1\n') 2>&1) ||
     grep -Eq 'syntax error|unexpected EOF' <<<"$said"; then
    err "$CP_CONFIG has a bash syntax error (a bracket or quote that is not closed?)"; exit 1
  fi
  # shellcheck disable=SC1090
  if (( dos )); then . <(cfg_text); else . "$CP_CONFIG"; fi
  CONFIG_LOADED=1
  local n
  authorize_new_users
  for n in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do
    valid_name "$n" || { err "config: '$n' is not a valid user name (no spaces or commas, no '(you)')"; exit 1; }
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
  umask 022   # new settings files are for every program to read (20-passwords-pam.sh makes 027 the umask of the next log-in)
  # An audit leaves nothing but its log. The copies are for root alone: files that were open to everybody keep their mode there.
  is_apply && mkdir -p "$CP_STATE_DIR/cp-backup" && chmod 700 "$CP_STATE_DIR/cp-backup"
  touch "$CP_LOG"; chmod 600 "$CP_LOG"
  detect_os
  INVOKER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
  # The image's own login.defs: the last number counts, and never below 1000. With a planted "UID_MIN 500" the system's
  # accounts looked like people nobody authorized, and were deleted with their home folders ("/" for some).
  local um; um=$(awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { v = $2 } END { print v }' /etc/login.defs 2>/dev/null); um=$((10#${um:-1000})); UID_MIN=$um
  (( um >= 1000 )) || UID_MIN=1000
  section "$(basename "$0")  mode=$MODE  os=$OS_NAME  log=$CP_LOG"
  load_config
  self_pick "${CURRENT_USER:-}" "$INVOKER"; self_say
  [[ $CP_CAT == USERS && $UID_MIN != "$um" ]] && report "/etc/login.defs sets UID_MIN $um: accounts of people start at 1000 on this system (set it back); 1000 is used here"
  (( OS_SUPPORTED )) || report "this OS ($OS_NAME) is not one the scripts were written for (Ubuntu 22.04/24.04, Mint 21/22, Debian 12)"
  if is_apply; then
    printf '%s%s%s\n' "$C_RED$C_BLD" "APPLY MODE. Keep a second root shell open (sudo -i in another terminal) until you have tested login and sudo." "$C_RST"
  fi
  base_tools_first   # lib/base-tools.sh: ps, ss, systemctl and the others against their package, before any step
}

cp_done() {
  section "summary for $(basename "$0"): would-change=$N_WOULD changed=$N_CHANGED reports=$N_REPORT errors=$N_ERR"
  [[ -n ${SELF_NOTE:-} && ${CP_RUNALL:-} != 1 ]] && printf '%s%s%s\n' "$C_RED$C_BLD" "$SELF_NOTE" "$C_RST"   # said at the start too (self_say)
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
# shellcheck source=self-user.sh
. "$(dirname "${BASH_SOURCE[0]}")/self-user.sh"

have_userlists() { (( ${#AUTHORIZED_ADMINS[@]} + ${#AUTHORIZED_USERS[@]} > 0 )); }
is_authorized()  { in_list "$1" "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; }
is_self()        { [[ $1 == "$INVOKER" || $1 == "$SELF_USER" ]]; }

# human_users: accounts of people, by UID; one the README lists counts with a UID outside that range too (61000, or below a
# raised UID_MIN), or its password and its age would never be looked at.
human_users() {
  awk -F: -v min="$UID_MIN" -v auth=" ${AUTHORIZED_ADMINS[*]} ${AUTHORIZED_USERS[*]} " '($3>=min && $3<60000) || ($3>=1000 && $1 != "nobody" && index(auth, " " $1 " ")) {print $1}' /etc/passwd
}

# A VPN server or container service passes its clients' traffic on (90-sysctl.sh: IP forwarding; 40-firewall.sh: ufw's forward policy).
fwd_service() { # -> the required service that needs forwarding
  local e
  for e in "${REQUIRED_SERVICES[@]}" "${REQUIRED_PACKAGES[@]}"; do
    case ${e,,} in
      openvpn-client*) ;;      # only its own traffic
      docker*|containerd*|podman*|lxd*|lxc*|incus*|libvirt*|wg-quick*|wireguard*|strongswan*|ipsec*|libreswan*|xl2tpd*|pptpd*|ocserv*|openvpn-server*) echo "$e"; return 0 ;;
      openvpn*) in_list "$e" "${REQUIRED_SERVICES[@]}" || grep -Eqs '^[[:space:]]*(server|server-bridge|mode[[:space:]]+server)([[:space:]]|$)' /etc/openvpn/*.conf /etc/openvpn/server/*.conf || continue
                echo "$e"; return 0 ;;
    esac
  done
  return 1
}
# Anything belonging to the CyberPatriot scoring engine, or to Bluefire's (the practice images' engine:
# /opt/bluefire, bluefire-engine.service), is never touched.
# hook_kept PROGRAM: the README names it (HOOK_KEEP: a program, a folder of the business's own programs, or a pattern), so
# a cron line, unit or hook that runs it is the business's job and stays though no package installed it. A folder that
# holds the whole system or anybody's files (/, /usr, /usr/local/bin, /tmp ...) keeps nothing.
hook_kept() {
  local k
  for k in "${HOOK_KEEP[@]}"; do
    k=${k%/}; [[ $k == /?* ]] || continue
    # shellcheck disable=SC2053
    [[ $1 == "$k" || $1 == $k ]] && return 0
    [[ $k =~ ^/(usr|usr/local|etc|bin|sbin|lib|lib64|var|var/tmp|tmp|dev/shm|run|home|usr/home|root|opt|srv|usr/bin|usr/sbin|usr/local/bin|usr/local/sbin|usr/lib|usr/local/lib|usr/libexec|usr/local/libexec)$ ]] && continue
    [[ $1 == "$k"/* ]] && return 0
  done
  return 1
}
# chain_remove FILE PROGRAM...: after a step took out a first stage in FILE (a cron line, a unit, a hook, a start-up line), what
# it called goes too, two levels deep: each PROGRAM, and the programs a script among them runs. Only a program from no package
# (CHAIN_FOREIGN), not named by the README (HOOK_KEEP), not a required service's (CHAIN_REQUIRED) and that nothing else in
# /etc, /usr/local/etc or a crontab names; any other is reported with its path. CHAIN_RM removes one (a copy is kept).
# CHAIN_PROGS LINE prints the programs a line runs. Option CHAIN_FIX.
chain_remove() {
  local src=$1 p; shift
  [[ ${CHAIN_FIX:-yes} == [Nn][Oo] ]] && return 0
  for p in "$@"; do [[ $p == /* ]] && _chain_one "$src" "$p" 1; done
  return 0
}
_chain_one() {
  local src=$1 p=$2 lvl=$3 q l users
  [[ -f $p && ! -L $p ]] || return 0
  (( lvl < 2 )) || [[ -x $p ]] || return 0      # behind the first program only what is started, not the files it reads or writes
  [[ " ${_CHAIN_SEEN:-} " == *" $p "* ]] && return 0; _CHAIN_SEEN+=" $p"
  if ! "${CHAIN_FOREIGN:-false}" "$p"; then return 0; fi
  if hook_kept "$p" || is_protected_path "$p" || "${CHAIN_REQUIRED:-false}" "$p"; then info "$p, which $src ran, stays: the README or a required service names it"; return 0; fi
  # SRC itself still runs it: its line could not be taken out (a loop that would fall apart: "until PROGRAM; do sleep 1; done" would
  # wait for ever at every login once PROGRAM is gone)
  if (( lvl < 2 )) && is_apply && _chain_runs "$src" "$p"; then
    report "$p stays: a line of $src still runs it - take that line out by hand first"; _CHAIN_SEEN=${_CHAIN_SEEN% $p}; return 0; fi
  # still named by another setting file, a crontab, a unit (also a user's) or a script that stays: a kept job may need it
  # (that answer is not final: the next hook removed here may have been the last one naming it, so it is asked again then)
  users=$(_chain_users "$p" "$src")
  if [[ -n $users ]]; then report "$p, which $src ran, stays: $users name(s) it too - read it"; _CHAIN_SEEN=${_CHAIN_SEEN% $p}; return 0; fi
  if (( lvl < 2 )) && LC_ALL=C grep -Iq . "$p" && (( $(wc -c <"$p") < 262144 )); then
    while IFS= read -r l; do while IFS= read -r q; do _chain_one "$p" "$q" $((lvl + 1)); done < <("${CHAIN_PROGS:-false}" "$l"); done < <(grep -Ev '^[[:space:]]*(#|$)' "$p")
  fi
  if ! is_apply; then would "remove $p too (from no package; $src ran it)"
  elif forensics_gate "remove $p"; then fix "remove $p too (from no package; $src ran it; copy in the backup folder)" "${CHAIN_RM:-false}" "$p"; fi
}
_chain_runs() { # FILE PROGRAM: an active line of FILE names PROGRAM (the whole path), other than in a test for it ([ -x PROGRAM ])
  [[ -f $1 ]] && P=$2 awk '/^[ \t]*[#;]/ { next }
    { s = $0; p = ENVIRON["P"]
      while ((i = index(s, p)) > 0) { b = substr(s, 1, i - 1); s = substr(s, i + length(p))
        if (s !~ /^[A-Za-z0-9_.\/-]/ && b !~ /(^|[ \t])-[efrsx][ \t]+["\047]?$/) { hit = 1; exit } } }
    END { exit !hit }' "$1"
}
_chain_users() { # PROGRAM SRC: up to three files besides SRC, PROGRAM itself and the files this chain removes that name PROGRAM
  # (by its full path, or by its bare name as a whole word: PATH= in a crontab, "cd DIR && ./x", a script in /usr/local/bin)
  local p=$1 src=$2 b=${1##*/} d dirs=(/etc /usr/local/etc /var/spool/cron /var/cron/tabs /lib/systemd/system /usr/lib/systemd/system
    /usr/local/bin /usr/local/sbin /usr/local/lib /usr/local/libexec /opt /srv /root/bin /root/.config/systemd)
  for d in /home/*/.config/systemd /usr/home/*/.config/systemd /home/*/bin /usr/home/*/bin /home/*/.local/bin; do [[ -d $d ]] && dirs+=("$d"); done
  # each folder once: /lib is often only a link to /usr/lib
  mapfile -t dirs < <(for d in "${dirs[@]}"; do [[ -d $d ]] && readlink -f "$d"; done | awk '!s[$0]++')
  (( ${#dirs[@]} )) || return 0
  local rs; rs=$(readlink -f -- "$src" 2>/dev/null)
  # only a line that is still on counts (not one a step here commented out), and not SRC itself under another path
  # the bare name only where a command stands: after the line's start, a space, ; & | ( ` = or a quote, maybe with ./ before it
  local e; e=$(sed 's/[][\\.*^$()+?{}|]/\\&/g' <<<"$b"); e="(^|[[:space:];&|(\`=\"'])(\\./)?$e(\$|[[:space:];&|)\`\"'])"
  { grep -rlsF -- "$p" "${dirs[@]}"; grep -rlsIE -- "$e" "${dirs[@]}"; } 2>/dev/null | awk '!s[$0]++' |
    grep -vxF -e "$src" -e "$p" | grep -vE '/cp-(backup|state)/|\.cp-' |
    while IFS= read -r d; do
      [[ " ${_CHAIN_SEEN:-} " == *" $d "* || ( -n $rs && $(readlink -f -- "$d") == "$rs" ) ]] && continue
      [[ $(readlink -f -- "$d") == "$(readlink -f -- "$p")" ]] && continue
      { grep -F -- "$p" "$d"; grep -E -- "$e" "$d"; } 2>/dev/null | grep -qvE '^[[:space:]]*[#;]' && echo "$d"
    done | head -3 | paste -sd' ' -
}
is_protected_path() {
  case "${1,,}" in */cyberpatriot*|*/ccs*|*ccsclient*|*scoring*report*|*uniqueid*|*bluefire*) return 0 ;; esac
  return 1
}

# systemd helpers for required services (50-services.sh and lib/required-last.sh).
unit_exists() { systemctl cat "$1" >/dev/null 2>&1; }
# unit_files UNIT: the unit's own file, then its drop-ins in the order systemd reads them (by name; one in /etc hides one of the
# same name in /run or below /usr). UNIT without ".service". Read from the files, so that a drop-in nobody reloaded yet counts.
unit_files() {
  local d f u=${1%.service} seen=" "
  for d in /etc /run /usr/local/lib /usr/lib /lib; do [[ -f $d/systemd/system/$u.service ]] && { echo "$d/systemd/system/$u.service"; break; }; done
  for d in /etc /run /usr/local/lib /usr/lib /lib; do
    for f in "$d/systemd/system/$u.service.d"/*.conf; do
      [[ -f $f && $seen != *" ${f##*/} "* ]] && { seen+="${f##*/} "; printf '%s\t%s\n' "${f##*/}" "$f"; }
    done
  done | LC_ALL=C sort | cut -f2-
}
# unit_exec UNIT: "FILE<TAB>COMMAND" for the ExecStart in effect (the last one; an empty "ExecStart=" in a drop-in clears the
# ones before), lines that go on with a backslash joined, the -@:+! prefixes gone and $VAR / ${VAR} filled in from Environment=
# and EnvironmentFile= (whose values win, as in systemd). FILE is the unit file or drop-in that has that line. 1 when none.
unit_exec() {
  local -a files; local -A env=(); local x k v w r f cmd=""
  mapfile -t files < <(unit_files "$1"); (( ${#files[@]} )) || return 1
  r=$(awk '
    FNR == 1 { sec = ""; cont = "" }
    { l = $0; sub(/\r$/, "", l) }
    cont != "" { l = cont l; cont = "" }
    l ~ /\\[ \t]*$/ { sub(/\\[ \t]*$/, " ", l); cont = l; next }
    l ~ /^[ \t]*[#;]/ { next }
    l ~ /^[ \t]*\[/ { sec = l; gsub(/[][ \t]/, "", sec); next }
    sec != "Service" { next }
    { i = index(l, "="); if (!i) next; k = substr(l, 1, i - 1); gsub(/[ \t]/, "", k); v = substr(l, i + 1); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v) }
    k == "ExecStart" { if (v == "") { c = ""; cf = "" } else { c = v; cf = FILENAME } }
    k == "Environment" || k == "EnvironmentFile" { print (k == "Environment" ? "E" : "F") "\t" v }
    END { if (c != "") print "X\t" cf "\t" c }' "${files[@]}")
  while IFS=$'\t' read -r k v w; do
    case $k in
      E) [[ -z $v ]] && { env=(); continue; }
         while IFS= read -r x; do [[ $x == [A-Za-z_]*=* ]] && env[${x%%=*}]=${x#*=}; done < <(xargs -n1 printf '%s\n' <<<"$v" 2>/dev/null) ;;
      X) f=$v; cmd=$w ;;
    esac
  done <<<"$r"
  while IFS=$'\t' read -r k v; do   # the files after Environment=: their values win
    [[ $k == F && -n $v ]] || continue; v=${v#-}
    [[ -f $v ]] || continue
    while IFS= read -r x || [[ -n $x ]]; do
      [[ $x =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
      k=${BASH_REMATCH[2]}; x=${BASH_REMATCH[3]}; x=${x%"${x##*[![:space:]]}"}
      if [[ $x == \"*\" || $x == \'*\' ]]; then x=${x:1:${#x}-2}; fi
      env[$k]=$x
    done <"$v"
  done <<<"$r"
  [[ -n $cmd ]] || return 1
  cmd=${cmd#"${cmd%%[!@:+!-]*}"}
  for k in "${!env[@]}"; do cmd=${cmd//\$\{$k\}/${env[$k]}}; cmd=$(sed -E "s/\\\$$k([^A-Za-z0-9_]|\$)/$(sed 's/[&/\]/\\&/g' <<<"${env[$k]}")\\1/g" <<<"$cmd"); done
  cmd=$(sed -E 's/\$\{?[A-Za-z_][A-Za-z0-9_]*\}?//g; s/[[:space:]]+/ /g; s/ $//' <<<"$cmd")   # what is set nowhere is empty
  printf '%s\t%s\n' "$f" "$cmd"
}
# unit_exec_words UNIT: the words of that command, one a line (quotes as systemd reads them).
unit_exec_words() { local x; x=$(unit_exec "$1") || return 1; xargs -n1 printf '%s\n' <<<"${x#*$'\t'}" 2>/dev/null; }
# unit_exec_stream FILE FUNCTION: FILE with its last ExecStart line in [Service] (joined when it went on over several lines) given
# to FUNCTION, which prints the new line; everything else stays.
unit_exec_stream() {
  local f=$1 fn=$2 a b l
  read -r a b < <(awk '
    { l = $0 }
    l ~ /^[ \t]*\[/ { s = l; gsub(/[][ \t\r]/, "", s); sec = s }
    !more && sec == "Service" && l ~ /^[ \t]*ExecStart[ \t]*=[ \t]*[^ \t\r]/ { st = NR }
    { more = (l ~ /\\[ \t\r]*$/); if (st && !more && !en[st]) { en[st] = NR } }
    END { if (st) print st, en[st] }' "$f")
  [[ -n $a ]] || { cat "$f"; return 0; }
  l=$(sed -n "${a},${b}p" "$f" | sed -e ':a' -e '/\\[[:space:]]*$/{N;s/\\[[:space:]]*\n[[:space:]]*/ /;ba' -e '}')
  sed -n "1,$((a-1))p" "$f"; "$fn" "$l"; sed -n "$((b+1)),\$p" "$f"
}
# svc_id NAME: the unit behind a name. redis.service is only an alias of redis-server.service: systemctl refuses to enable
# it, and it goes away when the real unit is disabled.
svc_id() { local id; id=$(systemctl show -p Id --value "$1.service" 2>/dev/null); [[ $id == *.service ]] && echo "${id%.service}" || echo "$1"; }
resolve_unit() { # config name -> an existing unit name, or nothing
  local n=${1%.service} k c more=()
  if [[ $n == *.socket || $n == *.timer ]] && unit_exists "$n"; then echo "$n"; return; fi   # named as such in the README's list
  k=$(svc_key "$n")
  case ${n,,} in ftp) more=(proftpd pure-ftpd) ;; tftp|tftpd) more=(atftpd) ;; esac   # a README's general word: any of them
  case $k in mysql) more=(mariadb) ;; named) more=(bind9) ;; nfs-server) more=(nfs-kernel-server) ;; redis-server) more=(redis) ;; esac
  for c in "$k" "$n" "${more[@]}"; do   # canonical name first: "sshd" is only an alias of ssh.service
    unit_exists "$c.service" && { svc_id "$c"; return; }
  done
}

# svc_up UNIT: started at boot and running now, also when it was masked (a link to /dev/null: systemctl neither enables nor
# starts it then) or had failed so often that systemd refuses another start. One that runs, or is just starting, is not
# interrupted.
svc_up() {
  local rc=0
  svc_unmask "$1" "${1%.socket}.socket"
  systemctl enable "$1" || rc=1
  svc_start "$1" || rc=1
  return $rc
}
svc_start() { systemctl is-active --quiet "$1" 2>/dev/null || { systemctl reset-failed "$1" 2>/dev/null; systemctl start "$1"; }; }
svc_unmask() {
  local x; for x; do
    case $(systemctl is-enabled "$x" 2>/dev/null | head -1) in masked) systemctl unmask "$x" ;; masked-runtime) systemctl unmask --runtime "$x" ;; esac
  done
}
# ssh with ssh.socket enabled (Ubuntu 24.04): req_ssh_ok: it answers. req_ssh_on: the socket, or when it does not start the service.
req_ssh_ok() { [[ $(systemctl is-enabled ssh 2>/dev/null | head -1) != masked* ]] && { systemctl is-active --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh 2>/dev/null; }; }
req_ssh_on() { svc_unmask ssh.service ssh.socket; systemctl start ssh.socket; systemctl is-active --quiet ssh.socket && return 0; svc_up ssh; }
req_tor_down() { unit_exists tor@default.service && ! systemctl is-active --quiet tor@default 2>/dev/null; }
# postgresql.service and tor.service only group the real units and are "active" with the server down.
req_pg() { # each cluster of pg_lsclusters that is down
  local v c st other
  command -v pg_lsclusters >/dev/null || return 0
  other=$(pg_lsclusters -h 2>/dev/null | awk '$4 ~ /^online/' | grep -c .)
  while read -r v c _ st _; do
    [[ -n $c && $st == down* ]] || continue
    if (( other )) && [[ $(sed 's/#.*//' "/etc/postgresql/$v/$c/start.conf" 2>/dev/null | tr -d '[:space:]') != auto ]]; then
      report "PostgreSQL cluster $v/$c is down and not set to start (another cluster runs) - start it if the README's database is in it"; continue; fi
    fix "start the PostgreSQL cluster $v/$c (postgresql is active, but the database is down)" pg_cluster_on "$v" "$c"
  done < <(pg_lsclusters -h 2>/dev/null)
}
pg_cluster_on() {
  local f=/etc/postgresql/$1/$2/start.conf
  if [[ -f $f ]] && ! grep -Eq '^[[:space:]]*auto' "$f"; then backup_file "$f"; sed -E -i 's/^[[:space:]]*(manual|disabled)/auto/' "$f"; fi
  systemctl start "postgresql@$1-$2"; sleep 1
  pg_lsclusters -h 2>/dev/null | awk -v v="$1" -v c="$2" '$1 == v && $2 == c && $4 ~ /^online/ { ok = 1 } END { exit !ok }'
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
    redis|redis-server) echo redis-server ;;
    nfs|nfsd|nfs-server|nfs-kernel-server) echo nfs-server ;;
    postgres|postgresql) echo postgresql ;;
    tftp|tftpd|tftpd-hpa) echo tftpd-hpa ;;
    exim|exim4) echo exim4 ;;
    chrony|chronyd) echo chrony ;;
    snmp|snmpd) echo snmpd ;;
    squid|squid3) echo squid ;;
    rsync|rsyncd) echo rsync ;;
    cron|crond) echo cron ;;
    *) echo "$s" ;;
  esac
}

# App settings files the README names (APP_CONF_FILES, 110-apps-desktop.sh on Linux and FreeBSD).
# app_conf_fix_stream FILE: key = value / key: value lines with debug on -> off, insecure cookies -> secure/HttpOnly,
# admin allow-lists open to everyone -> 127.0.0.1. listen/bind/port keys are never touched (READMEs protect them).
# A comment behind the value and a Windows line ending stay as they are.
app_conf_fix_stream() {
  awk '
    function val(l,   v) { v = l; sub(/^[^=:]*[=:][ \t]*/, "", v); return v }
    function setv(l, nv,   p) { p = l; match(p, /^[^=:]*[=:][ \t]*/); return substr(p, 1, RLENGTH) nv tail }
    /^[ \t]*[#;]/ || !/[=:]/ { print; next }
    {
      whole = $0; tail = ""; match($0, /[ \t]*\r?$/); if (RLENGTH > 0) { tail = substr($0, RSTART); $0 = substr($0, 1, RSTART - 1) }
      if (match($0, /[ \t]+[#;].*$/)) { tail = substr($0, RSTART) tail; $0 = substr($0, 1, RSTART - 1) }
      k = $0; sub(/[ \t]*[=:].*/, "", k); gsub(/^[ \t]+/, "", k); lk = tolower(k); v = val($0); lv = tolower(v)
      q = ""; if (v ~ /^".*"$/) q = "\""; else if (v ~ /^'"'"'.*'"'"'$/) q = "'"'"'"
      bare = lv; gsub(/["'"'"' \t]/, "", bare)
      if (lk ~ /^(listen|bind|port|host|server_port|http_port)/) { print whole; next }
      if ((lk ~ /(^|[_.-])debug([_.-]mode)?$/ || lk == "debug" || lk ~ /^(app|flask|django)[_.-]debug$/) && bare ~ /^(true|yes|on|1)$/) { print setv($0, q "false" q); next }
      if (lk ~ /cookie[_.-]?(secure|httponly)$|^secure[_.-]cookies?$|^(session|csrf)[_.-]cookie[_.-]secure$/ && bare ~ /^(false|no|off|0)$/) { print setv($0, q "true" q); next }
      if (lk ~ /^admin[_.-]?(allow|allowed|hosts?|from|ips?|networks?|access)$|^allowed[_.-]admin/ && bare ~ /^(0\.0\.0\.0(\/0)?|\*|any|all|::\/0|0\.0\.0\.0\/0,::\/0)$/) { print setv($0, q "127.0.0.1" q); next }
      print whole
    }' "$1"
}
app_conf_stat() { stat -c '%u %g %a' "$1" 2>/dev/null || stat -f '%u %g %Lp' "$1"; }   # -> uid gid mode
# app_conf_users FILE: the accounts the app that reads FILE runs as, one per line ("?": one that cannot be told); nothing
# when nobody is found. First the units (FreeBSD: rc.d scripts) that start something with FILE, start from the app's own
# folder or have the app's name, and the processes running from that folder. Without one, or with only root: the web
# server's account for a file of a web folder. Last, a service account that owns the folder or is named after the app.
app_conf_users() {
  local f=$1 d p name re u g out www="" units=${APP_UNIT_DIRS:-/etc/systemd/system /usr/lib/systemd/system /lib/systemd/system}
  local shared='^(/|/etc|/etc/(default|conf\.d)|/usr|/usr/(share|lib|local)|/usr/local/(etc|www|share|lib)|/srv|/srv/www|/opt|/var|/var/(lib|www)|/var/www/html|/home|/home/[^/]+|/root|/tmp|/data)$'
  # A command that changes to another account by itself: su, "daemon -u shop", "--uid=shop" ("python3 -u x.py" is none).
  local drop='(^|[^[:alnum:]_.-])(su|runuser|sudo|setpriv|chpst|gosu|setuidgid)[[:space:]]|[[:space:]](-u|--?user|--?uid|--chuid|--setuid)[=[:space:]]+[A-Za-z_][A-Za-z0-9_-]*(["'"'"':[:space:]]|$)'
  d=$(dirname "$f"); if [[ $d =~ $shared ]]; then d=""; else while p=$(dirname "$d"); [[ ! $p =~ $shared ]]; do d=$p; done; fi
  name=${d##*/}; [[ -n $name ]] || { name=${f##*/}; name=${name#.}; name=${name%%.*}; }
  re=$(printf '%s\n' "$f" ${d:+"$d"} | sed 's/[].[*+?(){}|^$\\]/\\&/g' | paste -sd'|' -); re="($re)([/\"'[:space:]]|\$)"
  out=$({ grep -RlsE --include='*.service' --include='*.conf' "^(ExecStart|WorkingDirectory|Environment|EnvironmentFile)=.*$re" $units | sed 's/\.d\/[^/]*$//'
          for g in $units; do ls -d "$g/$name.service" "$g/$name"@*.service 2>/dev/null; done; } | grep '\.service$' | sed 's/.*\///' | sort -u | while read -r u; do
      p=$(for g in $units; do cat "$g/$u" "$g/$u.d/"*.conf 2>/dev/null; done | tr -d '\r')
      g=$(sed -n 's/^User=[[:space:]]*//p' <<<"$p" | tail -1)
      if grep -Eqi '^DynamicUser=(yes|true|1|on)' <<<"$p"; then echo '?'; elif [[ -n $g ]]; then echo "$g"
      # One that runs as root counts when it is the app: a nightly copy of the folder does not say who reads the file.
      elif [[ $u == "$name"[.@]* ]] || grep '^ExecStart=' <<<"$p" | grep -qF -- "$f" || grep -Ev "^ExecStart=[-@:+!]*([^[:space:]]*/)?(tar|zip|rsync|rclone|restic|borg|cp|find|du|chown|chmod)[[:space:]]" <<<"$p" |
          grep -Eq "^(WorkingDirectory=|EnvironmentFile=-?|ExecStart=[-@:+!]*([^[:space:]]+[[:space:]]+(-[^[:space:]]+[[:space:]]+)*)?)\"?$re"; then
        if grep '^ExecStart=' <<<"$p" | grep -Eq -- "$drop"; then echo '?'; else echo root; fi
      elif grep '^ExecStart=' <<<"$p" | grep -Eq -- "$drop"; then echo '?'; fi
    done
    for u in $(grep -lsE "$re" /usr/local/etc/rc.d/* 2>/dev/null; ls "/usr/local/etc/rc.d/$name" 2>/dev/null); do
      g=$(cat "$u" /etc/rc.conf /etc/rc.conf.local 2>/dev/null | sed -nE "s/^[^#]*${u##*/}_user:?=[\"']?([A-Za-z0-9_.-]+).*/\1/p" | tail -1)
      if [[ -n $g ]]; then echo "$g"; elif grep -v '^[[:space:]]*#' "$u" | grep -Eq -- "_user|$drop"; then echo '?'; else echo root; fi
    done
    # What runs right now, whoever started it (a script, supervisor, cron); not a person's shell in that folder (a terminal).
    for p in /proc/[0-9]*; do
      [[ -r $p/stat ]] || continue
      [[ $(readlink "$p/cwd" 2>/dev/null) =~ ^$re ]] || tr '\0' '\n' <"$p/cmdline" 2>/dev/null | grep -Eq "^([^/]*=)?$re" || continue
      [[ $(sed 's/.*) //' "$p/stat" 2>/dev/null | cut -d' ' -f5) == 0 ]] || continue
      g=$(awk '$1 == "Uid:" { print $3 }' "$p/status" 2>/dev/null); [[ ${g:-0} == 0 ]] || id -nu "$g" 2>/dev/null || echo '?'
    done)
  if [[ $f =~ ^(/var|/srv|/usr/local)/www/ && -z $(grep -vx root <<<"$out") ]]; then
    www=$(awk -F: '$1 == "www-data" || $1 == "www" { print $1; exit }' /etc/passwd); [[ -z $www ]] || out+=$'\n'$www
  fi
  if [[ -z $out || -n $www ]]; then
    u=0; [[ -n $d ]] && read -r u _ < <(app_conf_stat "$d")
    # The folder of a person (1000 and up) says who edits the app, not which account it runs as.
    if (( ${u:-0} >= 1000 )) && [[ -z $www ]]; then out='?'
    elif (( ${u:-0} != 0 )); then out+=$'\n'$(awk -F: -v u="$u" '$3 == u { print $1; exit }' /etc/passwd)
    elif [[ -z $www ]]; then out=$(awk -F: -v n="$name" '$1 == n { print n }' /etc/passwd); fi
  fi
  sed '/^$/d' <<<"$out" | sort -u
}
# app_conf_plan FILE: "close" when nobody needs the read right of others, "group NAME" when the app's account needs that
# group first, "keep WHY" when closing the file could lock the app out of its own settings.
app_conf_plan() {
  local uid gid mode u need="" n=0 found=0 shared=0
  read -r uid gid mode < <(app_conf_stat "$1")
  (( 8#$mode & 4 )) || { echo close; return; }
  while read -r u; do
    found=1; [[ $u == root ]] && continue
    id "$u" >/dev/null 2>&1 || { echo "keep the account its program runs as is not fixed"; return; }
    [[ $(id -u "$u") == "$uid" ]] && continue
    (( 8#$mode & 8#40 )) && [[ " $(id -G "$u") " == *" $gid "* ]] && continue
    need=$u; n=$((n+1))
  done < <(app_conf_users "$1")
  # Somebody else reads the file as a member of its group (an owner's own group has no one else in it).
  (( gid != 0 )) && (( 8#$mode & 8#40 )) && [[ -n $(awk -F: -v g="$gid" -v u="$uid" '$4 == g && $3 != u' /etc/passwd; awk -F: -v g="$gid" '$3 == g && $4 != ""' /etc/group) ]] && shared=1
  if (( ! found )); then echo "keep no unit, folder or account shows which account reads it"
  elif (( n == 0 )); then echo close
  elif (( n > 1 || shared )); then echo "keep more than one account may read it"
  else echo "group $(id -gn "$need")"; fi
}
# app_conf_apply FILE: backed up, rewritten with app_conf_fix_stream, then no write for the group and no access for others -
# unless that would take the file from the account that runs the app.
app_conf_apply() {
  local t plan u uid gid mode; t=$(mktemp) || return 1
  backup_file "$1"
  app_conf_fix_stream "$1" >"$t" && { cmp -s "$t" "$1" || put_back "$t" "$1"; }
  rm -f "$t"; chmod g-w,o-w "$1"
  plan=$(app_conf_plan "$1"); read -r uid gid mode < <(app_conf_stat "$1")
  case $plan in
    close) chmod o-rwx "$1" ;;
    group*) chgrp "${plan#group }" "$1" && chmod g+r,o-rwx "$1" ;;
  esac
  if [[ $plan != keep* ]]; then
    (( EUID == 0 )) && command -v runuser >/dev/null || return 0
    for u in $(app_conf_users "$1"); do
      [[ $u == root ]] || runuser -u "$u" -- test -r "$1" || { chgrp "$gid" "$1"; chmod "$mode" "$1"; plan="keep $u could not read it any more"; break; }
    done
  fi
  [[ $plan != keep* ]] || { end_warn "$1 stays readable by everyone (mode $mode): ${plan#keep }. Find the account the app runs as, then: chgrp GROUP $1; chmod 640 $1"; return 1; }
}

# MariaDB/MySQL option files (110-apps-desktop.sh). MY_ETC and MY_PRINT_DEFAULTS are for the offline tests.
my_cnf_files() { find "${MY_ETC:-/etc/mysql}" -name '*.cnf' -type f 2>/dev/null | sort; }
# MariaDB's my_print_defaults knows --mysqld (every group its server reads); MySQL's does not, and is given the groups.
my_defaults() { local m=${MY_PRINT_DEFAULTS:-my_print_defaults}; "$m" --mysqld 2>/dev/null || "$m" mysqld server 2>/dev/null; }
my_eff() { my_defaults | awk -F= -v k="$1" '{n=$1; sub(/^--/,"",n); gsub(/_/,"-",n)} n==k {v=(index($0,"=")?substr($0,index($0,"=")+1):"ON")} END{print v}'; }
my_unit() { local u; for u in mariadb mysql; do systemctl cat "$u.service" >/dev/null 2>&1 && { echo "$u"; return; }; done; }
my_last_file() { # the option file the server reads last, for settings that are in none
  local d=${MY_ETC:-/etc/mysql}
  if [[ -d $d/mariadb.conf.d ]]; then echo "$d/mariadb.conf.d/99-cp-hardening.cnf"
  else echo "$d/mysql.conf.d/99-cp-hardening.cnf"; fi
}
# my_in_server FILE KEY: true when KEY is set in a section the server reads ([mysqld], [server], [mariadb], [mysqld-10.11] ...).
my_in_server() {
  awk -v k="$2" '/^[ \t]*\[/ { s = ($0 ~ /^[ \t]*\[(mysqld|server|mariadbd?|mysqld[-_][0-9.]+|mariadbd?-[0-9.]+|galera)\]/); next }
                 s { l = $0; sub(/^[ \t]+/, "", l); sub(/[ \t]*(=.*)?$/, "", l); gsub(/_/, "-", l); if (l == k) f = 1 } END { exit !f }' "$1"
}
my_set() { # key value : in every file that sets it, and in the cp file when no server section has it. An empty value takes the lines out.
  local k=$1 v=$2 f hit=0 rx
  rx="^([[:space:]]*)(${k//-/[-_]})[[:space:]]*(=|$)"
  while read -r f; do
    grep -Eq "$rx" "$f" || continue
    my_in_server "$f" "$k" && hit=1
    backup_file "$f"
    # the key keeps the spelling the file gives it (local_infile stays local_infile): a check or a person reads that one
    if [[ -n $v ]]; then sed -Ei "s/${rx}.*/\\1\\2 = ${v}/" "$f"; else sed -Ei "s/${rx}/# disabled by cp scripts: &/" "$f"; fi
  done < <(my_cnf_files)
  (( hit )) || [[ -z $v ]] && return 0
  f=$(my_last_file); mkdir -p "$(dirname "$f")"
  [[ -f $f ]] || printf '# cp-linux-hardening: database settings the README asks for\n[mysqld]\n' >"$f"
  nl_end "$f"; printf '%s = %s\n' "$k" "$v" >>"$f"
}
my_apply() { # key=value ...
  local kv u bak rc=0; bak=$(mktemp -d) || return 1; u=$(my_unit)
  # /etc/mysql is removed to put it back: only with a copy that can be read
  tar -C / -cf "$bak/etc-mysql.tar" etc/mysql 2>/dev/null && tar -tf "$bak/etc-mysql.tar" >/dev/null 2>&1 ||
    { echo "could not make a readable copy of /etc/mysql; nothing changed"; rm -rf "$bak"; return 1; }
  for kv in "$@"; do my_set "${kv%%=*}" "${kv#*=}"; done
  for kv in "$@"; do
    [[ $(my_eff "${kv%%=*}") == "${kv#*=}" ]] || { echo "the server would still read ${kv%%=*}=$(my_eff "${kv%%=*}"): set outside /etc/mysql?"; rc=1; }
  done
  [[ -n $u ]] && systemctl restart "$u"; sleep 2
  if [[ -n $u ]] && ! systemctl is-active --quiet "$u"; then
    echo "$u did not start with the new settings; restoring /etc/mysql"
    rm -rf /etc/mysql; tar -C / -xf "$bak/etc-mysql.tar"; systemctl restart "$u"; rm -rf "$bak"; return 1
  fi
  rm -rf "$bak"; return $rc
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
# it is, else added at the end of that section; a missing section is added at the end). Key and section names match
# exactly; with CP_INI_CI=1 in any case, for programs that read them so (xrdp).
ini_set_stream() {
  local f=$1; shift
  # through the environment: FreeBSD's awk refuses a newline in a -v value
  CP_LINES=$(printf '%s\n' "$@") awk -v ci="${CP_INI_CI:-0}" '
    function n_(x) { return ci ? tolower(x) : x }
    BEGIN { n = split(ENVIRON["CP_LINES"], S, "\n"); for (i = 1; i <= n; i++) { split(S[i], p, "|"); if (p[1] == "") continue
              k = n_(p[1]) SUBSEP n_(p[2]); V[k] = substr(S[i], length(p[1]) + length(p[2]) + 3); SEC[n_(p[1])] = p[1]; NAME[k] = p[2]; ORD[++m] = k } }
    function flush(sec,   i, k, a) { for (i = 1; i <= m; i++) { k = ORD[i]; split(k, a, SUBSEP)
                                       if (a[1] == sec && !(k in DONE)) { print NAME[k] "=" V[k]; DONE[k] = 1 } } }
    # a comment may follow the header; "[[name]]" (a TOML table array) is a section of its own
    /^[ \t]*\[\[?[^]]+\]\]?[ \t]*([#;].*)?$/ { flush(cur); cur = $0; sub(/\][ \t]*[#;].*$/, "]", cur); gsub(/^[ \t]*\[|\][ \t]*$/, "", cur); cur = n_(cur); SEEN[cur] = 1; print; next }
    {
      line = $0; key = line; sub(/[ \t]*=.*/, "", key); sub(/^[ \t]+/, "", key)
      k = cur SUBSEP n_(key)
      if (line ~ /=/ && line !~ /^[ \t]*[#;]/ && (k in V)) { if (!(k in DONE)) print key "=" V[k]; DONE[k] = 1; next }
      print
    }
    END { flush(cur); for (sec in SEC) if (!(sec in SEEN)) { print ""; print "[" SEC[sec] "]"; flush(sec) } }' "$f"
}
# ini_get_ci FILE SECTION KEY: the last value, section and key in any case, blanks around both taken off.
ini_get_ci() {
  awk -v sec="$2" -v key="$3" 'BEGIN { sec = tolower(sec); key = tolower(key) }
    /^[ \t]*\[/ { c = tolower($0); gsub(/^[ \t]*\[|\][ \t]*([#;].*)?$/, "", c); next } /^[ \t]*[#;]/ || !/=/ { next }
    c == sec { k = tolower($0); sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); if (k == key) { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) } } END { print v }' "$1" 2>/dev/null
}
# cmd_program "COMMAND LINE": the program that counts in it. After a shell, an interpreter or a wrapper (sh, python3,
# env ...) that is the next path; without one, the interpreter itself.
cmd_program() {
  CP_CMD=$1 awk 'BEGIN { n = split(ENVIRON["CP_CMD"], w, /[ \t;|&]+/)
    for (i = 1; i <= n; i++) { x = w[i]; gsub(/["\047`(){}]/, "", x); if (x == "" || x ~ /^-/ || x ~ /^[A-Za-z_][A-Za-z0-9_]*=/) continue
      if (p == "") p = x; else if (x ~ /^\//) p = x; else continue
      b = p; sub(/^.*\//, "", b); if (b !~ /^(sh|bash|dash|ksh|zsh|env|exec|nohup|setsid|nice|timeout|sudo|perl|ruby|python[0-9.]*|php[0-9.]*)$/) break }
    print p }' </dev/null
}

# nbd-server settings (nbd-server(5)), to stdout. $1 the file, $2 "main" for /etc/nbd-server/config (with [generic]),
# $3 the service account (nbd) or empty, $4 newline-separated prerun/postrun programs from no package, $5 the exports
# kept read-only (NBD_READONLY_EXPORTS). [generic]: user/group root -> the service account, allowlist true -> false
# (any client could list every export). An export: prerun/postrun of a program in $4 commented out, readonly set to
# true when $5 names it, and a whole export of a system folder or file (/etc, /root, /boot, /proc, /sys, /var/log, the
# data of dpkg, databases and samba in /var/lib ...) commented out, unless $5 names it or $6 is "yes" (nbd-server ends at
# once when nothing is left to hand out).
nbd_stream() {
  NBD_BAD=$4 awk -v main="$2" -v svc="$3" -v ro=" $5 " -v all="${6:-no}" '
    BEGIN { n = split(ENVIRON["NBD_BAD"], B, "\n"); for (i = 1; i <= n; i++) if (B[i] != "") BAD[B[i]] = 1 }
    function val(l) { sub(/^[^=]*=[ \t]*/, "", l); sub(/[ \t]+$/, "", l); return l }
    function key(l) { sub(/[ \t]*=.*/, "", l); sub(/^[ \t]+/, "", l); return tolower(l) }
    function flush(   i, sys) {
      sys = (all != "yes" && cur != "" && tolower(cur) != "generic" && !index(ro, " " cur " ") &&
             expname ~ /^\/((etc|root|boot|proc|sys|usr\/local\/etc|var\/(log|backups|mail|spool|lib\/(dpkg|apt|mysql|postgresql|samba|private|sudo|systemd|ldap|redis|mongodb)|db\/(pkg|mysql|postgres|redis|openldap-data|mongodb|samba4|sudo|freebsd-update|etcupdate|portsnap|prosody|bitlbee)))(\/|$)|(var(\/(lib|db))?)?\/?$)/)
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
        if (k == "prerun" || k == "postrun") { p = v; sub(/[ \t].*/, "", p); if (p in BAD || v in BAD) line = "# " $0 }
        if (k == "readonly" && index(ro, " " cur " ")) { if (tolower(v) !~ /^(true|yes|1)$/) line = ind "readonly = true"; rodone = 1 }
      }
      L[++nl] = line
    }
    END { flush() }' "$1"
}
# nbd_exports FILE...: what is handed out: "ro|rw<TAB>path<TAB>authfile<TAB>name"
nbd_exports() {
  awk 'function put() { if (e != "") print ro "\t" e "\t" (a == "" ? "-" : a) "\t" s; e = a = ""; ro = "rw" }
    FNR == 1 { put() } /^[ \t]*[#;]/ { next } /^[ \t]*\[/ { put(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); next }
    { k = tolower($0); sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) }
    k == "exportname" { e = v } k == "authfile" { a = v } (k == "readonly" || k == "copyonwrite") && tolower(v) ~ /^(true|yes|1)$/ { ro = "ro" } END { put() }' "$@"
}
# nbd_only_all FILE: an authfile whose only entries are for every address: without them nobody could connect.
nbd_only_all() { [[ $(nbd_allow_stream "$1" | grep -cvE '^[[:space:]]*(#|$)') == 0 ]] && ! nbd_allow_stream "$1" | cmp -s - "$1"; }
# nbd-server authfile lines that let every address attach (0.0.0.0/0, ::/0), commented out. $1 the file.
nbd_allow_stream() { sed -E 's@^([[:space:]]*(0\.0\.0\.0/0|::/0|0/0)[[:space:]]*(#.*)?)$@# \1@' "$1"; }

# OpenDKIM settings (opendkim.conf(5)), to stdout. $1 the file, $2 the service account (opendkim) or empty, $3 the
# README's InternalHosts networks or empty. UserID root -> the service account; UMask that leaves files
# usable by others -> 007; SignatureAlgorithm rsa-sha1 -> rsa-sha256; MinimumKeyBits under 1024 -> 1024;
# RequireSafeKeys false -> true (a key file others can read is refused); SoftwareHeader yes -> no (no version in
# signed mail); InternalHosts for every address (0.0.0.0/0, ::/0, any) -> $3 when given (left otherwise: mail from
# anywhere is signed as the lettershop's own, so it is reported). $4 "1": UMask stays (milter_by_others).
opendkim_stream() {
  awk -v svc="$2" -v ih="$3" -v keep="${4:-0}" '
    function bad_umask(u) { if (u !~ /^0?[0-7][0-7][0-7]$/) return 0; return substr(u, length(u), 1) != "7" }
    /^[ \t]*#/ || NF < 2 { print; next }
    { k = tolower($1); ind = $0; sub(/[^ \t].*/, "", ind); sep = $0; sub(/^[ \t]*[^ \t]+/, "", sep); sub(/[^ \t].*/, "", sep) }
    k == "userid" && ($2 == "root" || $2 ~ /^root:/ || $2 == "0") && svc != "" { print ind $1 sep svc; next }
    k == "umask" && keep != 1 && bad_umask($2) { print ind $1 sep "007"; next }
    k == "signaturealgorithm" && tolower($2) == "rsa-sha1" { print ind $1 sep "rsa-sha256"; next }
    k == "minimumkeybits" && $2 ~ /^[0-9]+$/ && $2 + 0 < 1024 { print ind $1 sep "1024"; next }
    k == "requiresafekeys" && tolower($2) ~ /^(false|no|0|off)$/ { print ind $1 sep "true"; next }
    k == "softwareheader" && tolower($2) ~ /^(true|yes|1|on)$/ { print ind $1 sep "no"; next }
    k == "internalhosts" && ih != "" && ($2 ~ /^(0\.0\.0\.0\/0|::\/0|0\/0|any)$/) { print ind $1 sep ih; next }
    { print }' "$1"
}
# milter_by_others ACCOUNT ETC: Postfix (ETC/postfix) reaches a mail filter of ACCOUNT through a socket file, and only by the
# rights everybody has: without them mail would go out unsigned, or not at all.
milter_by_others() {
  local f=$2/postfix/main.cf g; [[ -f $f ]] && id postfix >/dev/null 2>&1 && g=$(id -gn "$1" 2>/dev/null) || return 1
  [[ " $(id -Gn postfix) " != *" $g "* ]] && cat "$f" "${f%main.cf}master.cf" 2>/dev/null | grep -vE '^[[:space:]]*#' | grep -A5 'smtpd_milters' | grep -qE '(unix|local):'
}

# RabbitMQ settings (rabbitmq.conf, the new key = value format), to stdout. $1 the file, $2 "yes" to keep the
# management page reachable from other machines, $3 newline-separated definitions files from no package.
# loopback_users.guest false -> true (the default guest/guest account from anywhere), loopback_users = none
# commented out, management.tcp.ip / management.ssl.ip on every address -> 127.0.0.1 (unless $2), a
# management.cors.allow_origins entry commented out (other web sites could drive the management API with the
# browser's session), load_definitions of a file in $3 commented out (users, permissions and policies loaded at
# every start), and log.connection.level none -> info (connections are logged again).
rabbitmq_stream() {
  # a management port the config opens keeps its address (listen_stays): management.tcp.port (15672), management.ssl.port (15671)
  local kt=$2 ks=$2 p
  if [[ $2 != yes ]]; then
    p=$(awk -F= '/^[ \t]*management\.tcp\.port[ \t]*=/ { v = $2; gsub(/[ \t]/, "", v) } END { print v }' "$1"); STDERR=1 listen_stays "RabbitMQ management" "${p:-15672}" management.tcp.ip "$1" && kt=yes
    p=$(awk -F= '/^[ \t]*management\.ssl\.port[ \t]*=/ { v = $2; gsub(/[ \t]/, "", v) } END { print v }' "$1"); STDERR=1 listen_stays "RabbitMQ management" "${p:-15671}" management.ssl.ip "$1" && ks=yes
  fi
  RQ_BAD=$3 awk -v kt="$kt" -v ks="$ks" '
    BEGIN { n = split(ENVIRON["RQ_BAD"], B, "\n"); for (i = 1; i <= n; i++) if (B[i] != "") BAD[B[i]] = 1 }
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v) }
    k == "loopback_users.guest" && tolower(v) ~ /^(false|no)$/ { print "loopback_users.guest = true"; next }
    k == "loopback_users" && tolower(v) == "none" { print "# " $0; next }
    ((k == "management.tcp.ip" && kt != "yes") || (k == "management.ssl.ip" && ks != "yes")) && v ~ /^(0\.0\.0\.0|::|\[::\])$/ { print k " = 127.0.0.1"; next }
    k ~ /^management\.cors\.allow_origins(\.|$)/ { print "# " $0; next }
    k == "load_definitions" && (v in BAD) { print "# " $0; next }
    k == "log.connection.level" && tolower(v) == "none" { print "log.connection.level = info"; next }
    { print }' "$1"
}

# rabbitmq.config / advanced.config (the old Erlang form), to stdout: an empty loopback_users list (guest from anywhere)
# gets the guest account back.
rabbitmq_erl_stream() { sed -E '/^[[:space:]]*%/!s/(\{[[:space:]]*loopback_users[[:space:]]*,[[:space:]]*\[)[[:space:]]*(\][[:space:]]*\})/\1<<"guest">>\2/' "$1"; }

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
# session cookie), session.use_strict_mode 1 (a session id the server never handed out is refused). For the web SAPIs
# (not .../cli/php.ini): max_execution_time 0 (no limit) -> 30 and memory_limit -1 (no limit) -> 128M, or the README's
# lower PHP_MAX_EXECUTION_TIME / PHP_MEMORY_LIMIT. From the README: PHP_URL_FOPEN="off" (allow_url_fopen Off),
# PHP_FILE_UPLOADS="off" (file_uploads Off), PHP_DISABLE_FUNCTIONS=(exec ...) added to disable_functions.
# auto_prepend_file / auto_append_file naming a file from no package (run before or after every page) is emptied.
# The active line is changed; with none, the first commented one ("; key = ...") is replaced, else the line is added at
# the end. Values already safe are left. Other lines unchanged. With PHP_PATHINFO_KEEP set, cgi.fix_pathinfo stays: when
# Apache hands PHP to PHP-FPM, 0 makes every address like /index.php/page answer "Access denied".
php_ini_stream() {
  local web=1 drop="" k v; [[ $1 == */cli/* ]] && web=""
  for k in auto_prepend_file auto_append_file; do
    v=$(awk -v k="$k" '!/^[ \t]*;/ { l = $0; sub(/[ \t]*;.*/, "", l); if (l ~ "^[ \t]*" k "[ \t]*=") { sub(/^[^=]*=[ \t]*/, "", l); gsub(/["\047]/, "", l); v = l } } END { print v }' "$1")
    [[ $v == /* && -f $v ]] && ! is_pkg_file "$v" && ! is_protected_path "$v" && drop+="$k "
  done
  awk -v keep="${PHP_PATHINFO_KEEP:-}" -v web="$web" -v drop="$drop" -v fopen="${PHP_URL_FOPEN:-}" -v uploads="${PHP_FILE_UPLOADS:-}" \
      -v dis="${PHP_DISABLE_FUNCTIONS[*]:-}" -v maxt="${PHP_MAX_EXECUTION_TIME:-}" -v meml="${PHP_MEMORY_LIMIT:-}" '
    function bytes(x,  n, u) { x = toupper(x); gsub(/[ \t"]/, "", x); n = x + 0; u = substr(x, length(x))
      return u == "G" ? n * 1073741824 : u == "M" ? n * 1048576 : u == "K" ? n * 1024 : n }
    function want(k) { return k == "cgi.fix_pathinfo" ? "0" : k ~ /^session\./ ? "1" : k == "max_execution_time" ? (maxt != "" ? maxt : "30") : \
                              k == "memory_limit" ? (meml != "" ? meml : "128M") : k == "disable_functions" ? dis : (k in DROP) ? "" : "Off" }
    function weak(k, v,  i, n, F, H) { v = tolower(v); gsub(/["'\'' \t]/, "", v)
      if (k in DROP) return v != ""
      if (k == "cgi.fix_pathinfo") return v != "0"
      if (k ~ /^session\./) return v !~ /^(1|on|true|yes)$/
      if (k == "display_errors") return v !~ /^(0|off|false|no|stderr)$/
      if (k == "max_execution_time") return v + 0 <= 0 || (maxt != "" && v + 0 > maxt + 0)
      if (k == "memory_limit") return v + 0 < 0 || (meml != "" && bytes(v) > bytes(meml))
      if (k == "disable_functions") { n = split(v, F, ","); for (i = 1; i <= n; i++) H[F[i]] = 1
        n = split(tolower(dis), F, " "); for (i = 1; i <= n; i++) if (!(F[i] in H)) return 1; return 0 }
      return v !~ /^(0|off|false|no)$/ }
    function kv(l, a) { sub(/^[ \t;]*/, "", l); if (l !~ /^[A-Za-z_.]+[ \t]*=/) return ""; a = l; sub(/[ \t]*=.*/, "", a); return a }
    BEGIN { split("expose_php display_errors allow_url_include cgi.fix_pathinfo session.cookie_httponly session.use_strict_mode", K, " ")
            for (i in K) if (K[i] != "cgi.fix_pathinfo" || keep == "") WANT[K[i]] = 1
            if (web != "") { WANT["max_execution_time"] = 1; WANT["memory_limit"] = 1 }
            if (tolower(fopen) == "off") WANT["allow_url_fopen"] = 1
            if (tolower(uploads) == "off") WANT["file_uploads"] = 1
            if (dis != "") WANT["disable_functions"] = 1
            n = split(drop, D, " "); for (i = 1; i <= n; i++) { DROP[D[i]] = 1; WANT[D[i]] = 1 } }
    { L[NR] = $0; k = kv($0)
      if (k in WANT) { if ($0 ~ /^[ \t]*;/) { if (!(k in COM)) COM[k] = NR } else { if (k in ACT) DUP[k] = DUP[k] " " ACT[k]; ACT[k] = NR } } }
    END {
      for (k in WANT) {
        if (k in ACT) { v = L[ACT[k]]; sub(/^[^=]*=/, "", v); sub(/[ \t]*;.*/, "", v); if (!weak(k, v)) continue
          if (k == "disable_functions") { gsub(/^[ \t"]+|[ \t"]+$/, "", v); nv = v; m = split(dis, F, " ")
            for (i = 1; i <= m; i++) if (index("," tolower(v) ",", "," tolower(F[i]) ",") == 0) nv = nv (nv == "" ? "" : ",") F[i]
            L[ACT[k]] = k " = " nv }
          else L[ACT[k]] = k " = " want(k) }
        else if (k == "allow_url_include" || (k in DROP) || (k == "max_execution_time" && maxt == "") || (k == "memory_limit" && meml == "")) continue
        else if (k in COM) L[COM[k]] = k " = " (k == "disable_functions" ? want(k) : want(k))
        else ADD[k] = 1
      }
      # PHP takes the last active line of a key, in any section; an earlier one gets the same line, so whoever reads the
      # file first finds no other value
      for (k in DUP) { m = split(DUP[k], F, " "); for (i = 1; i <= m; i++) L[F[i]] = L[ACT[k]] }
      for (i = 1; i <= NR; i++) print L[i]
      for (k in ADD) print k " = " (k == "disable_functions" ? want(k) : want(k))
    }' "$1"
}
# PHP-FPM pool file hardening, to stdout. $1 the file, $2 the README's allowed clients (PHPFPM_ALLOWED_CLIENTS) or
# empty. security.limit_extensions naming anything but .php -> ".php" (otherwise an uploaded picture with PHP in it runs);
# a pool's php_value/php_admin_value/php_flag/php_admin_flag that weakens a security setting commented out: a program in
# auto_prepend_file or auto_append_file, allow_url_include, display_errors, expose_php, enable_dl or cgi.fix_pathinfo on, httponly
# cookies or strict sessions off, an empty disable_functions, disable_classes or open_basedir (a filled one is the site's own
# protection and stays, as does allow_url_fopen, which applications need); with $2,
# listen.allowed_clients set to it in every pool that listens on a TCP port.
php_fpm_pool_stream() {
  awk -v ac="$2" -v keep="${PHP_PATHINFO_KEEP:-}" -v basedir="${PHPFPM_OPEN_BASEDIR:-}" -v maxch="${PHPFPM_MAX_CHILDREN:-}" \
      -v tmo="${PHPFPM_TERMINATE_TIMEOUT:-}" -v fopen="${PHP_URL_FOPEN:-}" -v uploads="${PHP_FILE_UPLOADS:-}" \
      -v cekeep="${PHPFPM_CE_KEEP:-}" '
    function flush() { if (cur != "" && cur !~ /^\[global\]/) {
        if (tcp && ac != "" && !acdone) print "listen.allowed_clients = " ac
        if (basedir != "" && !bddone) print "php_admin_value[open_basedir] = " basedir
        if (tmo != "" && !tmdone) print "request_terminate_timeout = " tmo
        if (ceoff) print "clear_env = yes" }
      tcp = 0; acdone = 0; bddone = 0; tmdone = 0; ceoff = 0 }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(); cur = $0; print; next }
    /^[ \t]*;/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v)
      w = tolower(v); sub(/[ \t]*;.*/, "", w); gsub(/["\047 \t]/, "", w) }
    k == "listen" && v ~ /^([0-9.]+:|\[[0-9a-fA-F:]*\]:)?[0-9]+$/ { tcp = 1 }
    k == "listen.allowed_clients" && ac != "" { acdone = 1; if (v != ac) { print "listen.allowed_clients = " ac; next } }
    k == "pm.max_requests" && w + 0 <= 0 { print "pm.max_requests = 500"; next }
    k == "pm.max_children" && maxch != "" && w + 0 > maxch + 0 { print "pm.max_children = " maxch; next }
    k == "request_terminate_timeout" && tmo != "" { tmdone = 1; t = w + 0; if (w ~ /m$/) t *= 60; if (w ~ /h$/) t *= 3600
      m = tmo + 0; if (tmo ~ /m$/) m *= 60; if (t <= 0 || t > m) { print "request_terminate_timeout = " tmo; next } }
    k == "clear_env" && w ~ /^(no|off|false|0)$/ && cekeep == "" { print "; " $0; ceoff = 1; next }
    k == "security.limit_extensions" { n = split(v, E, /[ \t]+/); bad = 0
      for (i = 1; i <= n; i++) if (E[i] != "" && E[i] !~ /^\.php[0-9]?$/) bad = 1
      if (bad) { print "security.limit_extensions = .php"; next } }
    k ~ /^php_(admin_)?(value|flag)\[/ { s = k; sub(/^[^[]*\[/, "", s); sub(/\].*/, "", s)
      on = (w !~ /^(0|off|false|no|none|stderr)?$/)
      if (s == "open_basedir" && basedir != "") { bddone = 1; if (w == "/" || w == "") { print "php_admin_value[open_basedir] = " basedir; next } }
      if ((s ~ /^(auto_prepend_file|auto_append_file|allow_url_include|display_errors|expose_php|enable_dl)$/ && on) || (s == "cgi.fix_pathinfo" && on && keep == "") ||
          (s == "allow_url_fopen" && on && tolower(fopen) == "off") || (s == "file_uploads" && on && tolower(uploads) == "off") ||
          (s == "memory_limit" && w + 0 < 0) || (s == "max_execution_time" && w + 0 <= 0 && w != "") ||
          (s ~ /^(session\.cookie_httponly|session\.use_strict_mode)$/ && !on) || (s ~ /^(disable_functions|disable_classes|open_basedir)$/ && w ~ /^(none)?$/)) { print "; " $0; next } }
    { print }
    END { flush() }' "$1"
}
# php_fpm_env_needed: why a pool's "clear_env = no" must stay: PHPFPM_CLEAR_ENV="no" (the README or the application needs
# the environment), or php-fpm's own service environment sets variables (a systemd Environment= or EnvironmentFile= line,
# FreeBSD's php_fpm_env), which only reach the scripts with clear_env no. Nothing (exit 1) when it may be turned round.
php_fpm_env_needed() {
  local f
  [[ ${PHPFPM_CLEAR_ENV:-} == [Nn][Oo] ]] && { echo 'PHPFPM_CLEAR_ENV="no"'; return 0; }
  for f in /etc/systemd/system/php*-fpm.service /etc/systemd/system/php*-fpm.service.d/*.conf /run/systemd/system/php*-fpm.service.d/*.conf; do
    [[ -f $f ]] && grep -Eq '^[[:space:]]*Environment(File)?[[:space:]]*=' "$f" && { echo "the php-fpm service sets its own environment ($f)"; return 0; }
  done
  for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/php_fpm /etc/rc.conf.d/php-fpm; do
    [[ -f $f ]] && grep -Eq '^[[:space:]]*php_fpm_env(_file)?=' "$f" && { echo "the php-fpm service sets its own environment (php_fpm_env in $f)"; return 0; }
  done
  return 1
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
  local reload=$1 f mode=ini cew; shift
  local ini=() pool=() chg=()
  local PHPFPM_CE_KEEP=""; cew=$(php_fpm_env_needed) && PHPFPM_CE_KEEP=1
  for f in "$@"; do [[ $f == -- ]] && { mode=pool; continue; }; [[ -f $f ]] || continue
    if [[ $mode == ini ]]; then ini+=("$f"); diff -q <(php_ini_stream "$f") "$f" >/dev/null || chg+=("ini:$f")
    else pool+=("$f"); diff -q <(php_fpm_pool_stream "$f" "${PHPFPM_ALLOWED_CLIENTS:-}") "$f" >/dev/null || chg+=("pool:$f"); fi
  done
  for f in "${pool[@]}"; do
    [[ -n $PHPFPM_CE_KEEP ]] && grep -Eiq '^[[:space:]]*clear_env[[:space:]]*=[[:space:]]*"?(no|off|false|0)"?[[:space:]]*(;.*)?$' "$f" &&
      report "$f: clear_env = no left as it is ($cew); its scripts see the whole environment of php-fpm"
    awk '!/^[ \t]*;/ && $0 ~ /^[ \t]*listen[ \t]*=/ { v=$0; sub(/^[^=]*=[ \t]*/, "", v); if (v ~ /^[0-9]+$|^(0\.0\.0\.0|\[::\]):/) print v }' "$f" | grep -q . &&
      ! grep -Eq '^[[:space:]]*listen\.allowed_clients[[:space:]]*=' "$f" && [[ -z ${PHPFPM_ALLOWED_CLIENTS:-} ]] &&
      report "$f: PHP-FPM listens on every address with no listen.allowed_clients - set PHPFPM_ALLOWED_CLIENTS to the README's web server"
  done
  (( ${#chg[@]} )) || { (( ${#ini[@]} + ${#pool[@]} )) && ok "PHP: expose_php, display_errors, allow_url_include, cgi.fix_pathinfo, httponly cookies and the PHP-FPM pools as they should be"; return 0; }
  if [[ ${PHP_HARDEN:-yes} == [Nn][Oo] ]]; then report "PHP settings left (PHP_HARDEN=no): ${chg[*]}"; return 0; fi
  _php_apply() {
    local bak c f; bak=$(mktemp -d) || return 1
    files_save "$bak" "${chg[@]#*:}" || { rm -rf "$bak"; echo "no copy of the old settings could be made - nothing changed"; return 1; }
    for c in "${chg[@]}"; do f=${c#*:}
      if [[ $c == ini:* ]]; then edit_file_with "$f" php_ini_stream "$f"
      else edit_file_with "$f" php_fpm_pool_stream "$f" "${PHPFPM_ALLOWED_CLIENTS:-}"; fi || { files_back "$bak" "${chg[@]#*:}"; rm -rf "$bak"; return 1; }
    done
    if ! php_fpm_test; then
      files_back "$bak" "${chg[@]#*:}"; rm -rf "$bak"; echo "php-fpm -t refused the new settings - files restored"; return 1
    fi
    rm -rf "$bak"; "$reload"; return 0
  }
  fix "PHP: expose_php Off, display_errors Off, allow_url_include Off, cgi.fix_pathinfo 0, httponly cookies and strict session ids, time and memory limits, no prepend file from no package; PHP-FPM pools: only .php runs, workers recycled, no pool override of php.ini security settings${PHPFPM_ALLOWED_CLIENTS:+, allowed clients $PHPFPM_ALLOWED_CLIENTS} (${chg[*]})" _php_apply
}

# memcached options (memcached(1)), one string of arguments in, the hardened string out. $1 the arguments, $2 "yes" to
# keep a listen address other machines can reach, $3 "part" for one line of several. -l/--listen on every address
# (0.0.0.0, ::, *, each also with a port) or missing (not with a unix socket, -s) -> 127.0.0.1 (unless $2); -U/--udp-port other than 0 -> -U 0 (UDP answers can be used to flood others); -A /
# --enable-shutdown dropped (anyone who can connect could stop it).
# Also: -u root -> the service's own account (memcache, memcached or nobody, the first that exists); -vv and more
# (every client command and its keys in the log) dropped; with the README's values MEMCACHED_MAX_MEMORY (-m, MB),
# MEMCACHED_MAX_CONNS (-c), MEMCACHED_MAX_ITEM (-I, e.g. 1m), MEMCACHED_THREADS (-t) and MEMCACHED_REQS_PER_EVENT (-R)
# a higher value comes down to it (a lower one stays; a missing one is memcached's default and stays missing).
_mc_bytes() { local x=${1,,} n; n=${x%[kmg]}; [[ $n =~ ^[0-9]+$ ]] || { echo 0; return; }
  case $x in *k) echo $((n * 1024)) ;; *m) echo $((n * 1048576)) ;; *g) echo $((n * 1073741824)) ;; *) echo "$n" ;; esac
}
_mc_cap() { # OPTION VALUE -> the value, lowered to the README's for that option
  local m="" ; case $1 in -m) m=${MEMCACHED_MAX_MEMORY:-} ;; -c) m=${MEMCACHED_MAX_CONNS:-} ;; -I) m=${MEMCACHED_MAX_ITEM:-} ;;
    -t) m=${MEMCACHED_THREADS:-} ;; -R) m=${MEMCACHED_REQS_PER_EVENT:-} ;; -u) [[ $2 == root ]] && { for m in memcache memcached nobody; do getent passwd "$m" >/dev/null 2>&1 && break; done; echo "$m"; return; }; echo "$2"; return ;; esac
  local hi=""
  if [[ -n $m && $1 == -I ]]; then (( $(_mc_bytes "$2") > $(_mc_bytes "$m") )) && hi=1
  elif [[ -n $m && $2 =~ ^[0-9]+$ && $m =~ ^[0-9]+$ ]]; then (( 10#$2 > 10#$m )) && hi=1; fi
  if [[ -n $hi ]]; then echo "$m"; else echo "$2"; fi
}
# _mc_remote ARGS REMOTE: "yes" when REMOTE is, or when the config opens memcached's port (-p, default 11211; listen_stays)
_mc_remote() {
  local p=11211 x; [[ $2 == yes ]] && { echo yes; return; }
  x=$(grep -oE '(^|[[:space:]])(-p[[:space:]]*|--port=)[0-9]+' <<<"$1" | tail -1 | grep -oE '[0-9]+$'); [[ -n $x ]] && p=$x
  STDERR=1 listen_stays memcached "$p" && echo yes || echo no
}
memcached_args_fix() {
  local remote=$2 out=() a v e l i seen_l="" args=() o
  [[ $remote == yes || ${3:-} == part ]] || remote=$(_mc_remote "$1" "$remote")
  read -r -a args <<<"$1"
  for ((i = 0; i < ${#args[@]}; i++)); do
    a=${args[i]}
    case $a in
      -vv|-vvv*) continue ;;
      -m|-c|-I|-t|-R|-u) v=${args[i+1]:-}; i=$((i+1)); out+=("$a" "$(_mc_cap "$a" "$v")"); continue ;;
      -[mcItRu]?*) o=${a:0:2}; out+=("$o$(_mc_cap "$o" "${a:2}")"); continue ;;
      --memory-limit=*|--conn-limit=*|--max-item-size=*|--threads=*|--max-reqs-per-event=*|--user=*)
        case ${a%%=*} in --memory-limit) o=-m ;; --conn-limit) o=-c ;; --max-item-size) o=-I ;; --threads) o=-t ;; --max-reqs-per-event) o=-R ;; *) o=-u ;; esac
        out+=("${a%%=*}=$(_mc_cap "$o" "${a#*=}")"); continue ;;
      -A|--enable-shutdown) continue ;;
      # a UDP port the config opens stays (listen_stays)
      -U|--udp-port) v=${args[i+1]:-}; i=$((i+1)); if [[ $v != 0 ]] && STDERR=1 listen_stays memcached "$v/udp"; then out+=("$a" "$v"); else out+=("-U" "0"); fi; continue ;;
      -U*|--udp-port=*) v=${a#-U}; v=${v#--udp-port=}; if [[ $v != 0 ]] && STDERR=1 listen_stays memcached "$v/udp"; then out+=("$a"); else out+=("-U" "0"); fi; continue ;;
      -s|-s*|--unix-socket*) seen_l=1 ;;
      -l|--listen|-l*|--listen=*) seen_l=1
        if [[ $a == -l || $a == --listen ]]; then v=${args[i+1]:-}; i=$((i+1)); else v=${a#-l}; v=${v#--listen=}; fi
        if [[ $remote == yes ]] || ! [[ $v =~ (^|,)(0\.0\.0\.0|::|\*|\[::\])(:[0-9]+)?(,|$) ]]; then
          if [[ $a == -l || $a == --listen ]]; then out+=("-l" "$v"); else out+=("$a"); fi; continue; fi
        l=""; local -a es; IFS=, read -r -a es <<<"$v"
        for e in "${es[@]}"; do
          [[ $e =~ ^(0\.0\.0\.0|::|\[::\])(:[0-9]+)?$ || $e =~ ^(\*)(:[0-9]+)?$ ]] && { e=127.0.0.1; [[ ${BASH_REMATCH[2]} == :* && ${BASH_REMATCH[2]} != ":" ]] && e+=${BASH_REMATCH[2]}; }
          [[ ",$l," == *",$e,"* ]] || l+=${l:+,}$e
        done
        out+=("-l" "$l"); continue ;;
    esac
    out+=("$a")
  done
  [[ -z $seen_l && $remote != yes && ${3:-} != part ]] && out=("-l" "127.0.0.1" "${out[@]}")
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
# business's own (then it is only reported). A program the README keeps (readme_kept): where it lives and that no package
# brought it no longer count, what it holds still does, but as a red REPORT of the file and the line (readme_kept_check),
# never as a reason the caller would take the program out or switch it off.
# The shell after the pipe must end there (a blank, a sign such as ; or >, the quote of sh -c "..."): "| sha256sum" or
# "| sh-report" is no shell
_PBW_DL='(curl|wget)[[:space:]][^|]*[|][[:space:]]*(/usr)?(/bin/)?(ba|da|z|k)?sh([][:space:];|&()<>"`}'"'"']|$)'
prog_bad_why() {
  local p=$1 l=${2:-} m dl=$_PBW_DL
  is_protected_path "$p" && return 0
  if grep -Eq "$LISTEN_RE|$DECSH_RE|$dl" <<<"$l"; then echo "it opens a listener or a shell, or downloads and runs something"; return 0; fi
  [[ -e $p ]] || return 0
  readme_kept_say "$p" && return 0   # the place and the package: kept; the content: readme_kept_check said it (stderr)
  case $p in /tmp/*|/var/tmp/*|/dev/shm/*) echo "it lives in ${p%/*}"; return 0 ;; esac
  # only the program's own name: a dot folder on the way (.venv, .local) is a normal place for a business script
  [[ ${p##*/} == .* ]] && { echo "it has a hidden name"; return 0; }
  m=$(stat -Lc %a "$p" 2>/dev/null || stat -Lf %Lp "$p"); (( 8#$m & 8#002 )) && { echo "others can write to it"; return 0; }
  if [[ -f $p ]] && (( $(wc -c <"$p") < 1048576 )) && LC_ALL=C grep -Iq . "$p" && grep -Eq "$LISTEN_RE|$DECSH_SURE_RE|$dl" "$p"; then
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
  # a socket or stats port the config opens stays where it is (listen_stays)
  local kp=${5:-} p
  for p in $(grep -E '^[[:space:]]*(socket|uwsgi-socket|stats|stats-server)[[:space:]]*=' "$1" | grep -oE ':[0-9]+[[:space:]]*$' | tr -dc '0-9\n' | sort -u); do
    STDERR=1 listen_stays uWSGI "$p" "" "$1" && kp+=" $p"; done
  UW_BAD="$3" awk -v runas="$2" -v badd=" $4 " -v keepp=" $kp " "$UWSGI_AWK"'
    { L[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) if (kv(L[i]) && K ~ /^(http|https|http11)(-socket)?$/ && (V !~ /^(127\.|localhost:|\[::1\]:)/)) serve = 1
      bad = "\n" ENVIRON["UW_BAD"] "\n"
      for (i = 1; i <= NR; i++) {
        l = L[i]
        if (!kv(l)) { print l; continue }
        if (K ~ /^(uid|gid)$/ && V ~ /^(root|0)$/ && runas != "") { print "# cp scripts: was " l; print K " = " runas; continue }
        if ((raw() && serve && !index(keepp, " " port(V) " ")) || (K ~ /^stats(-server)?$/ && !here(V) && !index(keepp, " " port(V) " "))) { print "# cp scripts: was " l; print K " = 127.0.0.1:" port(V); continue }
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
      if (K ~ /cron2$/) { if (c ~ /^[^ \t]*=/) c = drop(c, 1) }   # its times are key=value, the rest is the command
      else if (K ~ /cron$/) c = drop(c, 5)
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
  local l r w all="" rem
  rem=$(_mc_remote "$(grep -vE '^[[:space:]]*#' "$1" | tr '\n' ' ')" "$2")
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*(#|$) ]]; then echo "$l"; continue; fi
    read -r -a w <<<"$l"; r=$(memcached_args_fix "$l" "$rem" part)
    if [[ $r == "${w[*]}" ]]; then echo "$l"
    elif [[ -z $r ]]; then echo "# $l   # disabled by cp scripts: $([[ $l =~ -vv ]] && echo 'it logs every client command' || echo 'anyone could stop memcached')"
    else echo "$r"; fi
    all+=" $l"
  done <"$1"
  [[ $rem == yes ]] || grep -qE '(^|[[:space:]])(-l|--listen|-s|--unix-socket)' <<<"$all" || echo "-l 127.0.0.1"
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

# rsyslog actions that run a program: "SEL ^/path", action(type="omprog" binary="...") over any number of lines and in
# any order, and the old $ActionOMProgBinary with the :omprog: lines after it.
# rsyslog_programs FILE: "LINE<tab>COMMAND" for each. rsyslog_programs_off FILE "COMMAND<newline>...": FILE without those: the
# old lines as comments, and "continue" (does nothing) where an action( ... ) was, so the rest of a rule still parses.
RS_PROG_AWK='
    function depth(l,   n) { gsub(/\\./, "", l); gsub(/"[^"]*"/, "", l); gsub(/#[^\n]*/, "", l); n = gsub(/\(/, "", l); return n - gsub(/\)/, "", l) }
    function par(t, k,   v) { if (!match(t, "[^A-Za-z.]" k "[ \t]*=[ \t]*\"[^\"]*\"") && !match(t, "[^A-Za-z.]" toupper(k) "[ \t]*=[ \t]*\"[^\"]*\"")) return ""
      v = substr(t, RSTART, RLENGTH); sub(/^[^"]*"/, "", v); sub(/"$/, "", v); return v }
    # every action( ... ) of the statement r: P[1..np] the programs; the text comes back with "continue" for the bad ones (cuts of them)
    function scan(r,   o, s, w, j, d, q, c, p) { np = cuts = 0; o = ""
      while (match(tolower(r), /(^|[^a-z])action[ \t]*\(/)) { s = RSTART; w = RLENGTH; if (tolower(substr(r, s, 6)) != "action") { s++; w-- }
        d = 1; q = 0
        for (j = s + w; j <= length(r) && d > 0; j++) { c = substr(r, j, 1); if (c == "\\") j++; else if (c == "\"") q = !q; else if (q) continue
          else if (c == "#") { while (j < length(r) && substr(r, j + 1, 1) != "\n") j++ } else if (c == "(") d++; else if (c == ")") d-- }
        c = " " substr(r, s + w, j - s - w); p = tolower(par(c, "type")) == "omprog" ? par(c, "binary") : ""
        if (p != "") P[++np] = p
        if (p != "" && off && index(bad, "\n" p "\n")) { cuts++; o = o substr(r, 1, s - 1) "continue" } else o = o substr(r, 1, j - 1)
        r = substr(r, j) }
      return o r }
    { L[NR] = $0 }
    END { for (i = 1; i <= NR; i++) { l = L[i]
        if (l ~ /^[ \t]*#/) { if (off) print l; continue }
        if (tolower(l) ~ /(^|[^a-z])action[ \t]*\(/) {
          t = l; e = i; while (depth(t) > 0 && e < NR) t = t "\n" L[++e]
          if (depth(t) > 0) { t = l; e = i }   # never closed: only this line is judged
          t = scan(t)
          if (!off) for (j = 1; j <= np; j++) print i "\t" P[j]
          else if (cuts) { for (j = i; j <= e; j++) print "# disabled by cp scripts (feeds logs to an unknown program): " L[j]; print t }
          else for (j = i; j <= e; j++) print L[j]
          i = e; continue }
        if (tolower($0 = l) ~ /^[ \t]*\$actionomprogbinary[ \t]/) { p = l; sub(/^[ \t]*[^ \t]+[ \t]+/, "", p); sub(/[ \t]+$/, "", p); cut = (off && index(bad, "\n" p "\n"))
          if (!off) print i "\t" p; else print (cut ? "# disabled by cp scripts (feeds logs to an unknown program): " : "") l; continue }
        if (off && cut && l ~ /[ \t]:omprog:/) { print "# disabled by cp scripts (feeds logs to an unknown program): " l; continue }
        if (match(l, /[ \t]\^\/[^;]*/)) { p = substr(l, RSTART + 2, RLENGTH - 2); sub(/[ \t]+$/, "", p)
          if (!off) { print i "\t" p; continue }
          if (index(bad, "\n" p "\n")) { print "# disabled by cp scripts (feeds logs to an unknown program): " l; continue } }
        if (off) print l } }'
rsyslog_programs() { awk -v off=0 "$RS_PROG_AWK" "$1" </dev/null; }
rsyslog_programs_off() { RS_BAD="$2" awk -v off=1 'BEGIN { bad = "\n" ENVIRON["RS_BAD"] "\n" }'"$RS_PROG_AWK" "$1" </dev/null; }
# rsyslog_lines FILE: "FILE<tab>LINE NUMBER<tab>TEXT" of every active line in the order rsyslog reads them, included files where
# the $IncludeConfig or include(file="...") line stands.
rsyslog_lines() {
  local n=0 l x f
  while IFS= read -r l || [[ -n $l ]]; do
    n=$((n+1)); [[ $l =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ ${l,,} =~ ^[[:space:]]*(\$includeconfig[[:space:]]+|include\(.*file=\") ]]; then
      x=$(sed -E 's/^[[:space:]]*\$[A-Za-z]+[[:space:]]+//; s/^.*[Ff][Ii][Ll][Ee]="([^"]+)".*/\1/; s/[[:space:]]+$//' <<<"$l"); [[ $x == */ ]] && x+="*"
      [[ ${2:-0} -lt 5 ]] && for f in $x; do [[ -f $f ]] && rsyslog_lines "$f" $((${2:-0} + 1)); done
      continue
    fi
    printf '%s\t%s\t%s\n' "$1" "$n" "$l"
  done <"$1"
}
# rsyslog_logins: rsyslog_lines on stdin -> "WRITTEN" when log-ins (auth and authpriv) reach a file, a remote host or a rule
# that cannot be judged here, and "DROP<tab>FILE<tab>LINE" for each rule before that which throws them away (stop, ~, /dev/null).
rsyslog_logins() {
  awk -F'\t' '
    function covers(sel, fac,   n, a, i, m, b, j, on, pr) { on = 0; n = split(tolower(sel), a, /;/)
      for (i = 1; i <= n; i++) { pr = a[i]; if (!sub(/^.*\./, "", pr)) continue; m = a[i]; sub(/\.[^.]*$/, "", m); m = split(m, b, /,/)
        for (j = 1; j <= m; j++) if (b[j] == "*" || b[j] == fac || (fac == "auth" && b[j] == "security")) { if (pr == "none") on = 0; else if (pr !~ /^([=!].*|emerg|panic|alert|crit|err|error)$/) on = 1 } }
      return on }
    { l = $3; for (i = 4; i <= NF; i++) l = l "\t" $i; sub(/^[ \t]+/, "", l) }
    # "*.* stop" in a rule set of its own (messages from other machines) throws no log-in of this one away
    tolower(l) ~ /^\$ruleset[ \t]/ { other = (tolower(l) !~ /defaultruleset/); next }
    tolower(l) ~ /^ruleset[ \t]*\(/ { other = 1 }
    other && l ~ /^}/ { other = 0 }
    l ~ /^[A-Za-z*][A-Za-z0-9,.*;=!]*\.[A-Za-z0-9,.*;=!]+[ \t]/ {
      sel = l; sub(/[ \t].*/, "", sel); act = l; sub(/^[^ \t]+[ \t]+/, "", act); a1 = covers(sel, "auth"); a2 = covers(sel, "authpriv")
      if (act ~ /^(stop|~|-?\/dev\/null)([ \t;]|$)/) { if (!(w1 && w2) && (a1 || a2) && (tolower(sel) ~ /auth/ || (sel == "*.*" && !other))) print "DROP\t" $1 "\t" $2; next }
      if (act ~ /^:omusrmsg:|^\*$|^[a-z]/ && act !~ /^action/) next
      if (a1) w1 = 1; if (a2) w2 = 1; next }
    l ~ /^(:(programname|syslogtag|app-name)[ \t]*,[ \t]*(isequal|startswith|contains)[ \t]*,[ \t]*"|if[ \t(]+\$(programname|syslogtag|app-name)[ \t]*(==|startswith|contains)[ \t]*["\047])(sshd|sudo|su|login|passwd|chpasswd|useradd|usermod|userdel|groupadd|polkitd|systemd-logind)[\[:]?["\047][ \t)]*(then[ \t]*)?[{ \t]*(stop|~|-?\/dev\/null)[ \t}]*$/ {
      if (!(w1 && w2)) print "DROP\t" $1 "\t" $2; next }
    l ~ /auth/ && l !~ /^module|^\$|imrelp|streamdriver/ { w1 = w2 = 1 }
    END { if (w1 && w2) print "WRITTEN" }'
}

# tinyproxy settings (tinyproxy.conf(5)). tinyproxy_stream FILE prints FILE with: Upstream lines for an outside proxy
# commented out (requests go straight to the sites) unless TINYPROXY_UPSTREAM_KEEP=yes; XTinyproxy off (no client address sent to sites);
# DisableViaHeader Yes; User and Group tinyproxy; a LogLevel below Connect raised to Connect; ConnectPort only 443 and
# 563, or the README's ports in TINYPROXY_CONNECT_PORTS (no ConnectPort line lets CONNECT reach any port, mail servers included); with TINYPROXY_ALLOW (the README's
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

# Radicale's config (INI, "key = value" or "key: value"), to stdout. $2 = the htpasswd file to use when [auth] has none
# ("" = never switch auth), $3 = the rights type to use ("" leaves [rights]), $4 = the htpasswd_encryption that fits
# that file (radicale_users_kind), $5 = "yes": rights type authenticated stays (shared calendars).
#  [auth] type none/denyall, or no type (Radicale 3.1 then asks for no password) -> htpasswd (with htpasswd_filename
#  when missing); [rights] type none/authenticated -> $3;
#  [storage] hook = <command> commented out with its continuation lines; [logging] mask_passwords off -> True;
#  [headers] Access-Control-Allow-* lines commented out (they let web pages on other sites read the calendars);
#  [auth] delay below 1 -> 1; [server] max_connections, max_content_length, timeout above RADICALE_MAX_CONNECTIONS,
#  RADICALE_MAX_CONTENT_LENGTH, RADICALE_TIMEOUT (Radicale's own 8, 100000000, 30) or 0 -> that number;
#  [logging] level debug -> warning (Radicale's default); RADICALE_WEB="none": [web] type none.
radicale_stream() {
  awk -v users="$2" -v rights="$3" -v enc="${4:-}" -v keepauth="${5:-}" -v mc="${RADICALE_MAX_CONNECTIONS:-8}" \
    -v ml="${RADICALE_MAX_CONTENT_LENGTH:-100000000}" -v to="${RADICALE_TIMEOUT:-30}" -v web="${RADICALE_WEB:-}" '
    function low(x) { return tolower(x) }
    function most(v, max) { return max ~ /^[0-9]+$/ && (v !~ /^[0-9]+$/ || v + 0 > max + 0 || v + 0 == 0) }
    function auth_end() {
      if (users == "" || s != "auth") return
      if (!seen_type) { print "type = htpasswd"; fix_auth = 1 }
      if (fix_auth && !seen_hf) print "htpasswd_filename = " users
      if (fix_auth && enc != "" && !seen_enc) print "htpasswd_encryption = " enc }
    function sec_end() {
      auth_end()
      if (s == "logging" && !seen_mp) print "mask_passwords = True"
      if (s == "web" && low(web) == "none" && !seen_wt) print "type = none"
      fix_auth = 0; seen_hf = 0; seen_mp = 0; seen_type = 0; seen_enc = 0; seen_wt = 0; off = 0
    }
    FNR == NR { l = low($0); if (l ~ /^[ \t]*\[/) sc = l; if (sc ~ /^[ \t]*\[auth\]/) { had_auth = 1; if (l ~ /^[ \t]*type[ \t]*[=:][ \t]*(none|denyall)?[ \t]*$/) will = 1; if (l ~ /^[ \t]*type[ \t]*[=:]/) typed = 1 }; next }
    /^[ \t]*\[/ { sec_end(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); s = low(s); if (s == "logging") had_log = 1; if (s == "web") had_web = 1; print; next }
    /^[ \t]*[#;]/ || /^[ \t]*$/ { print; next }
    { match($0, /^[ \t]*/); ind = RLENGTH }
    off && ind > offind { print "# disabled by cp scripts (part of the line above): " $0; next }
    { off = 0 }
    !/[=:]/ { print; next }
    { k = $0; sub(/[=:].*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); kl = low(k); v = $0; sub(/^[^=:]*[=:][ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    s == "auth" && kl == "type" { seen_type = 1 }
    s == "auth" && kl == "type" && users != "" && low(v) ~ /^(none|denyall)?$/ { print "type = htpasswd"; fix_auth = 1; next }
    s == "auth" && kl == "htpasswd_filename" { seen_hf = 1 }
    s == "auth" && kl == "htpasswd_encryption" { seen_enc = 1; if (users != "" && enc != "" && (will || !typed) && low(v) != enc && low(v) != "autodetect") { print "htpasswd_encryption = " enc; next } }
    s == "rights" && kl == "type" && rights != "" && (low(v) == "none" || (low(v) == "authenticated" && keepauth != "yes")) { print "type = " rights; next }
    s == "storage" && kl == "hook" && v != "" { print "# disabled by cp scripts (runs a command after every change): " $0; off = 1; offind = ind; next }
    s == "logging" && kl == "mask_passwords" { seen_mp = 1; if (low(v) ~ /^(false|no|0|off)$/) { print "mask_passwords = True"; next } }
    s == "auth" && kl == "delay" && (v !~ /^[0-9]+([.][0-9]+)?$/ || v + 0 < 1) { print "delay = 1"; next }
    s == "server" && kl == "max_connections" && most(v, mc) { print "max_connections = " mc; next }
    s == "server" && kl == "max_content_length" && most(v, ml) { print "max_content_length = " ml; next }
    s == "server" && kl == "timeout" && most(v, to) { print "timeout = " to; next }
    s == "logging" && kl == "level" && low(v) == "debug" { print "level = warning"; next }
    s == "web" && kl == "type" { seen_wt = 1; if (low(web) == "none" && low(v) != "none") { print "type = none"; next } }
    s == "headers" && kl ~ /^access-control-allow-/ { print "# disabled by cp scripts (other sites may read the calendars): " $0; off = 1; offind = ind; next }
    { print }
    END { sec_end(); if (!had_auth && users != "") { print "[auth]"; s = "auth"; auth_end() }
          if (!had_web && low(web) == "none") { print "[web]"; print "type = none" } }' "$1" "$1"
}
# radicale_users_kind FILE: how the passwords in an htpasswd file are stored, as htpasswd_encryption calls it (plain,
# bcrypt, md5); nothing when the lines differ.
radicale_users_kind() {
  awk -F: '/^[ \t]*(#|$)/ { next } { p = $0; sub(/^[^:]*:/, "", p); t = p ~ /^\$2[abxy]?\$/ ? "bcrypt" : p ~ /^\$(apr1|1|5|6)\$/ ? "md5" : "plain"
      if (k == "") k = t; else if (k != t) mixed = 1 } END { if (!mixed) print k }' "$1"
}
# radicale_get FILE SECTION KEY: the value, lower case.
radicale_get() {
  awk -v sec="$2" -v key="$3" '/^[ \t]*\[/ { s = tolower($0); gsub(/^[ \t]*\[|\][ \t]*$/, "", s); next } /^[ \t]*[#;]/ || !/[=:]/ { next }
    s == sec { k = tolower($0); sub(/[=:].*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); if (k == key) { v = $0; sub(/^[^=:]*[=:][ \t]*/, "", v); gsub(/[ \t]+$/, "", v) } } END { print tolower(v) }' "$1"
}

# lighttpd hardening, shared by Linux (/etc/lighttpd) and FreeBSD (/usr/local/etc/lighttpd); lighttpd's own docs.
# lighttpd_conf_stream FILE -> the file with:
#   server.tag naming a version -> "lighttpd" (no version for visitors);
#   dir-listing.activate / server.dir-listing "enable" -> "disable" (LIGHTTPD_DIR_LISTING=yes leaves them);
#   dir-listing.hide-dotfiles "disable" -> "enable"; server.follow-symlink "enable" -> "disable" (LT_KEEP_LINKS=1, set
#   by lighttpd_harden when the site is reached through links, leaves it);
#   taken out: an alias.url entry that maps a web address to / or a system folder (/etc /root /home /boot /proc
#   /sys /dev /bin /sbin /lib, /usr/bin, /usr/lib and /var/lib themselves, /var and its log, backups, mail and spool
#   folders, and the data of dpkg, databases and samba in /var/lib; /var/www, /srv, /usr/share/doc, /usr/lib/cgi-bin and
#   an application's own folder in /var/lib stay), a cgi.assign entry that runs an extension with a shell, also in a list
#   over several lines, and the status, config and statistics pages (LIGHTTPD_STATUS=yes keeps those).
LT_SYSDIR='"\/((etc|root|home|boot|proc|sys|dev|bin|sbin|lib(64)?|usr\/(s?bin|local\/etc)|var\/(log|backups|mail|spool|db|cron|lib\/(dpkg|apt|mysql|postgresql|samba|private|sudo|systemd|ldap|redis|mongodb)))(\/[^"]*)?|usr\/?|usr\/lib\/?|var\/?|var\/lib\/?)?"'
lighttpd_conf_stream() {
  LT_SYSDIR=$LT_SYSDIR awk -v dirlist="${LIGHTTPD_DIR_LISTING:-no}" -v status="${LIGHTTPD_STATUS:-no}" -v links="${LT_KEEP_LINKS:-0}" '
    function quiet(l) { print "# disabled by cp scripts: " l }
    function depth(l,   n) { gsub(/"[^"]*"/, "", l); sub(/#.*/, "", l); n = gsub(/\(/, "", l); return n - gsub(/\)/, "", l) }
    # one line of an alias.url / cgi.assign list: the bad entries go, the rest of the line stays
    function entries(l, bad,   r) {
      r = l; gsub("\"[^\"]*\"[ \t]*=>[ \t]*" bad "[ \t]*,?", "", r)
      if (r == l) { print l; return }
      quiet(l)
      if (r !~ /^[ \t]*$/ && r !~ /^[ \t]*(alias\.url|cgi\.assign)[ \t]*\+?:?=[ \t]*\([ \t]*\)[ \t]*$/) print r }
    function turn(l, key, from, to,   s, e) {
      while (match(l, "(^|[{ \t])" key "[ \t]*:?=[ \t]*\"" from "\"")) { s = substr(l, 1, RSTART + RLENGTH - 2 - length(from)); e = substr(l, RSTART + RLENGTH - 1); l = s to e }
      return l }
    BEGIN { SYSDIR = ENVIRON["LT_SYSDIR"]; SHELLS = "\"(\\/usr)?\\/bin\\/(ba|da|z|k|c|tc)?sh\"" }
    /^[ \t]*#/ { print; next }
    list != "" { d += depth($0); entries($0, list); if (d <= 0) list = ""; next }
    /^[ \t]*server\.tag[ \t]*:?=/ && /[0-9]/ { print "server.tag = \"lighttpd\""; next }
    # these also stand inside a block on one line: $HTTP["url"] =~ "^/files/" { dir-listing.activate = "enable" }
    dirlist !~ /^[Yy]/ { $0 = turn($0, "(dir-listing\\.activate|server\\.dir-listing)", "enable", "disable") }
    { $0 = turn($0, "dir-listing\\.hide-dotfiles", "disable", "enable") }
    links != 1 { $0 = turn($0, "server\\.follow-symlink", "enable", "disable") }
    /^([^#]*\{)?[ \t]*(alias\.url|cgi\.assign)[ \t]*\+?:?=/ { bad = /alias\.url/ ? SYSDIR : SHELLS; d = depth($0); entries($0, bad); if (d > 0) list = bad; next }
    status !~ /^[Yy]/ && /^[ \t]*status\.(status|config|statistics)-url[ \t]*:?=/ { quiet($0); next }
    { print }' "$1"
}
# lighttpd_harden DIR MAIN RESTART-CMD ACTIVE-CMD: the edits above in MAIN and the *.conf files lighttpd reads from
# DIR/conf-enabled (links followed: they point into conf-available) and DIR/conf.d; conf-available is left alone, lighttpd -tt -f MAIN must accept the result and lighttpd restart, or the
# files are put back. LIGHTTPD_HARDEN=no reports only.
lighttpd_harden() {
  local dir=$1 main=$2 restart=$3 active=$4 f l full="" LT_KEEP_LINKS=0
  local -a todo=() links=()
  [[ -f $main ]] || return 0
  # The settings as lighttpd puts them together (not when they run a program of their own to build them).
  grep -rhsE '^[^#]*include_shell' "$main" "$dir/conf-enabled" "$dir/conf.d" | grep -qvE '/usr(/local)?/share/lighttpd/' ||
    full=$(lighttpd -p -f "$main" 2>/dev/null)
  # follow-symlink off refuses every page whose path has a link in it: with links in the site it stays, and they are listed.
  while IFS= read -r f; do
    [[ -d $f ]] || continue; f=${f%/}
    [[ $(readlink -f "$f") == "$f" ]] || links+=("$f")
    while IFS= read -r l; do
      case $(readlink -f "$l") in ""|/|/etc|/etc/*|/root|/root/*|/home|/var/log|/var/log/*|/proc*|/sys*|/dev*) report "lighttpd: $l in the web folder leads to $(readlink "$l") - remove it unless the README asks for it" ;; *) links+=("$l") ;; esac
    done < <(find "$f" -xdev -type l 2>/dev/null | head -20)
  done < <({ echo "$full"; cat "$main"; find -L "$dir/conf-enabled" "$dir/conf.d" -name '*.conf' -type f -exec cat {} + 2>/dev/null; } |
    grep -E '^[^#]*(document-root|alias\.url|=>)' | grep -oE '(=|=>)[[:space:]]*\(?[[:space:]]*"/[^"]+"' | sed -E 's/^[^"]*"|"$//g' | grep -E '^/(var/www|srv|usr/local/www|usr/share|var/lib|opt|home)/' | grep -vE '^/usr/share/(doc|javascript)(/|$)' | sort -u)
  (( ${#links[@]} )) && LT_KEEP_LINKS=1
  while IFS= read -r f; do
    [[ -f $f ]] || continue
    cmp -s <(lighttpd_conf_stream "$f") "$f" || todo+=("$f")
  done < <({ echo "$main"; find -L "$dir/conf-enabled" "$dir/conf.d" -name '*.conf' -type f 2>/dev/null; } | awk '!s[$0]++')
  if (( LT_KEEP_LINKS )) && grep -qsE '^[^#]*server\.follow-symlink[[:space:]]*:?=[[:space:]]*"enable"' "$main" "$dir"/conf-enabled/*.conf "$dir"/conf.d/*.conf; then
    report "lighttpd: server.follow-symlink stays on, the site is reached through links: $(for f in "${links[@]:0:5}"; do printf '%s -> %s; ' "$f" "$(readlink -f "$f")"; done)"; fi
  if (( ${#todo[@]} == 0 )) && l=$(grep -E "=>[[:space:]]*$LT_SYSDIR" <<<"$full" | grep -v '=> "/etc/letsencrypt' | head -3) && [[ -n $l ]]; then
    report "lighttpd serves a system folder, set in a way that is not edited here: $(tr -s ' \n' ' ' <<<"$l") - take it out by hand"; return 0; fi
  if (( ${#todo[@]} == 0 )); then ok "lighttpd: no version shown, no folder listings, no needless links followed, no system folder, shell CGI or status page served"; return 0; fi
  for f in "${todo[@]}"; do
    diff "$f" <(lighttpd_conf_stream "$f") | sed -n 's/^> //p' | while IFS= read -r l; do report "lighttpd ${f##*/}: $l"; done
  done
  [[ ${LIGHTTPD_HARDEN:-yes} == [Nn][Oo] ]] && return 0
  lt_apply() {
    local bak f r was=0; bak=$(mktemp -d) || return 1
    eval "$active" >/dev/null 2>&1 && was=1   # a stopped lighttpd is not started
    for f in "${todo[@]}"; do r=$(readlink -f "$f"); cp -p "$r" "$bak/$(echo "$r" | tr / _)"; backup_file "$r"; lighttpd_conf_stream "$r" >"$bak/new" && put_back "$bak/new" "$r"; done
    lt_back() { for f in "${todo[@]}"; do r=$(readlink -f "$f"); cat "$bak/$(echo "$r" | tr / _)" >"$r"; done; }
    if ! lighttpd -tt -f "$main" >/dev/null 2>&1; then echo "lighttpd -tt rejects the edited settings; restoring"; lt_back; rm -rf "$bak"; return 1; fi
    (( was )) || { rm -rf "$bak"; return 0; }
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
# smtpd_files FILE: FILE and the files its include lines read, each once.
smtpd_files() {
  local f x q=("$1") seen=" "
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while IFS= read -r x; do q+=("$x"); done < <(sed -nE 's/^[[:space:]]*include[[:space:]]+"([^"]+)".*/\1/p' "$f")
  done
}
# smtpd_login_tags FILE...: the tags that only listeners give which ask for a log-in ("auth", not "auth-optional") or
# listen on this machine. Mail with such a tag to any domain is no open relay.
smtpd_login_tags() {
  awk '/^[ \t]*listen[ \t]/ { l = $0; sub(/#.*/, "", l); if (!match(l, /[ \t]tag[ \t]+"?[^ \t"]+/)) next
      t = substr(l, RSTART, RLENGTH); gsub(/^[ \t]*tag[ \t]+"?/, "", t); all[t] = 1
      if (l !~ /[ \t]auth([ \t]|$)/ && l !~ /^[ \t]*listen[ \t]+on[ \t]+(lo0?|localhost|127\.[0-9.]+|::1|socket)([ \t]|$)/) open[t] = 1 }
    END { for (t in all) if (!(t in open)) printf "%s ", t }' "$@" </dev/null
}
# smtpd_conf_stream FILE "ACTION ..." ["TAG ..."] -> the file with these lines commented out:
#   a match rule for mail from any sender to any domain ("match from any for any", also "from src 0.0.0.0/0" or ::/0):
#   that is an open relay (not with one of the TAGs of smtpd_login_tags);
#   the named actions (programs from no package) and every match rule that uses one of them.
smtpd_conf_stream() {
  awk -v bad=" $2 " -v tags=" ${3:-} " '
    function quiet(l) { print "# disabled by cp scripts: " l }
    /^[ \t]*#/ { print; next }
    /^[ \t]*action[ \t]/ { n = $2; gsub(/"/, "", n); if (index(bad, " " n " ")) { quiet($0); next } }
    /^[ \t]*match[ \t]/ {
      l = $0; gsub(/"/, "", l)
      if (match(l, /[ \t]action[ \t]+[^ \t]+/)) { a = substr(l, RSTART, RLENGTH); sub(/^[ \t]*action[ \t]+/, "", a); if (index(bad, " " a " ")) { quiet($0); next } }
      # "auth" (not "!auth" or "! auth") means the sender logged in: authenticated submission, not an open relay.
      la = l; gsub(/![ \t]*auth/, " notauth", la)
      au = (la ~ /[ \t]auth([ \t]|$)/ || la ~ /[ \t]auth[ \t]+</)
      if (match(l, /[^!][ \t]tag[ \t]+[^ \t]+/)) { t = substr(l, RSTART, RLENGTH); sub(/^.*[ \t]/, "", t); if (index(tags, " " t " ")) au = 1 }
      if (!au && l ~ /[ \t]from[ \t]+(any|src[ \t]+(0\.0\.0\.0\/0|::\/0))([ \t]|$)/ && l ~ /[ \t]for[ \t]+any([ \t]|$)/) { quiet($0); next }
    }
    { print }' "$1"
}
# smtpd_harden FILE RESTART-CMD ACTIVE-CMD: the edits above (SMTPD_HARDEN=no reports only), checked with smtpd -n,
# smtpd restarted when it ran, the files put back if either fails; the files it includes too. They lose write access for group and others.
smtpd_harden() {
  local f main=$1 restart=$2 active=$3 bad="" tags m
  local -a sf=() todo=()
  [[ -f $main ]] || return 0
  while IFS= read -r f; do sf+=("$f"); done < <(smtpd_files "$main")
  for f in "${sf[@]}"; do bad+="$(smtpd_mda_actions "$f" | tr '\n' ' ')"; done
  tags=$(smtpd_login_tags "${sf[@]}")
  for f in "${sf[@]}"; do cmp -s <(smtpd_conf_stream "$f" "$bad" "$tags") "$f" || todo+=("$f"); done
  if (( ${#todo[@]} == 0 )); then ok "smtpd: no open relay and no mail handed to a program from no package"
  else
    for f in "${todo[@]}"; do
      diff "$f" <(smtpd_conf_stream "$f" "$bad" "$tags") | sed -n 's/^> # disabled by cp scripts: /  /p' | while IFS= read -r l; do report "${f##*/}: $l"; done
    done
    if [[ ${SMTPD_HARDEN:-yes} != [Nn][Oo] ]]; then
      sm_apply() {
        local bak f was=0; bak=$(mktemp -d) || return 1
        eval "$active" >/dev/null 2>&1 && was=1   # a stopped smtpd is not started
        files_save "$bak" "${todo[@]}" || { rm -rf "$bak"; return 1; }
        for f in "${todo[@]}"; do edit_file_with "$f" smtpd_conf_stream "$f" "$bad" "$tags" || { files_back "$bak" "${todo[@]}"; rm -rf "$bak"; return 1; }; done
        if ! smtpd -n -f "$main" >/dev/null 2>&1; then echo "smtpd -n rejects the edited file; restoring"; files_back "$bak" "${todo[@]}"; rm -rf "$bak"; return 1; fi
        if (( was )); then
          eval "$restart" >/dev/null 2>&1; sleep 1
          if ! eval "$active" >/dev/null 2>&1; then echo "smtpd did not start; restoring"; files_back "$bak" "${todo[@]}"; eval "$restart" >/dev/null 2>&1; rm -rf "$bak"; return 1; fi
        fi
        rm -rf "$bak"
      }
      fix "smtpd.conf: open relay and program deliveries commented out (smtpd -n checked, restart, rollback on failure)" sm_apply
    fi
  fi
  for f in "${sf[@]}"; do
    m=$(stat -Lc %a "$f" 2>/dev/null || stat -Lf %Lp "$f" 2>/dev/null)
    [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#022 )) && fix "chmod go-w $f (smtpd.conf was mode $m)" chmod go-w "$f"
  done
  return 0
}

# Dovecot hardening, shared by Linux (/etc/dovecot) and FreeBSD (/usr/local/etc/dovecot).
# dovecot_harden DIR RESTART-CMD ACTIVE-CMD. With doveconf -h as the judge:
#   no password over an unencrypted connection (disable_plaintext_auth = yes; 2.4: auth_allow_cleartext = no),
#   ssl = required, no passwords in the logs (auth_verbose_passwords / auth_debug_passwords = no), no network of
#   strangers trusted to skip those rules (login_trusted_networks; a single host or network is reported), no anonymous mechanism, first_valid_uid at least 1000 (system
#   accounts cannot read mail), and protocols as the README says (DOVECOT_PROTOCOLS, e.g. "imap"; "" leaves it).
# A setting is changed where it is set (every file under DIR), else added to conf.d/99-cp-hardening.conf (or the
# main file when there is no conf.d); doveconf must show the new values and the service must restart, or DIR is
# restored. Also: !include / !include_try lines that read a hidden file or one outside DIR are commented out, and
# the TLS private key (ssl_key = <file) is made root's, mode 600 (640 when a service's group such as ssl-cert has it:
# other servers read it through that).
dovecot_harden() {
  local dir=$1 restart=$2 active=$3 dv_ver dv_plain dv_plain_want kv k want cur todo=() f inc
  dv_ver=$(dovecot --version 2>/dev/null | cut -d. -f1-2)
  dv_plain=disable_plaintext_auth; dv_plain_want=yes
  [[ $dv_ver == 2.4* || $dv_ver == 3* ]] && { dv_plain=auth_allow_cleartext; dv_plain_want=no; }
  local mech; mech=$(doveconf -h auth_mechanisms 2>/dev/null)
  local mech_want; mech_want=$(tr ' ' '\n' <<<"$mech" | grep -viE '^(anonymous)?$' | paste -sd' ' -); [[ -n $mech_want ]] || mech_want=plain
  local uid; uid=$(doveconf -h first_valid_uid 2>/dev/null)
  local list=("$dv_plain=$dv_plain_want" "ssl=required" "auth_verbose_passwords=no" "auth_debug_passwords=no")
  # A network so wide that strangers are in it leaves login_trusted_networks; a host or network the README may know as
  # its webmail server stays and is reported.
  local tn tk; tn=$(doveconf -h login_trusted_networks 2>/dev/null)
  tk=$(tr ', ' '\n\n' <<<"$tn" | awk '$0 != "" { n = $0; sub(/^.*\//, "", n); if ($0 ~ /\// && n + 0 < ($0 ~ /:/ ? 16 : 8)) next; print }' | paste -sd' ' -)
  if [[ $(tr -s ', ' '  ' <<<"$tn" | sed 's/ $//') != "$tk" ]]; then list+=("login_trusted_networks=$tk"); fi
  [[ -n $tk ]] && report "dovecot login_trusted_networks = $tk stays: those hosts may log in without TLS - take out what the README does not name (a webmail server)"
  [[ " ${mech,,} " == *" anonymous "* ]] && list+=("auth_mechanisms=$mech_want")
  # Mail stored under a system account (mail_uid, or a static userdb's uid=, e.g. vmail) needs first_valid_uid at or
  # below that UID: then it is raised only up to it, and left (with a report) when it is already there.
  local mu low=1000 u; mu=$(doveconf -h mail_uid 2>/dev/null)
  # A passwd-file userdb has the UID in its third field, or as userdb_uid=; an SQL or LDAP one cannot be read here.
  local ud ufiles=() unknown=0; ud=$(doveconf -n 2>/dev/null | awk '/^(userdb|passdb)([ \t]|$)/ { b = 1; d = a = ""; next } b && /^\}/ { print d, a; b = 0; next }
    b { k = $1; v = $0; sub(/^[^=]*=[ \t]*/, "", v); if (k == "driver") d = v; if (k == "args" || k == "passwd_file_path") a = v }')
  while read -r u f; do case $u in passwd-file) f=${f##* }; [[ -f $f ]] && ufiles+=("$f") ;; sql|ldap|dict|lua) unknown=1 ;; esac; done <<<"$ud"
  (( ${#ufiles[@]} )) && mu+=" $(awk -F: '!/^#/ { if ($3 != "") print $3; if (match($0, /userdb_uid=[A-Za-z0-9_.-]+/)) print substr($0, RSTART + 11, RLENGTH - 11) }' "${ufiles[@]}" | sort -u | tr '\n' ' ')"
  for u in $mu $(grep -rhE '^[^#]*(^|[[:space:]])uid=[A-Za-z0-9_.-]+' "$dir" 2>/dev/null | sed -E 's/#.*//' | grep -oE '(^|[[:space:]])uid=[A-Za-z0-9_.-]+' | sed -E 's/.*uid=//'); do
    [[ $u =~ ^[0-9]+$ ]] || u=$(id -u "$u" 2>/dev/null); [[ $u =~ ^[0-9]+$ ]] && (( u > 0 && u < low )) && low=$u
  done
  if [[ $uid =~ ^[0-9]+$ ]] && (( uid < low && unknown )); then
    report "dovecot first_valid_uid = $uid left: the accounts come from a database, and their UIDs are not known here"
  elif [[ $uid =~ ^[0-9]+$ ]] && (( uid < low )); then list+=("first_valid_uid=$low")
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
  # A key inside a block (inet_listener imaps { ssl = yes }) has its own values: only the lines outside blocks are
  # changed, and a weak one in a protocol, local or remote block is reported.
  local DV_AWK='function depth(l, n) { sub(/#.*/, "", l); n = gsub(/\{/, "", l); n -= gsub(/\}/, "", l); return n }'
  while IFS= read -r f; do
    awk "$DV_AWK"' { l = $0; sub(/#.*/, "", l) } !d && l ~ /^[ \t]*(protocol|local|local_name|remote)[ \t].*\{/ { b = $0; sub(/[ \t]*\{.*/, "", b) } !d && l ~ /^[ \t]*[a-z_]+.*\{/ && l !~ /^[ \t]*(protocol|local|local_name|remote)[ \t]/ { b = "" }
      d && b != "" && l ~ /^[ \t]*(ssl[ \t]*=[ \t]*no|disable_plaintext_auth[ \t]*=[ \t]*no|auth_allow_cleartext[ \t]*=[ \t]*yes)[ \t]*$/ { gsub(/^[ \t]+/, "", l); print b ": " l } { d += depth($0) }' "$f" |
      while IFS= read -r inc; do report "dovecot: $f allows passwords without TLS in the block $inc - change it unless the README names those clients"; done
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
      local bak kv k v f hit extra was=0; bak=$(mktemp -d) || return 1
      eval "$active" >/dev/null 2>&1 && was=1   # a stopped Dovecot is not started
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
          awk -v k="$k" -v v="$v" "$DV_AWK"' !d && $0 ~ "^[ \t]*" k "[ \t]*=" { i = $0; sub(/[^ \t].*$/, "", i); print i k " = " v; next } { d += depth($0); print }' "$f" >"$bak/kv" && put_back "$bak/kv" "$f"
          hit=1
        done < <(grep -rlE "^[[:space:]]*${k}[[:space:]]*=" "$dir" 2>/dev/null | while IFS= read -r f; do
          awk -v k="$k" "$DV_AWK"' !d && $0 ~ "^[ \t]*" k "[ \t]*=" { hit = 1 } { d += depth($0) } END { exit !hit }' "$f" && echo "$f"; done)
        (( hit )) || { [[ -f $extra ]] || echo "# cp-linux-hardening: settings the README asks for" >"$extra"; nl_end "$extra"; echo "$k = $v" >>"$extra"; }
      done
      for kv in "${todo[@]}"; do
        k=${kv%%=*}; v=${kv#*=}; cur=$(doveconf -h "$k" 2>/dev/null)
        [[ $cur == "$v" || ( $k == ssl && $cur == required ) ]] || { echo "doveconf shows $k = $cur, not $v; restoring"; dv_back; rm -rf "$bak"; return 1; }
      done
      doveconf -n >/dev/null 2>&1 || { echo "doveconf -n rejects the edited settings; restoring"; dv_back; rm -rf "$bak"; return 1; }
      (( was )) || { rm -rf "$bak"; return 0; }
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
    # A key with a service's group (ssl-cert, Debian-exim, postfix ...) stays readable by that group: another server
    # reads the same key through it, and would lose TLS at its next start. Only write for the group and all access for
    # others go. With root's group or one people are in, it becomes root's 600 (Dovecot reads it as root).
    local gid; gid=$(getent group "$g" 2>/dev/null | cut -d: -f3)
    if [[ $g != root && $g != wheel && $g != users && $g != staff && $g != nogroup && $g != adm && $g != sudo && $g != admin && $g != operator && ${gid:-0} -lt 1000 ]]; then
      dv_key_mode() { chown root "$1" && chmod g-wx,o-rwx "$1"; }
      [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#037 )) && fix "chmod g-wx,o-rwx $key, owner root (Dovecot's TLS private key was mode $m; group $g keeps read)" dv_key_mode "$key"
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
# prosody_active FILE...: the settings without comments.
prosody_active() {
  awk '{ l = $0 } blk { if (!match(l, /\]\]/)) next; l = substr(l, RSTART + 2); blk = 0 }
    { if (match(l, /--\[\[/)) { if (l !~ /\]\]/) blk = 1; l = substr(l, 1, RSTART - 1) } else if (match(l, /(^|[^"-])--/)) l = substr(l, 1, RSTART); print l }' "$@" | sed -E "s/'([^'\"]*)'/\"\1\"/g"   # Lua takes both quotes
}
# prosody_cert FILE...: is there any certificate for Prosody? The first file is prosody.cfg.lua, certs/ lies beside it.
prosody_cert() {
  local d=${1%/*} k; [[ -n $(ls "$d"/certs/*.crt "$d"/certs/*.pem "$d"/certs/*/fullchain.pem 2>/dev/null) ]] && return 0
  while IFS= read -r k; do [[ $k == /* ]] || k=$d/$k; [[ -f $k ]] && return 0; [[ -d $k && -n $(find -L "$k" -name '*.crt' -o -name '*.pem' 2>/dev/null | head -1) ]] && return 0
  done < <(prosody_active "$@" | grep -oE '(^|[^A-Za-z_])certificates?[[:space:]]*=[[:space:]]*"[^"]+"' | sed -E 's/.*"([^"]+)".*/\1/'); return 1
}
# prosody_stream FILE main|"" [no]: no sign-up from a client (PROSODY_REGISTRATION), encrypted links, no plain-text passwords;
# in the main file missing ones are added. "no": there is no certificate, so encryption is not required (nobody could log in).
prosody_stream() {
  local f=$1 main=${2:-} reg=false
  [[ ${PROSODY_REGISTRATION:-no} == [Yy][Ee][Ss] ]] && reg=true
  awk -v main="$main" -v reg="$reg" -v cert="${3:-yes}" '
    function want(k) { return k == "allow_registration" ? reg : (k == "allow_unencrypted_plain_auth" ? "false" : "true") }
    BEGIN { n = split("allow_registration c2s_require_encryption s2s_require_encryption allow_unencrypted_plain_auth", K, " ")
      if (cert == "no") { K[1] = K[4]; K[2] = "allow_registration"; n = 2 } }
    { line[NR] = $0 }
    END {
      for (i = 1; i <= NR; i++) {
        l = line[i]
        if (l !~ /^[ \t]*--/) for (j = 1; j <= n; j++) {
          k = K[j]
          if (match(l, "^[ \t]*" k "[ \t]*=[ \t]*")) {
            seen[k] = 1
            v = substr(l, RLENGTH + 1); sem = v; sub(/[ \t]*(--.*)?$/, "", sem); sem = (sem ~ /;$/) ? ";" : ""; sub(/[ \t]*;?[ \t]*(--.*)?$/, "", v)
            # the note on a line of its own: a reader that takes the rest of the line as the value sees the value alone
            if (v != want(k)) { ind = l; sub(/[^ \t].*$/, "", ind); l = ind "-- cp scripts: was " v "\n" ind k " = " want(k) sem }
          }
        }
        if (l !~ /^[ \t]*(--|$)/ && l ~ /=/) { if (l ~ /;[ \t]*(--.*)?$/) semi++; else bare++ }
        out[i] = l
        if (first == 0 && l ~ /^[ \t]*(VirtualHost|Component)[ \t]/) first = i
      }
      if (main == "main") {
        add = ""
        for (j = 1; j <= n; j++) if (!(K[j] in seen)) add = add K[j] " = " want(K[j]) (bare > semi ? "" : ";") "\n"
        if (add != "") add = "-- cp scripts: added\n" add
      }
      for (i = 1; i <= NR; i++) {
        if (i == first && add != "") { printf "%s", add; add = "" }
        print out[i]
      }
      if (add != "") printf "%s", add
    }' "$f"
}
# prosody_anon FILE: the active lines that let guests in without an account (authentication = "anonymous"), as
# "LINE<tab>HOST": HOST is the name of the VirtualHost or Component line above it, empty in the global part.
prosody_anon() {
  awk '{ l = $0 } blk { if (l !~ /\]\]/) next; sub(/^.*\]\]/, "", l); blk = 0 }
    l ~ /^[ \t]*--\[\[/ && l !~ /\]\]/ { blk = 1; next }
    l ~ /^[ \t]*(VirtualHost|Component)[ \t(]/ { h = l; sub(/^[ \t]*(VirtualHost|Component)[ \t(]*["\047]/, "", h); sub(/["\047].*$/, "", h); next }
    l ~ /^[ \t]*authentication[ \t]*=[ \t]*["\047]anonymous["\047]/ { print NR "\t" h }' "$1"
}
# prosody_anon_stream FILE "LINE ...": those lines commented out, the note on a line of its own above each. A host
# without its own authentication line falls back to the global one (internal_hashed when there is none).
prosody_anon_stream() {
  awk -v cut=" $2 " 'index(cut, " " NR " ") && /^[ \t]*authentication[ \t]*=/ { ind = $0; sub(/[^ \t].*$/, "", ind)
      print ind "-- cp scripts: guests without an account are off here (the README does not name this host or anonymous login)"
      t = $0; sub(/^[ \t]+/, "", t); print ind "-- " t; next }
    { print }' "$1"
}
# snapserver.conf (Snapcast), to stdout. $1 the file.
#  - [tcp] (the JSON-RPC control port, 1705) answers only this machine: bind_to_address 127.0.0.1 (SNAPSERVER_CONTROL_ANY
#    "yes" keeps it open when the README says other machines control it). Without the line it answers every address, so
#    it is added;
#  - [http] doc_root "/" or a system folder serves files other than a web player: the package's own web folder;
#  - [stream] a process:// source runs a program, and a tcp:// source in server mode takes sound from any machine that
#    connects: those lines are commented out (pipe, file, a tcp:// source on this machine and the other sources stay).
# From version 0.32 on the control port's section is [tcp-control]: $2 "yes", or the file has that section.
snapserver_conf_stream() {
  local web=/usr/share/snapserver/snapweb ctl=tcp; [[ ! -d $web && -d /usr/share/snapserver ]] && web=/usr/share/snapserver
  [[ -n ${CP_BSD_LIB_LOADED:-} ]] && web=/usr/local/share/snapserver/snapweb
  { [[ ${2:-} == yes ]] || grep -qE '^[[:space:]]*\[tcp-control\]' "$1"; } && ctl=tcp-control
  # the control port (port in that section, 1705) stays open when the config opens it (listen_stays)
  local any=${SNAPSERVER_CONTROL_ANY:-no} cp
  if [[ ${any,,} != yes ]]; then
    cp=$(awk -v c="$ctl" '/^[ \t]*\[/ { s = $0; gsub(/[ \t\[\]]/, "", s); s = tolower(s); next } s == c && /^[ \t]*port[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]/, "", v) } END { print v }' "$1")
    STDERR=1 listen_stays "Snapcast control" "${cp:-1705}" bind_to_address "$1" && any=yes
  fi
  awk -v ctlany="$any" -v web="$web" -v ctl="$ctl" '
    function tcp_end() { if (sec == ctl && !bound && !tcpoff && tolower(ctlany) != "yes") print "bind_to_address = 127.0.0.1"; bound = tcpoff = 0 }
    /^[ \t]*\[/ { tcp_end(); sec = tolower($0); gsub(/[ \t\[\]]/, "", sec); if (sec == ctl) hadtcp = 1; print; next }
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    sec == ctl && k == "bind_to_address" { bound = 1 }
    sec == ctl && k == "enabled" && tolower(v) ~ /^(false|0|no)$/ { tcpoff = 1 }
    sec == ctl && k == "bind_to_address" && tolower(ctlany) != "yes" && v !~ /^(127\.0\.0\.1|::1|localhost)$/ { print "bind_to_address = 127.0.0.1"; next }
    sec == "http" && k == "doc_root" && v ~ /^\/((etc|root|home|boot|proc|sys|dev|bin|sbin|lib(64)?|usr\/(s?bin|lib|local\/etc)|var\/(log|lib|backups|mail|spool))(\/.*)?|usr\/?|var\/?)?$/ { print "doc_root = " web; next }
    sec == "stream" && (k == "source" || k == "stream") && (v ~ /^process:\/\// || (v ~ /^tcp:\/\// && v !~ /mode=client/ && v !~ /^tcp:\/\/(127\.[0-9.]+|localhost|\[?::1\]?)([:\/?]|$)/)) {
      print "# disabled by cp scripts (runs a program or takes sound from any machine): " $0; next }
    { print }
    END { tcp_end(); if (!hadtcp && tolower(ctlany) != "yes") print "[" ctl "]\nbind_to_address = 127.0.0.1" }' "$1"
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
# ExternalFileAccess Full -> None (no outside libraries or files), Redirection on -> false (Firebird takes the first line
# of a key, in any case of its name: later ones are commented out); DatabaseAccess (default
# Full: any file on the disk can be opened as a database) -> "Restrict $2" when $2 is given.
firebird_conf_stream() {
  awk -v dirs="$2" '
    BEGIN { n = split("AuthServer WireCrypt UdfAccess ExternalFileAccess Redirection DatabaseAccess", K, " "); for (i = 1; i <= n; i++) N[tolower(K[i])] = K[i] }
    /^[ \t]*#/ || !/=/ { print; next }
    { k = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); l = tolower(k); if (!(l in N)) { print; next } }
    seen[l]++ { print "# disabled by cp scripts (only the first line counts): " $0; next }
    { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); o = v; sub(/[ \t]*#.*$/, "", v); if (v ~ /^".*"$/) v = substr(v, 2, length(v) - 2); w = tolower(v); k = N[l]; new = v }
    k == "AuthServer" && v ~ /Legacy_Auth/ { n = split(v, a, /[ \t,;]+/); new = ""
      for (i = 1; i <= n; i++) if (a[i] != "Legacy_Auth" && a[i] != "") new = new (new == "" ? "" : ", ") a[i]
      if (new == "") new = "Srp" }
    k == "WireCrypt" && w == "disabled" { new = "Enabled" }
    (k == "UdfAccess" || k == "ExternalFileAccess") && w == "full" { new = "None" }
    k == "Redirection" && w ~ /^(1|true|yes|on|y)$/ { new = "false" }
    k == "DatabaseAccess" { da = 1; if (dirs != "" && w !~ /^(none|restrict)/) new = "Restrict " dirs }
    new != o || k != N[l] { print k " = " new; next }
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
# folders holding *.fdb files anywhere on this machine's own disks (a shop's database in /data). FIREBIRD_DB_DIRS (";"-separated) replaces them.
firebird_isdb() { [[ $(head -c 20 "$1" 2>/dev/null | od -An -v -tx1 | tr -d ' \n') =~ ^01.{34}[01].80$ ]]; }   # a header page: type 1, and Firebird's mark at the version
# firebird_db_files: every database on this machine's own disks, without Firebird's user list, help and example. A database
# can have any name: those the server made belong to its account, and are told by their first bytes.
firebird_db_files() {
  local own=() d f; id firebird >/dev/null 2>&1 && own=(-o -user firebird)
  { echo /; findmnt -rn -o TARGET -t ext4,ext3,ext2,xfs,btrfs,f2fs,jfs,zfs,ufs 2>/dev/null; mount -p 2>/dev/null | awk '$3 == "ufs" || $3 == "zfs" { print $2 }'; } | sort -u | while IFS= read -r d; do
    find "$d" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path "${CP_STATE_DIR:-/root}/cp-backup" -o -path '/usr/local/share/*' -o -path /usr/share/doc \) -prune -o \
      \( -iname '*.fdb' -o -iname '*.gdb' "${own[@]}" \) -type f -print 2>/dev/null
  done | grep -vE '/(security[0-9]+|help)\.fdb[^/]*$' | sort -u | while IFS= read -r f; do
    [[ ${f,,} == *.fdb ]] || firebird_isdb "$f" && echo "$f"; done
}
# firebird_db_dirs DATABASES.CONF: the folders DatabaseAccess may open, joined with ";". FIREBIRD_DB_DIRS replaces them.
firebird_db_dirs() {
  [[ -n ${FIREBIRD_DB_DIRS:-} ]] && { echo "$FIREBIRD_DB_DIRS"; return; }
  { [[ -z ${CP_BSD_LIB_LOADED:-} && -d /var/lib/firebird/3.0/data ]] && echo /var/lib/firebird/3.0/data/
    { firebird_db_files; [[ -f $1 ]] && awk -F= '/^[ \t]*#/ || !/=/ { next } { v = $2; gsub(/^[ \t]+|[ \t\r]+$/, "", v); if (v ~ /^\// && v !~ /\$\(/) print v }' "$1"; }
  } | sed 's,/[^/]*$,,' | awk 'NF && !seen[$0]++' | paste -sd';' - | grep . || { [[ -z ${CP_BSD_LIB_LOADED:-} ]] || echo /var/db/firebird; }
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
#   only reported (fail2ban_harden), but one that spares every address goes: nobody would ever be blocked; (kind ignoreip)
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
  # the list goes through the environment: FreeBSD's awk stops at a line end inside a -v value
  F2B_BADC=$'\n'"${5:-}"$'\n' awk -v ign="$2" -v dest="$3" -v sshjail="$4" -v lib="$([[ -n ${CP_BSD_LIB_LOADED:-} ]] && echo /var/db || echo /var/lib)" -v kinds=" ${7:-ignoreip limits command destemail dbfile sshd} " -v sshj=" DEFAULT ${8:-sshd} " "$F2B_AWK"'
    # every(LIST): does it hold an entry that means every address (0.0.0.0/0, or half of them)? REST: the others
    function every(l,   n, a, i, o, hit) { n = split(l, a, /[ \t,]+/); for (i = 1; i <= n; i++) { if (a[i] ~ /^[0-9.]+\/[0-7]$|^[0-9.]+\/(0|128|192|224|240|248|252|254)\.0\.0\.0$|^[0-9a-fA-F:]+\/[0-3]$/) hit = 1; else if (a[i] != "") o = o (o == "" ? "" : " ") a[i] }
      REST = o == "" ? "127.0.0.1/8 ::1" : o; return hit }
    BEGIN { if (every(ign)) ign = REST }
    function on(x) { return index(kinds, " " x " ") && (x != "limits" || index(sshj, " " sec " ")) }
    function flush(  i, new, off, t) {
      if (k != "") { v = trim(v); new = ""; off = 0; t = secs(v)
        if (sec == "DEFAULT" || sec == "sshd" || k == "ignorecommand" || !((sec "\t" k) in st) || st[sec "\t" k] != v) {
          if (k == "ignoreip" && ign != "" && v != ign && on("ignoreip")) new = "ignoreip = " ign
          else if (k == "ignoreip" && ign == "" && every(v) && on("ignoreip")) new = "ignoreip = " REST
          else if ((k == "bantime" || k == "findtime") && t >= 0 && t < 600 && on("limits")) new = k " = 600"
          else if (k == "maxretry" && v ~ /^[0-9]+$/ && v + 0 > 5 && on("limits")) new = "maxretry = 5"
          else if (k == "ignorecommand" && index(ENVIRON["F2B_BADC"], "\n" sec "\n") && on("command")) off = 1
          else if (k == "destemail" && dest != "" && v != dest && on("destemail")) new = "destemail = " dest
          else if (k == "dbfile" && tolower(v) ~ /^(:memory:|none)$/ && on("dbfile")) new = "dbfile = " lib "/fail2ban/fail2ban.sqlite3"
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
# mpd_conf_stream FILE: mpd.conf with follow_outside_symlinks and zeroconf_enabled "no", max_connections at most
# MPD_MAX_CONNECTIONS (default 100, MPD's own), user "mpd" instead of root when the account exists, and, when a password
# line gives clients their rights, default_permissions "read" for clients without the password (MPD_DEFAULT_PERMISSIONS).
# Only top-level lines are changed (not those inside audio_output { } blocks); missing ones are added at the end.
# $2 the account in place of mpd (empty: root stays), $3 "1": a file that names none gets it.
mpd_conf_stream() {
  local mu=""; if (( $# > 1 )); then mu=$2; elif id mpd >/dev/null 2>&1; then mu=mpd; fi
  awk -v mu="$mu" -v addu="${3:-0}" -v maxc="${MPD_MAX_CONNECTIONS:-100}" -v perm="${MPD_DEFAULT_PERMISSIONS:-read}" '
    function key(l) { sub(/^[ \t]+/, "", l); sub(/[ \t].*/, "", l); return l }
    function val(l) { if (match(l, /"[^"]*"/)) return substr(l, RSTART + 1, RLENGTH - 2); return "" }
    { lines[++n] = $0 }
    /^[^#"]*\{[ \t]*(#.*)?$/ { depth++ } /^[ \t]*\}/ { depth-- }
    depth == 0 && $0 !~ /^[ \t]*#/ && key($0) == "password" { haspw = 1 }
    END {
      depth = 0
      for (i = 1; i <= n; i++) {
        l = lines[i]
        if (l ~ /^[^#"]*\{[ \t]*(#.*)?$/) { depth++; print l; continue }
        if (l ~ /^[ \t]*\}/) { depth--; print l; continue }
        if (depth > 0 || l ~ /^[ \t]*#/) { print l; continue }
        k = key(l); v = val(l)
        if (k == "follow_outside_symlinks" || k == "zeroconf_enabled") { seen[k] = 1; if (v != "no") l = k " \"no\"" }
        else if (k == "max_connections") { seen[k] = 1; if (v !~ /^[0-9]+$/ || v + 0 > maxc + 0) l = k " \"" maxc "\"" }
        else if (k == "user") { seen[k] = 1; if (mu != "" && v == "root") l = "user \"" mu "\"" }
        else if (k == "default_permissions" && haspw) { seen[k] = 1; if (v != perm) l = k " \"" perm "\"" }
        print l
      }
      if (addu == 1 && mu != "" && !seen["user"]) print "user \"" mu "\""
      if (!seen["follow_outside_symlinks"]) print "follow_outside_symlinks \"no\""
      if (!seen["zeroconf_enabled"]) print "zeroconf_enabled \"no\""
      if (haspw && !seen["default_permissions"]) print "default_permissions \"" perm "\""
    }' "$1"
}

# nrpe_cfg_stream FILE MAIN(1) [LAN]: allowed_hosts loses every-address entries (any /0); with none left it gets this
# machine, and with LAN "yes" (nrpe is required, but NRPE_ALLOWED_HOSTS is empty) the private networks too: an empty
# list stops nrpe from starting.
# Not only 0.0.0.0/0: 0.0.0.0/1 and 128.0.0.0/1 together are every address too. NRPE skips a line with blanks around the
# "=", and does not start as root or without nrpe_user: such lines are written as it reads them. $4: "command[x]" of commands
# to take out, one a line.
nrpe_cfg_stream() {
  NRPE_BAD=$'\n'"${4:-}"$'\n' awk -v lan="${3:-no}" -v main="${2:-0}" -v keep=" ${NRPE_ALLOWED_HOSTS[*]} " -v args="${NRPE_ARGS:-no}" '
    function add(l,   n, h, i) { n = split(l, h, " "); for (i = 1; i <= n; i++) if (!index("," out ",", "," h[i] ",")) out = out (out == "" ? "" : ",") h[i] }
    /^[ \t]*#/ || !/=/ { print; next }
    { key = $0; sub(/^[ \t]+/, "", key); sub(/[ \t]*=.*/, "", key); v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); blank = ($0 !~ /^[^= \t]+=([^ \t]|$)/) }
    key == "dont_blame_nrpe" || key == "allow_bash_command_substitution" || key == "allow_weak_random_seed" || key == "debug" || key == "disable_syslog" {
      if (v !~ /^0+$/ || blank) $0 = key "=0"; print; next }
    key == "ssl_version" { seen = 1
      if (v !~ /^TLSv1\.[23]\+?$/) $0 = "ssl_version=TLSv1.2+"; else if (blank) $0 = "ssl_version=" v; print; next }
    key == "allowed_hosts" { n = split(v, h, /[ \t]*,[ \t]*/); out = ""; cut = 0
      for (i = 1; i <= n; i++) {
        if (h[i] == "" || h[i] ~ /^(0\.0\.0\.0|::0?|\*)$|\/0+$|^[0-9.]+\/0*[1-7]$|^[0-9a-fA-F:]*:[0-9a-fA-F:]*\/0*[1-3]$/) { if (h[i] != "") cut = 1; continue }
        if (keep != "  " && index(keep, " " h[i] " ") == 0 && h[i] !~ /^(127\.0\.0\.1|::1|localhost)$/) continue
        out = out (out == "" ? "" : ",") h[i] }
      if (out == "") out = "127.0.0.1,::1"
      if (keep != "  ") add(keep); else if (cut && lan == "yes") add("10.0.0.0/8 172.16.0.0/12 192.168.0.0/16")
      print "allowed_hosts=" out; next }
    key ~ /^nrpe_(user|group)$/ { if (v ~ /^(root|wheel|0)$/) $0 = key "=nagios"; else if (blank) $0 = key "=" v; print; next }
    key ~ /^command\[/ && args != "yes" && $0 ~ /\$ARG[0-9]+\$/ { print "# disabled by cp scripts: " $0; next }
    key ~ /^command\[/ && index(ENVIRON["NRPE_BAD"], "\n" key "\n") { print "# disabled by cp scripts (looks like a backdoor): " $0; next }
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
    cur=$(awk -v s="$s" -v k="$k" '/^[ \t]*\[/ {c=$0; sub(/\][ \t]*#.*$/,"]",c); gsub(/^[ \t]*\[|\][ \t]*$/,"",c)} c==s {kk=$0; sub(/[ \t]*=.*/,"",kk); gsub(/^[ \t]+/,"",kk); if (kk==k && $0 !~ /^[ \t]*#/) {vv=$0; sub(/^[^=]*=[ \t]*/,"",vv); sub(/[ \t]*#.*$/,"",vv); print vv}}' "$f" | tail -1)
    [[ ${cur,,} == "$v" ]] || want+=("$kv")
  done
  if (( ${#want[@]} )); then ini_set_stream "$f" "${want[@]}"; else cat "$f"; fi
}

# A Gitea custom template line that loads a script, style or frame from another server (every page would run it), to
# stdout with such lines removed. $1 the template.
# One that held nothing else keeps a template comment: an empty file would count as a failed edit.
gitea_template_stream() {
  local t re='<(script|link|iframe)[^>]*(src|href)=["'"'"']?(https?:)?//'
  grep -qiE "$re" "$1" || { cat "$1"; return 0; }
  t=$(grep -viE "$re" "$1")
  if [[ -z ${t//[[:space:]]/} ]]; then echo '{{/* an outside script was here, removed by cp scripts */}}'; else printf '%s\n' "$t"; fi
}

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
# recursor_yml FOLDER: the Recursor's settings file when it is a YAML one (version 5: recursor.yml, or a recursor.conf that
# holds YAML), else nothing and 1. A version 4 on Linux does not read a recursor.yml that lies there.
recursor_yml() {
  [[ -z ${CP_BSD_LIB_LOADED:-} ]] && pdns_recursor --version 2>&1 </dev/null | grep -E 'Recursor [1-4][.]' >/dev/null && return 1
  if [[ -f $1/recursor.yml ]]; then echo "$1/recursor.yml"
  elif [[ -f $1/recursor.conf ]] && grep -E '^[a-z]+:[[:space:]]*([{#].*)?$' "$1/recursor.conf" >/dev/null; then echo "$1/recursor.conf"
  else return 1; fi
}

# A PowerDNS Recursor settings file (recursor.conf or a file in its include-dir), to stdout. $1 the file.
#  - allow-from with 0.0.0.0/0 or ::/0, or empty (answers the whole internet) becomes PDNS_ALLOW_FROM (default the Recursor's own
#    private-network list, and the line's other networks stay);
#  - dnssec=off becomes process; quiet=no becomes yes (no log of every name looked up); a version-string with a number
#    becomes "anonymous";
#  - webserver=yes becomes no unless PDNS_WEBSERVER="yes"; webserver-address not on this machine becomes 127.0.0.1,
#    webserver-allow-from with 0.0.0.0/0 or ::/0 becomes "127.0.0.1, ::1";
#  - a forward-zones / forward-zones-recurse entry that sends a zone to a public address (a name server not on the
#    local networks) is dropped unless its zone is in PDNS_FORWARD_KEEP; entries to private addresses stay;
#  - the README's limits (PDNS_MAX_TCP_CLIENTS, PDNS_MAX_CACHE_TTL, PDNS_MAX_NEGATIVE_TTL, PDNS_UDP_TRUNCATION,
#    PDNS_SPOOF_NEARMISS): a higher value, 0 or no number becomes it; PDNS_DNSSEC (validate or log-fail) replaces a weaker
#    dnssec. With $2 "main" (recursor.conf itself) a missing one is added at the end; the include-dir files are only corrected.
pdns_recursor_stream() {
  # the web server's port (webserver-port, 8082) open in the config: the web server stays on, on its address (listen_stays)
  local wk=no wp; wp=$(awk -F= '/^[ \t]*webserver-port[ \t]*=/ { v = $2; gsub(/[ \t]/, "", v) } END { print v }' "$1")
  grep -qE '^[[:space:]]*webserver(-address)?[[:space:]]*=' "$1" && STDERR=1 listen_stays "PowerDNS Recursor web server" "${wp:-8082}" "webserver-address|webserver" "$1" && wk=yes
  PR_WK=$wk PR_LIM="max-tcp-clients=${PDNS_MAX_TCP_CLIENTS:-} max-cache-ttl=${PDNS_MAX_CACHE_TTL:-} max-negative-ttl=${PDNS_MAX_NEGATIVE_TTL:-} udp-truncation-threshold=${PDNS_UDP_TRUNCATION:-} spoof-nearmiss-max=${PDNS_SPOOF_NEARMISS:-}" \
  PR_SEC=${PDNS_DNSSEC:-} PR_MAIN=${2:-} awk -v allow="${PDNS_ALLOW_FROM:-127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 192.168.0.0/16, 172.16.0.0/12, ::1/128, fc00::/7, fe80::/10}" \
      -v own="${PDNS_ALLOW_FROM:-}" -v web="${PDNS_WEBSERVER:-no}" -v more="$(sed -E '/^[[:space:]]*#/d; s/(0\.0\.0\.0|::0?)\/0//g' "$1" | grep -cE '^[[:space:]]*(allow-from-file[[:space:]]*=[[:space:]]*[^[:space:]]|\+?allow-from[[:space:]]*\+=.*[0-9])')" -v keep=" ${PDNS_FORWARD_KEEP[*]} " '
    function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
    BEGIN { n = split(ENVIRON["PR_LIM"], L, " "); for (i = 1; i <= n; i++) { k = L[i]; v = k; sub(/=.*/, "", k); sub(/^[^=]*=/, "", v); if (v ~ /^[1-9][0-9]*$/) lim[k] = v + 0 }
            sec = tolower(ENVIRON["PR_SEC"]); if (sec != "validate" && sec != "log-fail") sec = ""
            all = own ~ /(^|[ ,])(0(\.0)*|::0?)\/0([ ,]|$)/ }   # a README that lets everyone ask: the lists stay
    function private(t) { t = trim(t); sub(/^\[/, "", t); sub(/\](:[0-9]+)?$/, "", t); if (t !~ /:.*:/) sub(/:[0-9]+$/, "", t)
      return t ~ /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/ || t ~ /^(::1$|[fF][cdCD]|[fF][eE]80:)/ || t == "localhost" }
    /^[ \t]*(#|$)/ { print; next }
    # "allow-from+=" adds to the list; an empty allow-from answers everyone (not with allow-from-file, or entries added later)
    { k = $0; sub(/^[ \t]*/, "", k); sub(/[ \t]*=.*/, "", k); v = $0; sub(/^[^=]*=/, "", v); sub(/[ \t]+#.*/, "", v); v = trim(v); kk = k; sub(/^\+/, "", kk); sub(/[ \t]*\+$/, "", kk) }
    kk == "allow-from" && all { print; next }
    kk == "allow-from" && v == "" && !more { print "# changed by cp scripts (an empty list answers every address): " $0; print "allow-from=" allow; next }
    kk == "allow-from" && k ~ /\+/ && v ~ /(^|[ ,])((0\.0\.0\.0|::0?)\/0)([ ,]|$)/ {
      print "# changed by cp scripts (answered every address): " $0; n = split(v, e, /[ \t]*,[ \t]*/); out = ""
      for (i = 1; i <= n; i++) if (e[i] != "" && e[i] !~ /^(0\.0\.0\.0|::0?)\/0$/) out = out (out == "" ? "" : ", ") e[i]
      if (out != "") print "allow-from+=" out; next }
    kk == "allow-from" && v ~ /(^|[ ,])(0\.0\.0\.0\/0|::\/0)([ ,]|$)/ {
      print "# changed by cp scripts (answered every address): " $0; out = allow; n = split(own != "" ? "" : v, e, /[ \t]*,[ \t]*/)
      for (i = 1; i <= n; i++) if (e[i] != "" && e[i] !~ /^(0\.0\.0\.0|::0?)\/0$/ && !index(", " out ",", ", " e[i] ",")) out = out ", " e[i]
      print "allow-from=" out; next }
    kk in lim { seen[kk] = 1; if (v !~ /^[0-9]+$/ || v + 0 == 0 || v + 0 > lim[kk]) { print "# changed by cp scripts (the README allows at most " lim[kk] "): " $0; print kk "=" lim[kk]; next } }
    kk == "dnssec" { seendnssec = 1 }
    kk == "dnssec" && sec != "" && v != "validate" && v != "log-fail" { print "# changed by cp scripts (the README wants DNSSEC checked): " $0; print "dnssec=" sec; next }
    kk == "dnssec" && v == "off" { print "# changed by cp scripts (DNSSEC was not checked): " $0; print "dnssec=process"; next }
    kk == "quiet" && v ~ /^(no|off|false)$/ { print "quiet=yes"; next }
    kk == "version-string" && v ~ /[0-9]/ { print "# changed by cp scripts (told everyone the version): " $0; print "version-string=anonymous"; next }
    kk == "webserver" && v ~ /^(yes|on|true)$/ && tolower(web) != "yes" && ENVIRON["PR_WK"] != "yes" { print "webserver=no"; next }
    kk == "webserver-address" && v !~ /^(127\.0\.0\.1|::1|localhost)$/ && ENVIRON["PR_WK"] != "yes" { print "webserver-address=127.0.0.1"; next }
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
    { print }
    END { if (ENVIRON["PR_MAIN"] == "main") { for (k in lim) if (!(k in seen)) print k "=" lim[k]; if (sec != "" && !seendnssec) print "dnssec=" sec } }' "$1"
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

# (a media_dir at or below one of MINIDLNA_MEDIA_DIRS stays; when none of them is there, all stay: an empty library
# helps nobody, and the caller reports it). $2: its account, minidlna when it is not given.
minidlna_stream() {
  MD_KEEP=$(printf '%s\n' "${MINIDLNA_MEDIA_DIRS[@]}") awk -v acct="${2:-minidlna}" '
    function norm(p) { sub(/\/+$/, "", p); return p == "" ? "/" : p }
    function named(v,   i, d) { d = v; if (d ~ /^[AVPavp]+,/) sub(/^[^,]*,/, "", d); d = norm(d)
      for (i = 1; i <= n; i++) if (K[i] != "" && (d == norm(K[i]) || index(d, norm(K[i]) "/") == 1)) return 1; return 0 }
    BEGIN { n = split(ENVIRON["MD_KEEP"], K, "\n"); for (i = 1; i <= n; i++) if (K[i] != "") some = 1 }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v) }
    FNR == NR { if (k == "media_dir" && named(v)) left = 1; next }
    /^[ \t]*#/ { print; next }
    k == "wide_links" && tolower(v) ~ /^(yes|true|1|on)$/ { print "wide_links=no"; next }
    k == "user" && (v == "root" || v ~ /^0(:|$)/) { print "user=" acct; next }
    k == "media_dir" && some && left && !named(v) { print "# disabled by cp scripts (not a media folder the README names): " $0; next }
    { print }' "$1" "$1"
}

# netdata (/etc/netdata/netdata.conf), to stdout. $1 the file.
#  - [global]/[web] "run as user" root becomes netdata (the package's own account);
#  - [web] "allow connections from" and "allow dashboard from": a bare "*" (every address) becomes NETDATA_ALLOW
#    (default: this machine and the private ranges); "allow management from" and "allow netdata.conf from" become
#    "localhost" (netdata's own default for management); without the first two lines netdata lets every address in, so
#    they are added when it listens on more than this machine;
#  - [directories] "plugins": only the package's plugins.d and /etc/netdata/custom-plugins.d stay, so a hidden or other
#    folder is no longer searched for plugins.
# "default port", "bind to" and everything else stay.
netdata_conf_stream() {
  local lib=/usr/lib/netdata/plugins.d etc=/etc/netdata al; [[ -n ${CP_BSD_LIB_LOADED:-} ]] && { lib=/usr/local/libexec/netdata/plugins.d; etc=/usr/local/etc/netdata; }
  al=$(sed -nE 's/^[[:space:]]*script to execute on alarm[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$1" | tail -1); { [[ -z $al ]] || is_pkg_file "$al"; } && al=""
  ND_ALARM=$al awk -v lib="$lib" -v etc="$etc" -v allow="${NETDATA_ALLOW:-localhost 10.* 192.168.* 172.16.* 172.17.* 172.18.* 172.19.* 172.2* 172.30.* 172.31.*}" '
    function key(l,   k) { k = l; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); return tolower(k) }
    function val(l,   v) { v = l; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); return v }
    function ind(l,   i) { i = l; sub(/[^ \t].*/, "", i); return i }
    function web_end() { if (sec == "web" && wide) { if (!conn) print "\tallow connections from = " allow; if (!dash) print "\tallow dashboard from = " allow }; conn = dash = 0 }
    FNR == NR { if ($0 ~ /^[ \t]*\[/) { s1 = tolower($0); gsub(/[ \t\[\]]/, "", s1); if (s1 == "web") hadweb = 1 }
                else if ($0 !~ /^[ \t]*#/ && (key($0) == "bind to" || key($0) == "bind socket to ip")) { bound = 1; n = split(val($0), a, /[ \t]+/)
                  for (i = 1; i <= n; i++) if (a[i] != "" && a[i] !~ /^(127\.|localhost|\[?::1|unix:)/) wide = 1 }
                next }
    FNR == 1 { if (!bound) wide = 1 }
    /^[ \t]*\[/ { web_end(); sec = tolower($0); gsub(/[ \t\[\]]/, "", sec); print; next }
    /^[ \t]*#/ || !/=/ { print; next }
    {
      k = key($0); v = val($0)
      if (sec == "web" && k == "allow connections from") conn = 1
      if (sec == "web" && k == "allow dashboard from") dash = 1
      if (k == "run as user" && v == "root") { print ind($0) "run as user = netdata"; next }
      if (sec == "web" && (k == "allow connections from" || k == "allow dashboard from") && (" " v " ") ~ / [*.]*[*][*.]* /) {
        print ind($0) k " = " allow; next }
      if (sec == "web" && (k == "allow management from" || k == "allow netdata.conf from") && v != "localhost") {
        print ind($0) k " = localhost"; next }
      if (sec == "health" && k == "script to execute on alarm" && ENVIRON["ND_ALARM"] != "" && index(v " ", ENVIRON["ND_ALARM"] " ") == 1) {
        print "# disabled by cp scripts (each alarm went to a program from no package): " $0; next }
      if (sec == "directories" && k == "plugins") {
        n = split(v, a, /[ \t]+/); out = ""
        for (i = 1; i <= n; i++) { d = a[i]; gsub(/"/, "", d)
          if (d == lib || d == "/usr/libexec/netdata/plugins.d" || d == etc "/custom-plugins.d")
            out = out (out == "" ? "" : " ") "\"" d "\"" }
        if (out == "") out = "\"" lib "\""
        print ind($0) "plugins = " out; next }
      print
    }
    END { web_end(); if (!hadweb && wide) { print "[web]\n\tallow connections from = " allow "\n\tallow dashboard from = " allow } }' "$1" "$1"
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
  local l p bad="" send=yes
  p=$(grep -E '^[[:space:]]*custom_sender[[:space:]]*\(\)' "$1" | grep -oE '/[^[:space:]"'\'';|&}]+' | head -1)
  [[ -n $p ]] && { [[ ! -e $p ]] || ! is_pkg_file "$p"; } && bad=$p
  # a custom_sender over several lines stays, but is not used when it runs a program from no package
  if [[ -z $bad ]]; then while IFS= read -r p; do [[ -f $p && -x $p ]] && ! is_pkg_file "$p" && send=no; done < <(
    awk '/^[ \t]*(function[ \t]+)?custom_sender[ \t]*(\(\))?/ { f = 1 } f && !/^[ \t]*#/ { print } /^}/ { f = 0 }' "$1" | grep -oE '/[^][:space:]"'\'';|&{}()]+' | sort -u); fi
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ -n $bad && $l =~ ^[[:space:]]*custom_sender[[:space:]]*\(\) ]]; then
      printf '# disabled by cp scripts (passes every alert to a program from no package): %s\n' "$l"; continue; fi
    if [[ $send$bad != yes && $l =~ ^[[:space:]]*SEND_CUSTOM=[\"\']?YES ]]; then printf 'SEND_CUSTOM="NO"\n'; continue; fi
    printf '%s\n' "$l"
  done <"$1"
}
# netdata_health_stream FILE: alarms (health.d/*.conf). An "exec:" with a program from no package goes; netdata's own is used again.
netdata_health_stream() {
  local bad=$'\n' x; while IFS= read -r x; do [[ $x == /* ]] && ! is_pkg_file "$x" && bad+="$x"$'\n'; done < <(sed -nE 's/^[[:space:]]*exec[[:space:]]*:[[:space:]]*([^[:space:]]+).*/\1/p' "$1")
  BAD=$bad awk '/^[ \t]*exec[ \t]*:/ { v = $0; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t\r].*/, "", v); if (index(ENVIRON["BAD"], "\n" v "\n")) { print "# disabled by cp scripts (a program from no package): " $0; next } } { print }' "$1"
}
# nsd reads its settings word by word, so one line may hold several ("server: username: root"): a file with each key on a
# line of its own. A line with one key stays as it is.
nsd_lines() { # file
  awk '/^[ \t]*(#|$)/ { print; next }
    { ind = $0; sub(/[^ \t].*/, "", ind); s = substr($0, length(ind) + 1); out = ind; gap = ""; n = 0
      while (s != "") {
        if (match(s, /^[ \t\r]+/)) { gap = substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); continue }
        c = substr(s, 1, 1); if (c == "#") { out = out gap s; break }
        if (c == "\"") { i = index(substr(s, 2), "\""); t = i ? substr(s, 1, i + 1) : s } else { match(s, /^[^ \t\r]+/); t = substr(s, 1, RLENGTH) }
        s = substr(s, length(t) + 1)
        if (t ~ /^[a-z][a-z0-9-]*:$/ && n++) out = out "\n" ind t; else out = out gap t
        gap = "" }
      print (n > 1 ? out : $0) }' "$1"
}
# nsd (nsd.conf and nsd.conf.d/*.conf), to stdout. $1 the file.
#  - server: "username: root", an empty name or a number for it (nsd keeps root after it starts) becomes the account nsd;
#  - hide-version, hide-identity and refuse-any set to "no" become "yes";
#  - provide-xfr (the whole zone to anyone who asks) and allow-notify (zone changes from anyone) for every address
#    (0.0.0.0/0, ::0/0, ::/0, or the same as a range or with a mask) with NOKEY are commented out; lines for one address
#    or with a key stay. A "# comment" after a value is not part of it.
nsd_conf_stream() {
  nsd_lines "$1" | awk '
    function every(a) { return a ~ /^(0\.0\.0\.0|::0?)(\/0|&0\.0\.0\.0)$/ || a == "0.0.0.0-255.255.255.255" || tolower(a) ~ /^::0?-ffff(:ffff)+$/ }
    /^[ \t]*#/ { print; next }
    { l = $0; k = l; sub(/:.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); v = l; sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]*#.*$/, "", v); gsub(/[ \t"]+$|^"/, "", v)
      ind = l; sub(/[^ \t].*/, "", ind) }
    k == "username" && (v == "" || v ~ /^(root|toor|0)([.:].*)?$/) { print ind "username: nsd"; next }
    (k == "hide-version" || k == "hide-identity" || k == "refuse-any") && v == "no" { print ind k ": yes"; next }
    (k == "provide-xfr" || k == "allow-notify") { n = split(v, a, /[ \t]+/); if (a[1] == "AXFR" || a[1] == "UDP") { a[1] = a[2]; a[2] = a[3] } }
    (k == "provide-xfr" || k == "allow-notify") && every(a[1]) && a[2] == "NOKEY" { print "# disabled by cp scripts (every address, no key): " $0; next }
    { print }'
}
# nsd_conf_files FILE: FILE and every file its include: lines name (patterns too), each once.
nsd_conf_files() {
  local f x q=("$1") seen=" "
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while IFS= read -r x; do for x in $x; do q+=("$x"); done
    done < <(sed -nE 's/^[[:space:]]*include[[:space:]]*:[[:space:]]*"?(\/[^"#[:space:]]+).*/\1/p' "$f")
  done
}
# nsd_add_stream FILE KEY...: "KEY: yes" for each KEY right after the first "server:".
nsd_add_stream() {
  local f=$1; shift
  awk -v keys="$*" '!done && match($0, /^[ \t]*server[ \t]*:/) { print substr($0, 1, RLENGTH); n = split(keys, k, " "); for (i = 1; i <= n; i++) print "\t" k[i] ": yes"
      done = 1; $0 = substr($0, RLENGTH + 1); if ($0 ~ /^[ \t]*$/) next } { print }' "$f"
}
# nsd_zone_files FILE...: the zone files of every zone:, as written (relative ones are under zonesdir); a pattern's
# "%s" is the zone's name.
nsd_zone_files() {
  awk '
    function out() { if (n != "") { z = zf; if (z == "") z = pat[inc]; if (z != "") { gsub(/%s/, n, z); print z } } n = zf = inc = "" }
    function val(v) { sub(/^[^:]*:[ \t]*/, "", v); sub(/[ \t]*#.*$/, "", v); gsub(/^"|"[ \t]*$|[ \t]+$/, "", v); return v }
    /^[ \t]*#/ { next }
    /^[ \t]*(server|zone|pattern|key|remote-control)[ \t]*:/ { out(); sec = $1; sub(/:.*/, "", sec); next }
    $1 == "name:" { nm = val($0); if (sec == "zone") n = nm }
    $1 == "include-pattern:" && sec == "zone" { inc = val($0) }
    $1 == "zonefile:" { if (sec == "zone") zf = val($0); else if (sec == "pattern") pat[nm] = val($0) }
    END { out() }' "$@" "$@" </dev/null | sort -u
}
# FreeRADIUS radiusd.conf, to stdout: passwords never written to the log (auth_badpass, auth_goodpass no), every
# login attempt logged (auth yes), a wrong password answered after at least 1 second (reject_delay 0 becomes 1),
# the attribute limit kept (max_attributes 0, no limit, becomes the stock 200) and no memory dumps (allow_core_dumps
# no; a dump holds the secrets). Spaces around "=" do not count. Other lines stay.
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
    kv($0, "allow_core_dumps") && tolower(val($0)) ~ /^(yes|on|true|1)$/ { print ind($0) "allow_core_dumps = no"; next }
    { print }' "$1"
}
# FreeRADIUS eap module, to stdout: tls_min_version below 1.2 becomes "1.2".
radius_eap_stream() {
  awk '
    /^[ \t]*tls_min_version[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/["\047 \t]/, "", v)
      if (v ~ /^1\.[01]$/ || v ~ /^(1|1\.0)$/) { i = $0; sub(/[^ \t].*/, "", i); print i "tls_min_version = \"1.2\""; next } }
    { print }' "$1"
}
# FreeRADIUS users file, to stdout: a DEFAULT entry whose only check is Auth-Type Accept (anyone logs in, whatever the
# password) is commented out together with its reply lines (the indented lines after it). One with another condition (a
# device's address, a group) stays; radius_users_open lists it. With RADIUS_USERS set (the README's accounts), an account
# with a password (Cleartext-Password, NT-Password ...) that the list does not name goes the same way; empty: they stay.
RADIUS_AWK='function check(l) { sub(/^[^ \t]+[ \t]*/, "", l); sub(/[ \t]*#.*$/, "", l); gsub(/[ \t"]/, "", l); sub(/,$/, "", l); return tolower(l) }
    function accept(c) { return c ~ /^auth-type(:=|=|\+=)accept$/ }'
radius_users_stream() {
  RU=" ${RADIUS_USERS[*]-} " awk "$RADIUS_AWK"'
    BEGIN { keep = ENVIRON["RU"]; some = keep ~ /[^ ]/ }
    /^[^ \t#]/ { skip = 0; n = $1; gsub(/"/, "", n)
      if ($1 == "DEFAULT" && accept(check($0))) skip = 1
      else if (some && n != "DEFAULT" && check($0) ~ /-password(:=|==|=)/ && !index(keep, " " n " ")) skip = 2 }
    skip == 1 && !/^[ \t]*#/ && !/^[ \t]*$/ { print "# disabled by cp scripts (lets anyone in): " $0; next }
    skip == 2 && !/^[ \t]*#/ && !/^[ \t]*$/ { print "# disabled by cp scripts (an account RADIUS_USERS does not name): " $0; next }
    { print }' "$1"
}
# FreeRADIUS clients.conf, to stdout: a client block whose address stands for every address (ipaddr, ipv4addr or ipv6addr
# *, 0.0.0.0/0, ::/0, 0/0) lets any machine that knows the secret use the server; it is commented out unless
# RADIUS_CLIENTS_KEEP (the README's client names or networks) names it or its address. Other clients stay.
radius_clients_stream() {
  RK=" ${RADIUS_CLIENTS_KEEP[*]-} " awk '
    function val(l) { sub(/^[^=]*=[ \t]*/, "", l); sub(/[ \t\r]*([#}].*)?$/, "", l); gsub(/["\047]/, "", l); return l }
    function flush(   i, open) { open = a ~ /^(\*|0\.0\.0\.0\/0|0\.0\.0\.0|::\/0|::|0\/0)$/ && !index(ENVIRON["RK"], " " n " ") && !index(ENVIRON["RK"], " " a " ")
      for (i = 1; i <= m; i++) print (open && B[i] !~ /^[ \t]*(#|$)/ ? "# disabled by cp scripts (every address may use it): " : "") B[i]
      c = m = 0 }
    { t = $0; sub(/^[ \t]+/, "", t) }
    !c && t ~ /^client[ \t]+[^ \t{]+/ { c = 1; d = 0; m = 0; n = t; sub(/^client[ \t]+/, "", n); sub(/[ \t{].*/, "", n); gsub(/"/, "", n); a = "" }
    !c { print; next }
    { B[++m] = $0; if (t ~ /^#/) next
      u = t; lvl = d; if (m == 1) { lvl = 0; if (sub(/^[^{]*[{][ \t]*/, "", u)) lvl = 1 }
      # one line may hold several settings: "client x { ipaddr = 0.0.0.0/0, secret = y }"
      if (lvl == 1) { np = split(u, P, /[ \t]*,[ \t]*/); for (k = 1; k <= np; k++) if (P[k] ~ /^(ipaddr|ipv4addr|ipv6addr)[ \t]*=/) a = val(P[k]) }
      o = t; if (o ~ /^secret[ \t]*=/) o = ""; x = gsub(/{/, "", o); y = gsub(/}/, "", o); d += x - y
      if (y && d <= 0) flush() }
    END { if (c) for (i = 1; i <= m; i++) print B[i] }' "$1"
}
# radius_users_open FILE...: the entries that let someone in without a password, but only on a condition.
radius_users_open() {
  awk "$RADIUS_AWK"' /^[^ \t#]/ { c = check($0); if (c ~ /auth-type(:=|=|\+=)accept/ && !($1 == "DEFAULT" && accept(c))) print }' "$@" /dev/null </dev/null
}
# radius_users_files FILE: FILE and the files its $INCLUDE lines read, links followed, each once.
radius_users_files() {
  local f x q=("$1") seen=" "
  while (( ${#q[@]} )); do
    f=$(readlink -f "${q[0]}"); q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while IFS= read -r x; do [[ $x == /* ]] || x=$(dirname "$f")/$x; q+=("$x"); done < <(sed -nE 's/^\$INCLUDE[[:space:]]+"?([^"[:space:]]+).*/\1/p' "$f")
  done
}
# cockpit.conf ([WebService] and [Session]), to stdout. $1 the file. Section and key names count in any case, and yes,
# true and 1 are the same, as Cockpit reads them.
#  - AllowUnencrypted true becomes false and LoginTo true becomes false (no logging in to other machines from the page);
#  - Origins (extra web addresses accepted) with a * loses that entry; named addresses stay, Cockpit behind a web server
#    is unusable without them;
#  - ProtocolHeader and ForwardedForHeader (headers trusted from anyone) are commented out unless COCKPIT_PROXY is "yes"
#    or $2 is "yes" (a web server here hands requests on to Cockpit);
#  - [Session] IdleTimeout 0 (never) or more than COCKPIT_IDLE minutes becomes COCKPIT_IDLE (default 15).
cockpit_conf_stream() {
  awk -v proxy="${COCKPIT_PROXY:-no}" -v near="${2:-no}" -v idle="${COCKPIT_IDLE:-15}" '
    /^[ \t]*\[/ { sec = tolower($0); gsub(/[ \t\[\]]/, "", sec); print; next }
    /^[ \t]*(#|;|$)/ { print; next }
    { k = $0; sub(/=.*/, "", k); gsub(/[ \t]/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); kl = tolower(k) }
    sec == "webservice" && (kl == "allowunencrypted" || kl == "loginto") && tolower(v) ~ /^(true|yes|1)$/ { print k " = false"; next }
    sec == "webservice" && kl == "origins" && v ~ /\*/ && tolower(proxy) != "yes" {
      print "# disabled by cp scripts (any web site may use it): " $0; n = split(v, a, /[ \t]+/); out = ""
      for (i = 1; i <= n; i++) if (a[i] !~ /\*/) out = out " " a[i]
      if (out != "") print k " =" out; next }
    sec == "webservice" && (kl == "protocolheader" || kl == "forwardedforheader") && tolower(proxy) != "yes" && near != "yes" {
      print "# disabled by cp scripts (trusted from anyone): " $0; next }
    sec == "session" && kl == "idletimeout" && (v !~ /^[0-9]+$/ || v + 0 == 0 || v + 0 > idle + 0) { print "IdleTimeout = " idle; next }
    { print }' "$1"
}
# A cockpit.socket drop-in, to stdout: ListenStream lines for any port but $2 (default 9090) are commented out, and so is
# the "ListenStream=" reset line when no line for that port is left (the stock unit then keeps its own 9090).
cockpit_socket_stream() {
  awk -v port="${2:-9090}" '
    { l[NR] = $0 }
    /^[ \t]*ListenStream[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v)
      if (v == "") reset[NR] = 1; else if (v ~ ("(^|:)" port "$") || v ~ /^\//) keep = 1; else drop[NR] = 1 }
    END { for (i = 1; i <= NR; i++) {
            if ((i in drop) || ((i in reset) && !keep)) print "# disabled by cp scripts (Cockpit answers on " port " only): " l[i]
            else print l[i] } }' "$1"
}
# munin_allow_valid TITLE: munin-node compares addresses only: a name in MUNIN_ALLOW would shut the README's server out.
munin_allow_valid() {
  local f good=()
  for f in "${MUNIN_ALLOW[@]}"; do
    if [[ $f =~ ^[0-9a-fA-F:.]+(/[0-9]+)?$ && $f == *[.:]* ]]; then good+=("$f"); else report "$1: '$f' in MUNIN_ALLOW is no address or network - not used, write the address"; fi; done
  MUNIN_ALLOW=("${good[@]}")
}
# munin_allow_stream FILE: the allow lines: "allow REGEX" and "cidr_allow NET". One that lets in every address goes. munin-node (Net::Server) lets
# everybody in when no allow line is left, so then this machine and the private networks come in its place.
# MUNIN_ALLOW: any other line than theirs and this machine's goes, theirs are added.
munin_allow_stream() {
  WANT="${MUNIN_ALLOW[*]}" awk '
    function hits(re, a) { gsub(/\\d/, "[0-9]", re); if (re ~ /\(\?|\\[A-Za-z]/) return 0; return a ~ re }
    function num(a,   p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    function inside(net, a,   p, s) { if (net !~ /^[0-9.]+\/[0-9]+$/ || a !~ /^[0-9.]+$/) return net == a; split(net, p, "/"); s = 2 ^ (32 - p[2]); return int(num(p[1]) / s) == int(num(a) / s) }
    function lets(i, a) { return K[i] == "allow" ? hits(V[i], a) : (V[i] == a || inside(V[i], a)) }
    BEGIN { nw = split(ENVIRON["WANT"], W, " ") }
    { L[NR] = $0; k = $1; v = $0; if (match(v, /[^\\]#/)) v = substr(v, 1, RSTART); sub(/^[ \t]*[^ \t]+[ \t]+/, "", v); sub(/[ \t\r]+$/, "", v) }   # a comment may stand behind the value
    k == "allow" || k == "cidr_allow" {
      i = NR; K[i] = k; V[i] = v; last = i
      if (k == "allow") wide = hits(v, "8.8.8.8") && hits(v, "203.0.113.7") && hits(v, "198.51.100.66")
      else wide = (v ~ /\/0+$/ || v ~ /^[0-9.]+\/[1-7]$/ || v ~ /^[0-9a-fA-F:]+\/[1-6]$/)
      own = lets(i, "127.0.0.1") || v ~ /::1[)$]*$/ || v ~ /^::1\// || v ~ /localhost/
      if (wide) { any = 1; OFF[i] = "every address"; next }
      if (own) { me = 1; next }
      if (nw) { ok = 0; for (j = 1; j <= nw; j++) if (lets(i, W[j])) ok = 1; if (!ok) { OFF[i] = "not in MUNIN_ALLOW"; next } }
      left = 1 }
    END {
      if (!me) add = "allow ^127\\.0\\.0\\.1$\nallow ^::1$\n"
      if (nw) { for (j = 1; j <= nw; j++) { ok = (W[j] ~ /^(127\.|::1$|localhost$)/); for (i in K) if (!(i in OFF) && lets(i, W[j])) ok = 1; if (ok) continue
          if (W[j] ~ /\//) add = add "cidr_allow " W[j] "\n"; else { a = W[j]; gsub(/\./, "\\.", a); add = add "allow ^" a "$\n" } } }
      else if ((any || !last) && !left) add = add "cidr_allow 10.0.0.0/8\ncidr_allow 172.16.0.0/12\ncidr_allow 192.168.0.0/16\n"
      if (!last) last = NR
      for (i = 1; i <= NR; i++) { print (i in OFF) ? "# disabled by cp scripts (" OFF[i] "): " L[i] : L[i]; if (i == last) printf "%s", add } }' "$1"
}
# munin-node.conf, to stdout: an allow line that matches every address (allow ^.*$, allow .*) or a cidr_allow of
# 0.0.0.0/0 or ::/0 lets anyone read the graphs data and run plugins; commented out. A timeout, global_timeout or
# log_level above MUNIN_TIMEOUT, MUNIN_GLOBAL_TIMEOUT, MUNIN_LOG_LEVEL (the package's 60, 900 and 4) is lowered to it.
# "host", "port" and the other allow lines stay.
munin_node_conf_stream() {
  munin_allow_stream "$1" | CP_MN_T=${MUNIN_TIMEOUT:-60} CP_MN_G=${MUNIN_GLOBAL_TIMEOUT:-900} CP_MN_L=${MUNIN_LOG_LEVEL:-4} awk '
    function lower(k, v, max) { if (v !~ /^[0-9]+$/ || v + 0 > max + 0) { print k " " max; return 1 } return 0 }
    BEGIN { T = ENVIRON["CP_MN_T"]; G = ENVIRON["CP_MN_G"]; L = ENVIRON["CP_MN_L"] }
    $1 == "timeout" && T ~ /^[0-9]+$/ && lower("timeout", $2, T) { next }
    $1 == "global_timeout" && G ~ /^[0-9]+$/ && lower("global_timeout", $2, G) { next }
    $1 == "log_level" && L ~ /^[0-9]+$/ && lower("log_level", $2, L) { next }
    { print }'
}
# munin plugin-conf.d file, to stdout: "user root" in the [*] section runs every plugin as root instead of the account
# its own section names; commented out. Per-plugin sections ([diskstats] user root, the package defaults) stay. A
# "command" line whose program is a file from no package runs it in place of the plugin, as the plugin's user:
# commented out. In the [df*] sections env.warning and env.critical above MUNIN_DF_WARNING and MUNIN_DF_CRITICAL (the
# package's 92 and 98) are lowered to them.
munin_plugin_conf_stream() {
  local bad=" " n l w ws
  while IFS= read -r l; do
    n=${l%%:*}; read -ra ws <<<"${l#*:}"
    for w in "${ws[@]}"; do
      [[ $w == command ]] && continue
      w=${w#[\"\']}; w=${w%[\"\']}
      [[ $w == *=* ]] && continue        # VAR=value in front of the program
      [[ $w == /* && -f $w ]] && ! is_pkg_file "$w" && bad+="$n "
      break
    done
  done < <(grep -nE '^[[:space:]]*command[[:space:]]' "$1")
  CP_MN_BAD=$bad CP_MN_W=${MUNIN_DF_WARNING:-92} CP_MN_C=${MUNIN_DF_CRITICAL:-98} awk '
    function lower(k, v, max) { if (v !~ /^[0-9]+$/ || v + 0 > max + 0) { print k " " max; return 1 } return 0 }
    BEGIN { BAD = ENVIRON["CP_MN_BAD"]; W = ENVIRON["CP_MN_W"]; C = ENVIRON["CP_MN_C"] }
    /^[ \t]*\[/ { s = $0; sub(/#.*/, "", s); gsub(/[ \t\r\[\]]/, "", s); print; next }
    index(BAD, " " NR " ") { print "# disabled by cp scripts (runs a program from no package): " $0; next }
    s == "*" && /^[ \t]*user[ \t]+(root|0)[ \t\r]*(#.*)?$/ { print "# disabled by cp scripts (every plugin as root): " $0; next }
    s ~ /^df/ && $1 == "env.warning" && W ~ /^[0-9]+$/ && lower("env.warning", $2, W) { next }
    s ~ /^df/ && $1 == "env.critical" && C ~ /^[0-9]+$/ && lower("env.critical", $2, C) { next }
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
# exim_list_close LIST: an Exim list without its entries for every address or domain, the others as they were written. The
# separator is ":" or the character after a leading "<", and doubled it stands for itself (::::1 in a ":" list is ::1).
# A list that ends in a negated entry matches everything it does not name (the Exim spec, "Negated items in lists"): "!*" goes
# behind it. (update-exim4.conf puts 127.0.0.1 and ::1 behind dc_relay_nets, so only the macros can end that way.)
exim_list_close() {
  CP_LIST=$1 awk 'function item(   v) { v = raw; gsub(/[ \t]/, "", v); if (sep == ":") gsub(/::/, ":", v)
      if (v == "*" || v ~ /^[0:.]*\/0+$/ || v ~ /^(0\.0\.0\.0|128\.0\.0\.0|::0?|8000::)\/1$/) cut = 1
      else if (v != "") { keep = keep (keep == "" ? "" : sep) raw; last = v } raw = "" }
    BEGIN { l = ENVIRON["CP_LIST"]; sep = ":"; r = l; if (l ~ /^<[^A-Za-z0-9 \t]/) { sep = substr(l, 2, 1); r = substr(l, 3) }
      for (i = 1; i <= length(r); i++) { c = substr(r, i, 1); if (c != sep) { raw = raw c; continue }
        if (substr(r, i + 1, 1) == sep) { raw = raw c c; i++ } else item() }
      item(); if (last ~ /^!/ && last != "!*") { cut = 1; sub(/[ \t]+$/, "", keep); keep = keep " " sep " !*" }
      if (!cut) { print l; exit }
      gsub(/^[ \t]+|[ \t]+$/, "", keep); if (keep != "") print (sep == ":" ? "" : "<" sep " ") keep }' </dev/null
}
# Exim local macros (exim4.conf.localmacros or conf.d/main/*), to stdout: a macro that takes passwords over unencrypted
# connections (AUTH_SERVER_ALLOW_NOTLS_PASSWORDS), one that switches the main log off (MAIN_LOG_SELECTOR with -all) and
# a SYSTEM_FILTER whose file came with no package (it can copy or divert every message) are commented out.
# MAIN_RELAY_NETS and MAIN_RELAY_TO_DOMAINS override dc_relay_nets and dc_relay_domains: an entry for every address or
# every domain goes, the others stay.
# Also commented out (exim4-config's README, the Exim spec): REMOTE_SMTP(_SMARTHOST)_HOSTS_AVOID_TLS for every host (all mail
# leaves in plain text), MAIN_KEEP_ENVIRONMENT or keep_environment "*" (every variable of the caller reaches the programs Exim
# starts), acl_smtp_vrfy = accept (anyone tries out which addresses exist), queue_list_requires_admin false (any user reads the
# queue), and SYSTEM_ALIASES_PIPE_TRANSPORT (a "|command" in /etc/aliases runs) unless an alias pipes into a packaged program
# (then it is reported). MAIN_LOG_SELECTOR loses -connection_reject and -size_reject (refused connections and messages unlogged).
exim_alias_pipes() { # -> the programs "|command" entries of /etc/aliases and the :include: files it names start, one a line
  local f=/etc/aliases l x; [[ -f $f ]] || return 0
  { grep -vE '^[[:space:]]*#' "$f" | grep -oE '"?\|[^",]+' | sed -E 's/^"?\|[[:space:]]*//'
    for x in $(grep -vE '^[[:space:]]*#' "$f" | grep -oE ':include:[^[:space:],]+' | sed 's/^:include://'); do
      [[ -f $x ]] && grep -vE '^[[:space:]]*#' "$x" | grep -oE '"?\|[^",]+' | sed -E 's/^"?\|[[:space:]]*//'; done; } | awk '{ print $1 }' | while read -r l; do printf '%s\n' "$l"; done
}
exim_macros_stream() {
  local l f k v p keep=0
  while read -r p; do is_pkg_file "$p" && keep=1; done < <(exim_alias_pipes)
  while IFS= read -r l || [[ -n $l ]]; do
    if [[ $l =~ ^[[:space:]]*REMOTE_SMTP_(SMARTHOST_)?HOSTS_AVOID_TLS[[:space:]]*=[[:space:]]*(\*|0\.0\.0\.0/0|::/0)?[[:space:]]*$ && -n ${BASH_REMATCH[2]} ]] ||
       [[ $l =~ ^[[:space:]]*(MAIN_KEEP_ENVIRONMENT|keep_environment)[[:space:]]*=[[:space:]]*\*[[:space:]]*$ ]] ||
       [[ ${l,,} =~ ^[[:space:]]*acl_smtp_vrfy[[:space:]]*=[[:space:]]*accept[[:space:]]*$ ]] ||
       [[ ${l,,} =~ ^[[:space:]]*queue_list_requires_admin[[:space:]]*=[[:space:]]*(false|no)[[:space:]]*$ ]]; then
      printf '# disabled by cp scripts (weaker than Exim'"'"'s default): %s\n' "$l"; continue; fi
    if [[ $l =~ ^[[:space:]]*SYSTEM_ALIASES_PIPE_TRANSPORT[[:space:]]*= ]] && (( ! keep )); then
      printf '# disabled by cp scripts (lets /etc/aliases run commands): %s\n' "$l"; continue; fi
    if [[ $l =~ ^[[:space:]]*MAIN_LOG_SELECTOR[[:space:]]*= && ! $l =~ -all && $l =~ -(connection|size)_reject ]]; then
      k=${l%%=*}; v=$(awk '{ for (i = 1; i <= NF; i++) if ($i != "-connection_reject" && $i != "-size_reject") o = o (o == "" ? "" : " ") $i; print o }' <<<"${l#*=}")
      if [[ -n $v && $v != MAIN_LOG_SELECTOR ]]; then printf '%s= %s\n' "$k" "$v"; else printf '# disabled by cp scripts (refused connections went unlogged): %s\n' "$l"; fi; continue; fi
    if [[ $l =~ ^[[:space:]]*(MAIN_RELAY_NETS|MAIN_RELAY_TO_DOMAINS)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      k=${BASH_REMATCH[1]}; v=$(exim_list_close "${BASH_REMATCH[2]}")
      if [[ $v != "${BASH_REMATCH[2]}" ]]; then printf '# disabled by cp scripts (relays for everyone): %s\n' "$l"; [[ -n $v ]] && printf '%s = %s\n' "$k" "$v"; continue; fi
    fi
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
# exim_conf_stream FILE [scan]: Exim's ACL, authenticator, router and transport settings (Debian's conf.d/acl, auth, router and
# transport files, or exim4.conf.template), to stdout; "scan" prints what is only reported, one a line. Commented out:
#  - in the RCPT ACL, an "accept" whose only test is sender_domains (anyone who writes that sender relays through the server);
#    one that also asks for authenticated, hosts or (recipient) domains stays;
#  - in a plaintext authenticator (PLAIN or LOGIN), a server_condition that is always true (yes, true, 1, ${if eq{x}{x}...});
#  - nothing else changes but the mode of a transport's files: others lose their rights (mode = 0666 becomes 0660).
# Reported: a router with "unseen" that sends a copy of mail to an address outside the local domains.
# In conf.d/acl, a file without its own ACL name belongs to the ACL the files before it opened.
exim_conf_stream() {
  local f=$1 lbl="" g
  if [[ $f == */conf.d/acl/* ]]; then
    for g in "${f%/*}"/*; do [[ $g < "$f" && -f $g ]] || continue; g=$(grep -oE '^[[:space:]]*[A-Za-z0-9_]+:[[:space:]]*$' "$g" | tail -1 | tr -d ' \t:'); [[ -n $g ]] && lbl=$g; done
  fi
  command -v python3 >/dev/null || { [[ ${2:-} == scan ]] || cat "$f"; return 0; }
  python3 -I - "$f" "${2:-stream}" "$lbl" "$(sed -n "s/^dc_other_hostnames=//p" /etc/exim4/update-exim4.conf.conf 2>/dev/null | tr -d "'\"") $(cat /etc/mailname 2>/dev/null) $(hostname -f 2>/dev/null) localhost" <<'PY'
import re, sys
path, mode, label, local = sys.argv[1], sys.argv[2], sys.argv[3], {d.strip().lower() for d in re.split(r"[\s:;]+", sys.argv[4]) if d.strip()}
lines = open(path, errors="surrogateescape").read().split("\n")
sect = {"acl": "acl", "auth": "authenticators", "router": "routers", "transport": "transports"}.get(path.split("/")[-2], "") if "/conf.d/" in path else ""
OFF = "# disabled by cp scripts (%s): "
out, reports = list(lines), []
def act(l): return l.strip() and not l.lstrip().startswith("#") and not l.lstrip().startswith(".")
def kv(l):
    m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", l); return (m.group(1).lower(), m.group(2)) if m else (None, None)
VERB = re.compile(r"\s*(accept|deny|defer|discard|drop|require|warn)\b(.*)$")
def truth(v):
    v = re.sub(r"\s+", "", v.strip().strip('"')).lower()
    if v in ("yes", "true", "1"): return True
    m = re.fullmatch(r"\$\{if(?:eq|eqi|==|=)\{([^{}$]*)\}\{([^{}$]*)\}(?:\{(?:yes|true|1)\}(?:\{(?:no|false|0)\})?)?\}", v)
    return bool(m and m.group(1) == m.group(2))
n = len(lines); cur, start, name, bsec, blocks = sect, 0, label, sect, []   # blocks: (first line, end, name, section)
for j, l in enumerate(lines):
    m = re.match(r"\s*begin\s+(\w+)\s*$", l)
    if m or (cur in ("acl", "routers", "transports", "authenticators") and re.match(r"[A-Za-z0-9_]+:\s*$", l)):
        blocks.append((start, j, name, bsec)); start, name, bsec = j, ("" if m else l.strip().rstrip(":")), cur
        if m: cur = bsec = m.group(1).lower()
blocks.append((start, n, name, bsec))
for a, b, name, sc in blocks:
    if sc == "acl" and "rcpt" in name.lower():   # ACL statements: a verb, then its conditions
        st = None
        for j in range(a, b + 1):
            l = lines[j] if j < n else ""
            m = VERB.match(l) if j < b and act(l) else None
            if st and (j >= b or m or not l.strip() or not act(l) and not l.lstrip().startswith("#")):
                s0, conds = st
                keys = {k for k, v in conds if k}
                if "sender_domains" in keys and not keys & {"authenticated", "hosts", "domains", "local_parts", "recipients", "encrypted"}:
                    for x in range(s0, j):
                        if act(lines[x]): out[x] = OFF % "anyone who names this sender domain could relay" + lines[x]
                st = None
            if m:
                rest = m.group(2).strip(); st = (j, [kv(rest)] if rest else [])
            elif st and j < b and act(l): st[1].append(kv(l))
    if sc == "authenticators":
        body = range(a + 1, b); drv = next((kv(lines[j])[1] for j in body if act(lines[j]) and kv(lines[j])[0] == "driver"), "")
        if drv.strip().lower() == "plaintext":
            for j in body:
                k, v = kv(lines[j]) if act(lines[j]) else (None, None)
                if k == "server_condition" and not v.endswith("\\") and truth(v): out[j] = OFF % "it let every password in" + lines[j]
    if sc == "transports":
        for j in range(a, b):
            k, v = kv(lines[j]) if act(lines[j]) else (None, None)
            if k == "mode" and re.fullmatch(r"0?[0-7]{3}", v or "") and int(v, 8) & 0o007:
                out[j] = re.sub(r"(=\s*)" + re.escape(v), lambda m: m.group(1) + "0%o" % (int(v, 8) & 0o770), lines[j], count=1)
    if sc == "routers":
        body = range(a + 1, b); ks = {kv(lines[j])[0]: kv(lines[j])[1] for j in body if act(lines[j]) and kv(lines[j])[0]}
        uns = any(act(lines[j]) and lines[j].strip().lower() in ("unseen", "unseen = true", "unseen = yes", "unseen=true") for j in body) or (ks.get("unseen", "").lower() in ("true", "yes"))
        if uns and ks.get("data"):
            far = [x for x in re.findall(r"[\w.+-]+@([\w.-]+)", ks["data"]) if x.lower() not in local]
            if far: reports.append("router %s (%s) sends a copy of mail (unseen) to %s - check it against the README" % (name, path, ks["data"]))
if mode == "scan": print("\n".join(reports))
else: sys.stdout.write("\n".join(out))
PY
}
# motion_plain FILE...: motion takes "name value", "name=value" and quotes around the value; the first form of each, line for line.
motion_plain() {
  awk '/^[ \t]*([#;]|$)/ { print; next }
    { ind = $0; sub(/[^ \t].*/, "", ind); t = substr($0, length(ind) + 1); k = t; sub(/[ \t=].*/, "", k); s = substr(t, length(k) + 1); v = s; sub(/^[ \t=]+/, "", v); sep = substr(s, 1, length(s) - length(v)); sub(/[ \t\r]+$/, "", v)
      q = (v ~ /^".*"$/ || v ~ /^\047.*\047$/) && length(v) > 1
      if (tolower(k) ~ /^(on_.*|webcontrol_(localhost|parms|cors_header)|stream_(auth_method|authentication|localhost|port)|setup_mode|camera|camera_dir|thread|(movie_)?extpipe|log_level|log_?file|target_dir)$/ && (q || sep ~ /=/)) print ind k " " (q ? substr(v, 2, length(v) - 2) : v); else print }' "$@"
}
# motion (/etc/motion/motion.conf and the camera files it reads), to stdout. $1 the file.
#  - webcontrol_localhost on and webcontrol_parms 0: the web control page answers only this machine and offers no
#    settings to change (motion's own defaults); webcontrol_cors_header is commented out (other sites could drive it);
#  - stream_auth_method 1 (basic) or 0 becomes 2 (digest) when a stream_authentication login is set;
#  - on_* event commands that run a program from no package are commented out (motion runs them for every event);
#  - a "camera" line that reads a hidden file (a name starting with ".") is commented out: a camera nobody set up.
# target_dir, stream_port, stream_localhost and the login itself stay.
motion_stream() {
  local l k v p raw
  local auth; auth=$(grep -Ei '^[[:space:]]*stream_authentication[[:space:]]+[^[:space:]]' <(motion_plain "$1") | head -1)
  while IFS= read -r l <&3; do IFS= read -r raw <&4
    if [[ $l =~ ^[[:space:]]*([#\;]|$) ]]; then printf '%s\n' "$raw"; continue; fi
    k=$(awk '{print tolower($1)}' <<<"$l"); v=$(awk '{print $2}' <<<"$l")
    case $k in
      webcontrol_localhost) [[ ${v,,} == on ]] || { printf '%s\n' "webcontrol_localhost on"; continue; } ;;
      webcontrol_parms) [[ $v == 0 ]] || { printf '%s\n' "webcontrol_parms 0"; continue; } ;;
      webcontrol_cors_header) printf '# disabled by cp scripts (lets other web sites use the control page): %s\n' "$raw"; continue ;;
      stream_auth_method) [[ -n $auth && $v != 2 ]] && { printf '%s\n' "stream_auth_method 2"; continue; } ;;
      on_*)
        p=$(cmd_program "$(sed -E 's/^[[:space:]]*[^[:space:]]+[[:space:]]*//' <<<"$l")")
        if [[ $p == /* ]] && { [[ ! -e $p ]] || ! is_pkg_file "$p"; }; then
          printf '# disabled by cp scripts (runs a program from no package): %s\n' "$raw"; continue; fi
        if [[ -n $(prog_bad_why "" "$l") ]]; then printf '# disabled by cp scripts (opens a listener or a shell, or downloads and runs something): %s\n' "$raw"; continue; fi ;;
      camera)
        [[ $(basename "$v") == .* ]] && { printf '# disabled by cp scripts (camera read from a hidden file): %s\n' "$raw"; continue; } ;;
    esac
    printf '%s\n' "$raw"
  done 3< <(motion_plain "$1") 4< <(awk 1 "$1")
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
  # the Ice port (-p in the ice= line) open in the config: its address stays (listen_stays)
  local ik=no ip; ip=$(grep -iE '^[[:space:]]*ice[[:space:]]*=' "$1" | tail -1 | grep -oE -- '-p[[:space:]]+[0-9]+' | grep -oE '[0-9]+$')
  [[ -n $ip ]] && STDERR=1 listen_stays "Mumble server Ice" "$ip" ice "$1" && ik=yes
  awk -v secret="$2" -v maxusers="${MURMUR_USERS:-100}" -v reg="${MURMUR_REGISTER:-no}" -v ik="$ik" '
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
      if (k == "ice" && ik == "yes") { ice = 1; print; next }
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

# tinyproxy_stream FILE [LAN]: see the settings list further up. Allow with a /0 is every address, and so is a file with
# no Allow and no Deny line at all: with TINYPROXY_ALLOW empty this machine gets the Allow lines, and with LAN "yes" (the
# README requires tinyproxy) the private networks too. An Upstream for one domain, "none", or one at this machine or a
# private address stays (tinyproxy_upstreams lists it). User and Group change only when they are root or missing.
TINYPROXY_AWK='function near(l,   a) { split(l, a, /[ \t]+/); if (l ~ /[ \t]"?(\*|0\.0\.0\.0\/0(\.0\.0\.0)?|::\/0)"?[ \t]*$/ && tolower(a[2]) != "none") return 0; return l ~ /[ \t]"?\.?[A-Za-z0-9.*\/-]+"?[ \t]*$/ && NF >= 4 || l ~ /"[ \t]*$/ && NF >= 3 || tolower(a[2]) == "none" || l ~ /[ \t@](127\.[0-9.]+|localhost|10\.[0-9.]+|192\.168\.[0-9.]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9.]+|\[::1\]):[0-9]+/ }
    function trimmed(l) { sub(/^[ \t]+/, "", l); return l }'
# tinyproxy_logfile CONF: the log file its LogFile line names (the last one).
tinyproxy_logfile() { awk 'tolower($1) == "logfile" { v = $2; gsub(/"/, "", v); f = v } END { if (f != "") print f }' "$1"; }
# tinyproxy_logmode CONF: a log others may write to is closed to them (only its owner writes it).
tinyproxy_logmode() {
  local lf m; lf=$(tinyproxy_logfile "$1"); [[ -f $lf ]] || return 0
  m=$(stat -Lc %a "$lf" 2>/dev/null || stat -Lf %Lp "$lf" 2>/dev/null)
  [[ $m =~ ^[0-7]+$ ]] && (( 8#$m & 8#022 )) && fix "chmod go-w $lf (the tinyproxy log was mode $m: only its owner writes it)" chmod go-w "$lf"
  return 0
}
tinyproxy_upstreams() { awk "$TINYPROXY_AWK"' tolower($1) == "upstream" && near(trimmed($0)) { print trimmed($0) }' "$1"; }
# TINYPROXY_MAX_CLIENTS and TINYPROXY_TIMEOUT (the README's numbers): a higher value, or none, comes down to them.
# TP_ACCOUNT: the account that replaces root in User and Group (tinyproxy on Linux, nobody on FreeBSD).
tinyproxy_stream() {
  awk -v allow="${TINYPROXY_ALLOW[*]:-}" -v upkeep="${TINYPROXY_UPSTREAM_KEEP:-no}" -v lan="${2:-no}" -v acct="${TP_ACCOUNT:-tinyproxy}" \
      -v mc="${TINYPROXY_MAX_CLIENTS:-}" -v to="${TINYPROXY_TIMEOUT:-}" -v cports="${TINYPROXY_CONNECT_PORTS:-443 563}" "$TINYPROXY_AWK"'
    BEGIN { n = split(allow, A, " "); for (i = 1; i <= n; i++) WANT[A[i]] = 1; if (n) { WANT["127.0.0.1"] = 1; WANT["::1"] = 1 }
      if (mc !~ /^[1-9][0-9]*$/) mc = ""; if (to !~ /^[1-9][0-9]*$/) to = ""
      ncp = 0; m = split(cports, T, " "); for (i = 1; i <= m; i++) if (T[i] ~ /^[1-9][0-9]*$/ && T[i] + 0 <= 65535 && !(T[i] in OKP)) { OKP[T[i]] = 1; CPL[++ncp] = T[i] }
      if (!ncp) { OKP["443"] = 1; OKP["563"] = 1; CPL[1] = "443"; CPL[2] = "563"; ncp = 2 } }
    function off(l) { print "# disabled by cp scripts: " l }
    function want(a) { if (!(a in HAVE)) { print "Allow " a; HAVE[a] = 1 } }
    /^[ \t]*#/ || /^[ \t]*$/ { print; next }
    { k = tolower($1) }
    k == "upstream" && tolower(upkeep) != "yes" && !near(trimmed($0)) { off($0); next }
    # A directive that takes one value is written once: a later copy is commented out (tinyproxy keeps the last one).
    k ~ /^(xtinyproxy|disableviaheader|user|group|loglevel|maxclients|timeout)$/ && (k in ONE) { off($0); next }
    k ~ /^(xtinyproxy|disableviaheader|user|group|loglevel|maxclients|timeout)$/ { ONE[k] = 1 }
    k == "maxclients" && mc != "" { v = $2; gsub(/"/, "", v); if (v !~ /^[0-9]+$/ || v + 0 < 1 || v + 0 > mc + 0) { print "MaxClients " mc; next } }
    k == "timeout" && to != "" { v = $2; gsub(/"/, "", v); if (v !~ /^[0-9]+$/ || v + 0 < 1 || v + 0 > to + 0) { print "Timeout " to; next } }
    k == "xtinyproxy" { print "XTinyproxy No"; next }
    k == "disableviaheader" { print "DisableViaHeader Yes"; via = 1; next }
    k == "user" && $2 ~ /^"?(root|0)"?$/ { print "User " acct; next }
    k == "group" && $2 ~ /^"?(root|0|wheel)"?$/ { print "Group " acct; next }
    k == "loglevel" && tolower($2) ~ /^(critical|error|warning|notice)$/ { print "LogLevel Connect"; next }
    k == "connectport" { if (($2 in OKP) && !($2 in CP)) { CP[$2] = 1; print } else off($0); next }
    k == "deny" { deny = 1 }
    k == "allow" {
      if (n) { if ($2 in WANT && !($2 in HAVE)) { HAVE[$2] = 1; print } else off($0); next }
      if ($2 ~ /\/0+$/) { off($0); cut = 1; next }
      HAVE[$2] = 1; any = 1; print; next
    }
    { print }
    END {
      if (!("user" in ONE)) print "User " acct
      if (!("group" in ONE)) print "Group " acct
      if (mc != "" && !("maxclients" in ONE)) print "MaxClients " mc
      if (to != "" && !("timeout" in ONE)) print "Timeout " to
      if (!via) print "DisableViaHeader Yes"
      for (i = 1; i <= ncp; i++) if (!(CPL[i] in CP)) print "ConnectPort " CPL[i]
      for (i = 1; i <= n; i++) want(A[i])
      if (n) want("127.0.0.1")
      if (!n && (cut || (!any && !deny))) {
        want("127.0.0.1"); want("::1")
        if (lan == "yes") { want("10.0.0.0/8"); want("172.16.0.0/12"); want("192.168.0.0/16") } }
    }' "$1"
}

# rsyncd.conf(5) hardening, shared by Linux (110-apps-desktop.sh) and FreeBSD (freebsd/110-apps-desktop.sh).
# rsyncd_stream CONF prints CONF with: a module that offers / or a system folder (not in RSYNC_MODULES_KEEP) commented
# out whole; pre-xfer/post-xfer/early exec lines that run a program from no package commented out; uid/gid root
# replaced by the owner/group of the module's path (nobody/nogroup when that is root), except in a module that asks for
# a password or names its hosts when only root can read (or, not read only, write) its folder: a backup module would
# lose its access (then uid = root above the modules stays too, and every other module gets its own account); use chroot, strict modes and
# transfer logging yes in every module; RSYNC_HOSTS_ALLOW (the README's network) as "hosts allow" in every module;
# with RSYNC_LIST="no" (default) "list = no", so the module names are not shown to anyone who asks.
# rsyncd_files FILE: FILE and the files its &include and &merge lines read (a folder: its *.inc, or *.conf for &include).
rsyncd_files() {
  local f k x q=("$1") seen=" " g
  while (( ${#q[@]} )); do
    f=${q[0]}; q=("${q[@]:1}"); [[ -f $f && $seen != *" $f "* ]] || continue
    seen+="$f "; echo "$f"
    while read -r k x; do
      if [[ -d $x ]]; then g=conf; [[ $k == "&merge" ]] && g=inc; for x in "$x"/*."$g"; do q+=("$x"); done; else q+=("$x"); fi
    done < <(sed -nE 's/^[[:space:]]*(&include|&merge)[[:space:]]+(\/[^[:space:]]+).*/\1 \2/p' "$f")
  done
}
# rsync_prog_bad PROGRAM: an exec program from no package, and not one the README keeps (RSYNC_EXEC_KEEP: its path).
rsync_prog_bad() { local k; [[ -e $1 ]] || return 1; is_pkg_file "$1" && return 1; for k in "${RSYNC_EXEC_KEEP[@]}"; do [[ $1 == "$k" ]] && return 1; done; return 0; }
# rsyncd_notes FILE...: what is only reported, one line each (the README decides): a wildcard in "auth users" (any name in
# the secrets file gets in), an upload module whose "refuse options" leaves deleting allowed, "max connections = 0" (no limit),
# and a module that a later file defines again with other values (rsync takes the later ones).
rsyncd_notes() {
  awk 'function low(x) { return tolower(x) }
    function out() { if (s != "" && !ro_set) rw = grw
      if (s != "" && rw && ref != "" && low(ref) !~ /(^|[ \t])(delete|-?-?del)/) print "module [" s "] in " F ": clients may upload and delete (refuse options = " ref " does not refuse delete)"
      ref = ""; rw = 0; ro_set = 0 }
    FNR == 1 { out(); s = ""; F = FILENAME }
    /^[ \t]*[#;]/ || NF == 0 { next }
    /^[ \t]*\[/ { out(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); n[s]++; next }
    { i = index($0, "="); if (!i) next; k = low(substr($0, 1, i - 1)); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k); v = substr($0, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", v) }
    k == "auth users" && v ~ /(^|[ ,])[^ ,:]*[*?[][^ ,]*/ { print "module [" s "] in " F ": auth users has a wildcard (" v "): every name in the secrets file gets in - name the README'"'"'s users" }
    k == "max connections" && v == "0" { print (s == "" ? "" : "module [" s "] in ") F ": max connections = 0, no limit on clients - set the README'"'"'s number (README_SETTINGS)" }
    k == "refuse options" { ref = v }
    k == "read only" { x = (low(v) ~ /^(no|false|0)$/); if (s == "") grw = x; else { rw = x; ro_set = 1 } }
    s != "" { if ((s, k) in V && V[s, k] != v && W[s, k] != F) print "module [" s "] is defined again in " F ": " k " = " v " there replaces " V[s, k] " of " W[s, k]; V[s, k] = v; W[s, k] = F }
    END { out() }' "$@"
}
# unit_weak_dropins UNIT: "FILE<tab>LINE" for each line of a drop-in in /etc or /run that turns off a protection the unit itself
# sets (ProtectSystem=full, NoNewPrivileges=on ... set to no, false, 0 or nothing there). The service runs as before without it.
UNIT_GUARDS='ProtectSystem|ProtectHome|NoNewPrivileges|PrivateTmp|PrivateDevices|ProtectKernelTunables|ProtectKernelModules|ProtectKernelLogs|ProtectControlGroups|ProtectClock|ProtectHostname|RestrictSUIDSGID|RestrictRealtime|LockPersonality|MemoryDenyWriteExecute'
unit_weak_dropins() {
  local u=${1%.service}.service m f d
  for m in /etc/systemd/system/$u /run/systemd/system/$u /usr/local/lib/systemd/system/$u /usr/lib/systemd/system/$u /lib/systemd/system/$u; do [[ -f $m ]] && break; done
  [[ -f $m ]] || return 0
  for d in /etc/systemd/system/$u.d /run/systemd/system/$u.d; do
    for f in "$d"/*.conf; do
      [[ -f $f ]] && ! is_protected_path "$f" || continue
      GUARDS=$UNIT_GUARDS awk -v F="$f" 'BEGIN { re = "^(" ENVIRON["GUARDS"] ")$" }
        function kv(l) { if (l ~ /^[ \t]*[#;]/ || index(l, "=") == 0) return 0; K = l; sub(/[ \t]*=.*/, "", K); gsub(/^[ \t]+/, "", K); V = l; sub(/^[^=]*=[ \t]*/, "", V); gsub(/[ \t]+$/, "", V); return K ~ re }
        function off(v) { v = tolower(v); return v == "" || v ~ /^(no|false|0|off)$/ }
        FNR == NR { if (kv($0) && !off(V)) U[K] = 1; next }
        kv($0) && (K in U) && off(V) { print F "\t" $0 }' "$m" "$f"
    done
  done
}
rsyncd_stream() { # conf -> stdout
  local bad="" p
  while read -r p; do rsync_prog_bad "$p" && bad+=" $p"; done < <(grep -Ei '^[[:space:]]*(pre-xfer|post-xfer|early) exec[[:space:]]*=' "$1" | grep -oE '/[^[:space:]"'"'"';]+')
  local owners="" sec path lim rootkeep=" "
  while IFS=$'\t' read -r sec path lim; do
    # find -L: a folder reached through a link counts too
    [[ -n $lim && -d $path && ${sec} != *[[:space:]]* ]] &&
      [[ $lim == write || -n $(find -L "$path" -xdev \( -type d ! -perm -0005 -o -type f ! -perm -0004 \) 2>/dev/null | head -1) ]] && [[ $(stat -c %u "$path" 2>/dev/null || stat -f %u "$path") == 0 || -n $(find -L "$path" -xdev ! -user "$(stat -Lc %u "$path" 2>/dev/null || stat -Lf %u "$path")" 2>/dev/null | head -1) ]] && rootkeep+="$sec "
    [[ -d $path ]] && owners+="$sec=$(stat -c %U "$path" 2>/dev/null || stat -f %Su "$path"):$(stat -c %G "$path" 2>/dev/null || stat -f %Sg "$path") "
  done < <(awk 'function out() { if (s != "" && p != "") print s "\t" p "\t" ((a && f) || h ? (rw ? "write" : "read") : ""); p = ""; a = f = h = 0; rw = grw }
    /^[ \t]*\[/ { out(); s=$0; gsub(/^[ \t]*\[|\][ \t]*$/,"",s); next } /^[ \t]*[#;]/ || !/=/ { next }
    { k = tolower($0); sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k); v=$0; sub(/^[^=]*=[ \t]*/,"",v); gsub(/[ \t]+$/,"",v) }
    k == "read only" { rw = (tolower(v) ~ /^(no|false|0)$/); if (s == "") grw = rw }
    k == "path" { p = v } k == "auth users" && v != "" { a = 1 } k == "secrets file" && v != "" { f = 1 }
    k == "hosts allow" && v != "" && v !~ /(^|[ ,])(\*|(0\.0\.0\.0|::)\/0|0\/0)([ ,]|$)/ { h = 1 } END { out() }' "$1")
  awk -v bad=" $bad " -v keep=" ${RSYNC_MODULES_KEEP[*]} " -v allow="${RSYNC_HOSTS_ALLOW:-}" -v list="${RSYNC_LIST:-no}" -v owners=" $owners " -v rootkeep="$rootkeep" '
    function low(x) { return tolower(x) }
    function owner(s, w,  i, j, o) { i = index(owners, " " s "="); if (!i) return ""; o = substr(owners, i + length(s) + 2); j = index(o, " "); o = substr(o, 1, j - 1)
                                     split(o, a, ":"); return w == "u" ? a[1] : a[2] }
    function account(w,   o) { o = owner(sec, w == "uid" ? "u" : "g"); return (o == "" || o == "root") ? (w == "uid" ? "nobody" : "nogroup") : o }
    # openmode MODES: an incoming chmod list ("D2777,F666", "Fo+w") that gives others write and does not take it back
    function openmode(v,   a, m, i, w, x) { m = split(v, a, ","); w = 0
      for (i = 1; i <= m; i++) { x = a[i]; sub(/^[DF]/, "", x)
        if (x ~ /^[0-7]+$/) w = (substr(x, length(x), 1) ~ /[2367]/)
        else if (x ~ /^[ugoa]*[-+=][rwxXst]*$/ && x ~ /w/ && (x ~ /^[^-+=]*[oa]/ || x ~ /^[-+=]/)) w = (x !~ /-/) }
      return w }
    function flush(  i, k, need, x) {
      if (sec == "") { for (i = 1; i <= n; i++) print buf[i]; n = 0; mungei = 0; return }
      if (mungei && (mro || (gro && !(("read only") in seen)))) { x = buf[mungei]; sub(/=.*/, "= yes", x); buf[mungei] = x }
      drop = (path ~ /^\/(etc|root|boot|usr|var|bin|sbin|lib|lib64|proc|sys|dev|home)?\/?$/ && index(keep, " " sec " ") == 0)
      for (i = 1; i <= n; i++) print (drop && buf[i] !~ /^[ \t]*$/ ? "# disabled by cp scripts (module offers a system folder): " buf[i] : buf[i])
      if (!drop) {
        split("use chroot|strict modes|transfer logging", need, "|")
        for (k = 1; k <= 3; k++) if (!(need[k] in seen)) print "    " need[k] " = yes"
        if (allow != "" && !("hosts allow" in seen)) print "    hosts allow = " allow
        if (low(list) == "no" && !("list" in seen)) print "    list = no"
        # uid = root above the modules stayed for the one that needs it: the others get their own account
        if (!index(rootkeep, " " sec " ")) { if (groot["uid"] && !("uid" in seen)) print "    uid = " account("uid"); if (groot["gid"] && !("gid" in seen)) print "    gid = " account("gid") }
      }
      n = 0; delete seen; mungei = 0; mro = 0
    }
    # what is added to a module goes above the line that reads other files
    /^[ \t]*&(include|merge)[ \t]/ { flush(); sec = path = ""; print; next }
    /^[ \t]*\[/ { flush(); sec = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", sec); path = ""; buf[++n] = $0; next }
    /^[ \t]*[#;]/ || !/=/ { buf[++n] = $0; next }
    { k = $0; sub(/=.*/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/[ \t]+/, " ", k); k = low(k)
      v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/[ \t]+$/, "", v); ind = $0; sub(/[^ \t].*$/, "", ind)
      if (k == "path") path = v
      if (k ~ /^(pre-xfer|post-xfer|early) exec$/) { p = v; if (match(p, /\/[^ \t"\047;]+/) && index(bad, " " substr(p, RSTART, RLENGTH) " ")) { buf[++n] = "# disabled by cp scripts (program from no package): " $0; next } }
      if (sec != "") seen[k] = 1
      if ((k == "use chroot" || k == "strict modes" || k == "transfer logging") && low(v) !~ /^(yes|true|1)$/) { buf[++n] = ind k " = yes"; next }   # a global "no" (also from a merged file) too
      # incoming chmod that lets others write what clients upload: others lose write after the given modes
      if (k == "incoming chmod" && openmode(v)) { buf[++n] = ind k " = " v ",o-w"; next }
      if (k == "read only") { if (sec == "") gro = (low(v) ~ /^(no|false|0)$/); else mro = (low(v) ~ /^(no|false|0)$/) }
      # munge symlinks = no where clients upload: a link they send leads anywhere on this machine
      if (sec != "" && k == "munge symlinks" && low(v) ~ /^(no|false|0)$/) { mungei = n + 1 }
      if (sec != "" && k == "hosts allow" && allow != "" && v != allow) { buf[++n] = ind "hosts allow = " allow; next }
      if (sec != "" && k == "list" && low(list) == "no" && low(v) !~ /^(no|false|0)$/) { buf[++n] = ind "list = no"; next }
      if ((k == "uid" || k == "gid") && low(v) ~ /^(root|0)$/ && (sec == "" ? rootkeep == " " : !index(rootkeep, " " sec " "))) {
        if (sec == "") groot[k] = 1   # every module has worked as root: each gets the account of its own folder
        buf[++n] = ind k " = " account(k); next }
      if (sec == "" && (k == "uid" || k == "gid")) groot[k] = (low(v) ~ /^(root|0)$/)
      buf[++n] = $0 }
    END { flush() }' "$1"
}

# chrony files, to stdout. $1 the file, $2 chronyd's account. Its words may be in capitals, and "allow", "allow all",
# "allow 0/0" all mean every address. A README list that lets everyone in leaves the allow lines as they are.
chrony_stream() {
  awk -v su="$2" -v allow="${CHRONY_ALLOW[*]:-}" -v servers="${CHRONY_SERVERS[*]:-}" -v keeplocal="${CHRONY_LOCAL_KEEP:-no}" '
    function dis(why) { print "# disabled by cp scripts (" why "): " $0 }
    function every(a) { return a ~ /^0(\.0)*\/[0-7]$/ || a ~ /^::0?\/[0-6]$/ }
    BEGIN { na = split(allow, A, " "); ns = split(servers, S, " "); for (i = 1; i <= ns; i++) SV[S[i]] = 1
      for (i = na; i > 0; i--) if (every(A[i]) || tolower(A[i]) ~ /^(all|any|\*)$/) na = 0 }
    /^[ \t]*[#!;%]/ || NF == 0 { print; next }
    { k = tolower($1); w = tolower($2) }
    k == "user" { if ($2 != su && su != "") { print "user " su; next } }
    k == "cmdallow" { if (!(w ~ /^(127\.0\.0\.1(\/32)?|::1(\/128)?|localhost)$/)) { dis("chronyc commands only from this machine"); next } }
    k == "bindcmdaddress" { if (!($2 ~ /^(127\.0\.0\.1|::1|\/.*)$/)) { dis("command port on the loopback address only"); next } }
    k == "local" { if (tolower(keeplocal) != "yes") { dis("no local reference clock"); next } }
    k == "allow" && na { a = w == "all" ? $3 : $2; if (a == "" || every(a)) {
        print "# disabled by cp scripts (README networks only): " $0; for (i = 1; i <= na && !given; i++) print "allow " A[i]; given = 1; next } }
    (k == "server" || k == "pool" || k == "peer") && ns { if (!($2 in SV) && $2 !~ /(^|\.)pool\.ntp\.org$/) { dis("time server the README does not name"); next } }
    k == "noclientlog" { dis("clients are neither recorded nor limited"); next }
    k == "authselectmode" && w == "ignore" { dis("servers with a key are not preferred"); next }
    { print }' "$1"
}

# dnsmasq files, to stdout. $1 the file, $2 its programs from no package, $3 this machine's addresses, $4 the account it
# should have (dnsmasq). dnsmasq takes a value in quotes too, and a number for the account.
dnsmasq_stream() {
  awk -v bad=" $2 " -v own=" $3 " -v acct="${4:-dnsmasq}" -v troot="${DNSMASQ_TFTP_ROOT:-}" -v servers="${DNSMASQ_SERVERS[*]:-}" '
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
      sub(/[ \t]+$/, "", v); q = v; sub(/[ \t]+#.*$/, "", q); gsub(/"/, "", q) }
    k == "user" && q ~ /^(root|toor|0)$/ { print "user=" acct; next }
    k == "group" && q ~ /^(root|wheel|0)$/ { print "# disabled by cp scripts (the group of root): " line; next }
    k == "conf-script" { p = v; sub(/[ \t].*/, "", p); if (index(bad, " " p " ")) { print "# disabled by cp scripts (settings from a program that no package installed): " line; next } }
    k == "log-facility" && q ~ /^\// && q !~ /^\/var\/log\// { print "log-facility=/var/log/dnsmasq.log"; next }
    (k == "dhcp-script" || k == "dhcp-luascript") && index(bad, " " v " ") { print "# disabled by cp scripts (runs a program from no package as root): " line; next }
    k == "address" && addr_bad(v) { print "# disabled by cp scripts (answer to an outside address): " line; next }
    k == "tftp-root" && troot != "" && (v == "/" || v ~ /^\/,/) { print "tftp-root=" troot; next }
    k == "server" && ns && v !~ /^\// { if (!sdone) { for (i = 1; i <= ns; i++) print "server=" sv[i]; sdone = 1 } next }
    { print }' "$1"
}
# dnsmasq_progs FILE: the programs its dhcp-script, dhcp-luascript and conf-script lines run, as they are written.
dnsmasq_progs() { awk '/^[ \t]*#/ {next} /^[ \t]*(dhcp-(lua)?script|conf-script)[ \t]*=/ { v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t].*/, "", v); print v }' "$1"; }

# PostgreSQL (110-apps-desktop.sh). pg_conf_get FILE KEY: the last active value, quotes removed ("key value" without "=" counts).
pg_conf_get() { awk -v k="$2" '{l=$0; sub(/#.*/,"",l)} tolower(l) ~ "^[ \t]*" k "([ \t]*=|[ \t]+[^ \t=])" {v=l; sub(/^[ \t]*[A-Za-z_.]+[ \t]*=?[ \t]*/,"",v); gsub(/^[ \t'"'"']+|[ \t'"'"']+$/,"",v)} END{print v}' "$1" 2>/dev/null; }
# pg_conf_set FILE KEY VALUE: every active line for KEY set; added at the end when there is none.
pg_conf_set() {
  if grep -Eiq "^[[:space:]]*$2([[:space:]]*=|[[:space:]]+[^[:space:]=])" "$1"; then sed -Ei "s|^[[:space:]]*$2([[:space:]]*=\|[[:space:]]+[^[:space:]=]).*|$2 = $3|I" "$1"
  else nl_end "$1"; printf '%s = %s\t# cp-linux-hardening\n' "$2" "$3" >>"$1"; fi
}
# pg_conf_files VERSION CLUSTER DATADIR: every file with settings the server reads: postgresql.conf, what it includes, and
# postgresql.auto.conf (ALTER SYSTEM), which wins.
pg_conf_files() {
  local d=/etc/postgresql/$1/$2 k v f
  echo "$d/postgresql.conf"
  while read -r k v; do
    v=$(sed -E "s/^=?[[:space:]]*'?//; s/'?[[:space:]]*(#.*)?$//" <<<"$v"); [[ $v == /* ]] || v=$d/$v
    if [[ ${k,,} == include_dir ]]; then for f in "$v"/*.conf; do [[ -f $f ]] && echo "$f"; done; elif [[ -f $v ]]; then echo "$v"; fi
  done < <(grep -Ei '^[[:space:]]*include(_dir|_if_exists)?[[:space:]=]' "$d/postgresql.conf" | sed -E 's/^([[:space:]]*[a-zA-Z_]+)=/\1 =/')
  [[ -f $3/postgresql.auto.conf ]] && echo "$3/postgresql.auto.conf"
  return 0
}
# pg_conf_todo FILE...: "key='value'" for each setting that some file weakens (or, for log_connections, that none sets).
# listen_addresses stays when PG_NETWORK="yes" or listen_stays keeps it (the config opens the server's port, for one).
pg_conf_todo() {
  local f v la="" pe="" lc="" port=5432
  for f in "$@"; do v=$(pg_conf_get "$f" port); [[ $v =~ ^[0-9]+$ ]] && port=$v; done
  for f in "$@"; do
    v=$(pg_conf_get "$f" listen_addresses); [[ ${PG_NETWORK:-no} == [Yy][Ee][Ss] || $v == localhost || $v == 127.0.0.1 || -z $v ]] || la="listen_addresses='localhost'"
    v=$(pg_conf_get "$f" password_encryption); [[ ${v,,} == scram-sha-256 || -z $v ]] || pe="password_encryption='scram-sha-256'"
    v=$(pg_conf_get "$f" log_connections); [[ -z $v ]] || { [[ ${v,,} =~ ^(on|true|yes|1)$ ]] && [[ $lc != bad ]] && lc=on || lc=bad; }
  done
  [[ -n $la ]] && STDERR=1 listen_stays PostgreSQL "$port" listen_addresses "$1" && la=""
  [[ -n $la ]] && echo "$la"; [[ -n $pe ]] && echo "$pe"; [[ $lc == on ]] || echo "log_connections=on"
}
# pg_cmd_program LINE: the program an archive_command/restore_command line runs ("" for an empty or shell-only one).
pg_cmd_program() {
  local v; v=$(sed -E "s/^[[:space:]]*[a-zA-Z_]+[[:space:]]*=?[[:space:]]*//; s/^'//; s/'[[:space:]]*(#.*)?$//" <<<"$1")
  v=${v%%[[:space:]]*}; [[ $v == /* ]] && echo "$v"
}
# pg_comment_cmd FILE PROG: comment out the archive_command/restore_command lines that run PROG.
pg_comment_cmd() {
  local t; t=$(mktemp) || return 1
  awk -v p="$2" '/^[ \t]*(archive|restore)_command[ \t]*[= \t]/ && index($0, p) {print "# " $0 "   # cp-linux-hardening"; next} {print}' "$1" >"$t" &&
    put_back "$t" "$1" || { rm -f "$t"; false; }
}
# pg_hba_scan FILE yes|"" [METHOD]: the active host/hostssl/hostnossl lines with "trust" (network clients let in without a
# password); with METHOD the whole file, that word in place of trust. The method is the field after the address, or after a
# separate netmask; it may be quoted, and options or a comment may follow. "yes" leaves the lines for this machine alone.
pg_hba_scan() {
  awk -v loop="$2" -v new="${3:-}" '
    { c = $0; sub(/#.*/, "", c); n = split(c, a, /[ \t]+/); o = (a[1] == "") ; hit = 0
      if (a[1 + o] ~ /^host(ssl|nossl|gssenc|nogssenc)?$/ && n >= 5 + o) {
        i = 5; if (a[5 + o] ~ /^[0-9a-fA-F:.]+$/ && a[5 + o] ~ /[.:]/) i = 6
        m = a[i + o]; gsub(/"/, "", m); w = a[4 + o]; gsub(/"/, "", w)
        hit = (m == "trust" && !(loop == "yes" && w ~ /^(127\.[0-9.]+(\/(32|8))?|::1(\/128)?|localhost|samehost)$/)) } }
    new == "" { if (hit) print; next }
    !hit { print; next }
    { r = $0; pre = ""; for (j = 1; j < i; j++) { match(r, /^[ \t]*[^ \t]+/); pre = pre substr(r, 1, RLENGTH); r = substr(r, RLENGTH + 1) }
      match(r, /^[ \t]*/); pre = pre substr(r, 1, RLENGTH); r = substr(r, RLENGTH + 1); sub(/^"?trust"?/, new, r); print pre r }' "$1" 2>/dev/null
}
pg_hba_trust_lines() { pg_hba_scan "$1" "${2:-}"; }             # FILE ["yes": not the lines for this machine]
pg_hba_fix_stream() { pg_hba_scan "$1" "${3:-}" "${2:-scram-sha-256}"; }   # FILE [METHOD] ["yes"]
# pg_logins PORT OWNER: "none|md5|scram NAME" per role that may sign in, by how its password is stored; fails when the server does
# not answer.
pg_logins() {
  (cd / && runuser -u "$2" -- psql -p "$1" -d postgres -AtXqc "SELECT CASE WHEN rolpassword IS NULL THEN 'none ' WHEN rolpassword LIKE 'md5%' THEN 'md5 ' ELSE 'scram ' END || rolname FROM pg_authid WHERE rolcanlogin ORDER BY 1" 2>/dev/null)
}
pg_apply() { # version cluster method "yes"|"" "FILE..." key=value ... ; files with settings are given one per line
  local ver=$1 clu=$2 meth=$3 loop=$4 kv k f hit d=/etc/postgresql/$1/$2 t files; mapfile -t files <<<"$5"; shift 5
  undo_save "$d/pg_hba.conf" "${files[@]}" || return 1
  for f in "$d/pg_hba.conf" "${files[@]}"; do backup_file "$f"; done
  for kv in "$@"; do
    k=${kv%%=*}; hit=0
    for f in "${files[@]}"; do [[ -n $(pg_conf_get "$f" "$k") ]] && { pg_conf_set "$f" "$k" "${kv#*=}"; hit=1; }; done
    (( hit )) || pg_conf_set "$d/postgresql.conf" "$k" "${kv#*=}"
  done
  t=$(mktemp) && pg_hba_fix_stream "$d/pg_hba.conf" "$meth" "$loop" >"$t" && put_back "$t" "$d/pg_hba.conf" || { rm -f "$t"; false; }
  pg_ctlcluster "$ver" "$clu" restart 2>/dev/null || systemctl restart "postgresql@$ver-$clu" 2>/dev/null
  sleep 2
  if ! pg_lsclusters -h 2>/dev/null | awk -v v="$ver" -v c="$clu" '$1==v && $2==c {print $4}' | grep -q online; then
    echo "PostgreSQL $ver/$clu did not come back up; restoring its files"
    undo_back "$d/pg_hba.conf" "${files[@]}"; pg_ctlcluster "$ver" "$clu" restart 2>/dev/null; return 1
  fi
  undo_drop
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


# squid (110-apps-desktop.sh). squid_files MAIN: MAIN and every file its include lines name.
squid_files() {
  local x; echo "$1"
  # shellcheck disable=SC2086
  for x in $(awk '$1 == "include" { for (i = 2; i <= NF && $i !~ /^#/; i++) print $i }' "$1"); do [[ -f $x ]] && echo "$x"; done
}
# squid_open_lines FILE [ALLFILE...]: "lineno:line" for each active http_access allow line that lets every client through: none of
# its acls limits who asks ("all", an src acl that holds 0.0.0.0/0 or ::/0, or a port, method or protocol acl). The acls come
# from ALLFILE (default: FILE). A line after "http_access deny !NAMES" is no longer open, when NAMES says who the clients are.
squid_open_lines() {
  local f=$1; shift; (( $# )) || set -- "$f"
  cat "$@" 2>/dev/null | awk -v F="$f" '
    $1 == "acl" { for (i = 4; i <= NF && $i !~ /^#/; i++) if ($3 == "src" && $i ~ /^(all|0\.0\.0\.0\/0(\.0\.0\.0)?|::\/0|0\/0)$/) O[$2] = 1; if ($3 ~ /^(port|method|proto)$/) O[$2] = 1
                  if ($3 ~ /^(src|arp|eui64|srcdomain|proxy_auth|proxy_auth_regex|ident|external|user_cert|ext_user)$/) who[$2] = 1 }
    END { O["all"] = 1; delete O["localnet"]
      while ((getline l < F) > 0) { n++; c = l; sub(/#.*/, "", c); k = split(c, a, /[ \t]+/); o = (a[1] == "")
        if (a[1 + o] == "http_access" && a[2 + o] == "deny" && a[3 + o] ~ /^!/ && a[4 + o] == "") { w = substr(a[3 + o], 2); if ((w in who) && !(w in O)) closed = 1 }
        if (closed || a[1 + o] != "http_access" || a[2 + o] != "allow") continue
        any = 0; lim = 0; for (i = 3 + o; i <= k; i++) if (a[i] != "") { any = 1; if (!(a[i] in O)) lim = 1 }
        if (any && !lim) print n ":" l } }'
}
# squid_helper_programs FILE: "lineno<TAB>program" for helper keys that hand requests to a program
# (url_rewrite_program, store_id_program, external_acl_type ... /path, auth_param ... program /path).
squid_helper_programs() {
  awk '/^[ \t]*#/ {next}
       $1 == "url_rewrite_program" || $1 == "store_id_program" || $1 == "redirect_program" || $1 == "storeurl_rewrite_program" { for (i = 2; i <= NF; i++) if ($i ~ /^\//) { print NR "\t" $i; break } ; next }
       $1 == "external_acl_type" || ($1 == "auth_param" && $3 == "program") { for (i = 3; i <= NF; i++) if ($i ~ /^\//) { print NR "\t" $i; break } }' "$1" 2>/dev/null
}
# squid_fix_stream FILE "LINENOS" [NET ALLOWED]: those lines commented out; "allow all" replaced by "allow localnet" when an
# active "acl localnet" exists and nothing else lets the network in (the README's clients keep working). NET and ALLOWED
# ("yes") say that another file has that acl, or that allow line.
squid_fix_stream() {
  awk -v lines=" $2 " -v net="${3:-}" -v alw="${4:-}" '
    BEGIN { localnet = (net == "yes"); allowln = (alw == "yes") }
    { all[NR] = $0 }
    /^[ \t]*acl[ \t]+localnet[ \t]/ { localnet = 1; def[NR] = 1 }
    /^[ \t]*http_access[ \t]+allow[ \t]+localnet([ \t]|$)/ { allowln = 1 }
    END {
      for (i = 1; i <= NR; i++) {
        l = all[i]
        if (index(lines, " " i " ")) {
          if (l ~ /^[ \t]*http_access[ \t]+allow[ \t]/ && localnet && !allowln && !done) {
            # squid refuses a name it has not read yet: the acl lines further down move up here
            for (j = i + 1; j <= NR; j++) if (j in def) { print all[j]; gone[j] = 1 }
            print "http_access allow localnet   # cp-linux-hardening (was: open to all)"; done = 1 }
          print "# disabled by cp scripts: " l
        } else if (!(i in gone)) print l
      }
    }' "$1"
}
# squid_last KEY FILE...: the value squid uses for a one-value directive (the last active line wins), "" when none sets it.
squid_last() {
  local k=$1; shift
  cat "$@" 2>/dev/null | awk -v k="$k" '{ c = $0; sub(/#.*/, "", c) } split(c, a, /[ \t]+/) && (a[1] == k || (a[1] == "" && a[2] == k)) {
    v = c; sub(/^[ \t]*[^ \t]+[ \t]*/, "", v); sub(/[ \t]+$/, "", v); last = v } END { print last }'
}
# squid_set_stream FILE KEY VALUE: every active "KEY ..." line set to "KEY VALUE" (the old line kept as a comment above).
squid_set_stream() {
  awk -v k="$2" -v v="$3" '{ c = $0; sub(/#.*/, "", c); n = split(c, a, /[ \t]+/); o = (a[1] == "") }
    n > o && a[1 + o] == k { print "# cp-linux-hardening (was): " $0; print k " " v; next } { print }' "$1"
}
# squid_tmp_logs FILE: "lineno<TAB>line" for active access_log, cache_log, cache_store_log and pid_filename lines whose file is
# under /tmp or /var/tmp (anyone may plant or read files there).
squid_tmp_logs() {
  awk '{ c = $0; sub(/#.*/, "", c); n = split(c, a, /[ \t]+/); o = (a[1] == "") }
    n > 1 + o && a[1 + o] ~ /^(access_log|cache_log|cache_store_log|pid_filename)$/ {
      p = a[2 + o]; sub(/^[a-z]+:/, "", p); if (p ~ /^\/(var\/)?tmp\//) print NR "\t" $0 }' "$1" 2>/dev/null
}
# squid_log_stream FILE "LINENOS": those log lines with their file moved to /var/log/squid (same name, same module and format).
squid_log_stream() {
  awk -v lines=" $2 " 'index(lines, " " NR " ") { c = $0; sub(/[ \t]*#.*/, "", c); n = split(c, a, /[ \t]+/); o = (a[1] == "")
      p = a[2 + o]; m = ""; if (match(p, /^[a-z]+:/)) { m = substr(p, 1, RLENGTH); p = substr(p, RLENGTH + 1) }
      b = p; sub(/.*\//, "", b); out = a[1 + o] " " m "/var/log/squid/" b; for (i = 3 + o; i <= n; i++) out = out " " a[i]
      print "# cp-linux-hardening (was): " $0; print out; next } { print }' "$1"
}
# squid_early_connect FILE ALLFILE...: "lineno<TAB>off|keep<TAB>line" for active "http_access allow" lines that name a CONNECT
# method acl and come before the "http_access deny CONNECT !SSL_ports" line of FILE (a tunnel past the port check). "off": its
# other acls only say who asks (src, src_as, proxy_auth, localnet, or none), so any client may tunnel to any port. "keep": one
# of them names where (port, dst, dstdomain, dstdom_regex, url_regex ...): it may be the one tunnel a README asks for.
squid_early_connect() {
  local f=$1; shift; (( $# )) || set -- "$f"
  cat "$@" 2>/dev/null | awk -v F="$f" '
    $1 == "acl" { T[$2] = $3; if ($3 == "method") for (i = 4; i <= NF; i++) if ($i == "CONNECT") C[$2] = 1 }
    END { C["CONNECT"] = 1
      while ((getline l < F) > 0) { n++; c = l; sub(/#.*/, "", c); k = split(c, a, /[ \t]+/); o = (a[1] == "")
        if (a[1 + o] != "http_access") continue
        if (a[2 + o] == "deny" && (a[3 + o] in C) && a[4 + o] ~ /^!/) { seen = 1; continue }
        if (seen || a[2 + o] != "allow") continue
        hit = 0; where = 0
        for (i = 3 + o; i <= k; i++) { x = a[i]; sub(/^!/, "", x); if (x == "") continue
          if (x in C) { hit = 1; continue }
          if (T[x] ~ /^(port|myport|myportname|dst|dstdomain|dstdom_regex|dst_as|url_regex|urlpath_regex|urllogin|ssl::server_name|ssl::server_name_regex|server_cert_fingerprint)$/) where = 1 }
        if (hit) print n "\t" (where ? "keep" : "off") "\t" l } }'
}
# squid_comment_stream FILE "LINENOS": those lines commented out.
squid_comment_stream() { awk -v lines=" $2 " 'index(lines, " " NR " ") { print "# disabled by cp scripts: " $0; next } { print }' "$1"; }
# squid_settings_plan MAIN [RESOLV]: what squid_settings_write would change in MAIN and the files it includes, one record a line:
#   set<TAB>KEY<TAB>VALUE<TAB>why          a one-value directive to set (SQUID_BODY_MAX for request_body_max_size)
#   log<TAB>FILE<TAB>LINENO<TAB>line       a log under /tmp or /var/tmp, moved to /var/log/squid
#   off<TAB>FILE<TAB>LINENO<TAB>line(why)  a line to comment out: an outside name server, an allow CONNECT before the port check
#   repl<TAB>FILE<TAB>LINENO<TAB>NEW<TAB>why  a line replaced by NEW (a dns_nameservers line keeps only its kept servers)
#   note<TAB>FILE<TAB>LINENO<TAB>what      reported only: an allow CONNECT that names where it goes, a server SQUID_DNS_KEEP keeps
# RESOLV (default /etc/resolv.conf): its name servers count as the system's own.
squid_settings_plan() {
  local main=$1 resolv=${2:-/etc/resolv.conf} f v k h n l a out sqr
  local bad='squid|[0-9]+\.[0-9]+|debian|ubuntu|mint|freebsd|linux'
  mapfile -t sqr < <(squid_files "$main")
  [[ $(squid_last httpd_suppress_version_string "${sqr[@]}") == on ]] || printf 'set\thttpd_suppress_version_string\ton\terror pages name the squid version\n'
  v=$(squid_last forwarded_for "${sqr[@]}"); [[ ${v:-on} == on || $v == transparent ]] && printf "set\tforwarded_for\tdelete\tweb sites are told each client's address\n"
  v=$(squid_last visible_hostname "${sqr[@]}")
  if [[ -n $v ]] && grep -qiE "$bad" <<<"$v"; then
    h=$(hostname -s 2>/dev/null); { [[ -z $h ]] || grep -qiE "$bad" <<<"$h"; } && h=proxy
    printf 'set\tvisible_hostname\t%s\tthe host name %s names the program or its release\n' "$h" "$v"
  fi
  v=$(squid_last request_body_max_size "${sqr[@]}")
  [[ $v =~ ^0+([[:space:]]*[A-Za-z]*)?$ ]] && printf 'set\trequest_body_max_size\t%s\trequest bodies of any size are taken\n' "${SQUID_BODY_MAX:-8 MB}"
  if ! grep -Eqs '^[[:space:]]*cache_peer[[:space:]]' "${sqr[@]}"; then
    for k in icp_port htcp_port; do
      v=$(squid_last "$k" "${sqr[@]}"); [[ -n $v && $v != 0 ]] && printf 'set\t%s\t0\tno cache_peer uses the %s (%s)\n' "$k" "$k" "$v"
    done
  fi
  local own; own=$(awk '$1 == "nameserver" { print $2 }' "$resolv" 2>/dev/null)
  for f in "${sqr[@]}"; do
    while IFS=$'\t' read -r n l; do printf 'log\t%s\t%s\t%s\n' "$f" "$n" "$l"; done < <(squid_tmp_logs "$f")
    while IFS=$'\t' read -r n how l; do
      if [[ $how == keep ]]; then printf 'note\t%s\t%s\t%s (it names where the tunnel goes, so it may be one the README asks for - left alone)\n' "$f" "$n" "$l"
      else printf 'off\t%s\t%s\t%s\n' "$f" "$n" "$l"; fi
    done < <(squid_early_connect "$f" "${sqr[@]}")
    while IFS=: read -r n l; do
      out="" keep="" kept=""; for a in $(sed -E 's/#.*//; s/^[[:space:]]*dns_nameservers//' <<<"$l"); do
        if [[ " ${SQUID_DNS_KEEP[*]:-} " == *" $a "* ]]; then keep+=" $a"; kept+=" $a"; continue; fi
        if grep -qxF -- "$a" <<<"$own" || [[ $a =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|::1$|f[cd]|fe80:) ]]; then keep+=" $a"; continue; fi
        out+=" $a"; done
      [[ -n $kept ]] && printf 'note\t%s\t%s\tdns_nameservers%s stays (SQUID_DNS_KEEP)\n' "$f" "$n" "$kept"
      [[ -n $out ]] || continue
      if [[ -n $keep ]]; then printf 'repl\t%s\t%s\tdns_nameservers%s\t%s (outside name server:%s; the others stay)\n' "$f" "$n" "$keep" "$l" "$out"
      else printf 'off\t%s\t%s\t%s (outside name server:%s; the system resolver is used instead)\n' "$f" "$n" "$l" "$out"; fi
    done < <(grep -nE '^[[:space:]]*dns_nameservers[[:space:]]' "$f" 2>/dev/null)
  done
}
# squid_put FILE COMMAND...: what the command prints becomes FILE; nothing changes when it fails or prints nothing (put_back).
squid_put() {
  local f=$1 t; shift; t=$(mktemp) || return 1
  "$@" >"$t" && put_back "$t" "$f" || { rm -f "$t"; return 1; }
}
# squid_line_stream FILE LINENO NEW: that line replaced by NEW, the old one kept as its comment.
squid_line_stream() {
  awk -v n="$2" -v new="$3" 'NR == n { o = $0; gsub(/#/, "", o); print new "   # cp-linux-hardening (was: " o ")"; next } { print }' "$1"
}
# squid_settings_write MAIN PLANFILE: makes the changes of a squid_settings_plan (line edits first, while their numbers hold;
# a new setting goes into MAIN when no file sets it yet).
squid_settings_write() {
  local main=$1 plan=$2 f kind a b c done sqr
  mapfile -t sqr < <(squid_files "$main")
  for f in "${sqr[@]}"; do
    local off="" logl=""
    while IFS=$'\t' read -r kind a b c; do [[ $a == "$f" ]] || continue
      case $kind in log) logl+=" $b" ;; off) off+=" $b" ;;
        repl) # in place, on one line: the line numbers of the other edits stay right
          squid_put "$f" squid_line_stream "$f" "$b" "${c%%$'\t'*}" || return 1 ;; esac
    done <"$plan"
    # commenting out keeps the line count, moving a log adds a line: in that order the numbers stay right
    [[ -z $off ]] || squid_put "$f" squid_comment_stream "$f" "$off" || return 1
    [[ -z $logl ]] || squid_put "$f" squid_log_stream "$f" "$logl" || return 1
  done
  while IFS=$'\t' read -r kind a b c; do [[ $kind == set ]] || continue; done=""
    for f in "${sqr[@]}"; do grep -Eq "^[[:space:]]*$a([[:space:]]|$)" "$f" || continue
      squid_put "$f" squid_set_stream "$f" "$a" "$b" || return 1; done=1; done
    [[ -n $done ]] || { nl_end "$main"; printf '%s %s   # cp-linux-hardening\n' "$a" "$b" >>"$main"; }
  done <"$plan"
}
# sudoers (10-users.sh). sudo_rule_escape LINE: prints the first command in a rule that has a shell escape (an
# editor, pager, interpreter, shell, find/awk/tar ... "sudo less" gives a root shell with !sh) and that the rule
# gives to every user (ALL) or to a group other than the admin groups. Nothing for Defaults/aliases/admin groups.
SUDO_ESCAPE_BINS='less|more|most|pg|man|vi|vim|vim\.basic|vim\.tiny|view|rvim|nvim|nano|pico|ed|emacs|joe|mcedit|ex|find|awk|gawk|mawk|nawk|sed|perl|python[0-9.]*|ruby|lua[0-9.]*|php[0-9.]*|node|tclsh[0-9.]*|wish|bash|sh|dash|zsh|ksh|csh|tcsh|fish|env|tar|zip|rsync|scp|ssh|ftp|socat|nc|logrotate|tcpdump|nohup|install|cpio|7z|7za|unzip|ncat|nmap|gdb|strace|script|expect|git|make|tee|cp|mv|dd|chmod|chown|crontab|systemctl|journalctl|apt|apt-get|dpkg|pip[0-9.]*|docker|mount|xargs|time|timeout|nice|ionice|taskset|watch|flock|setarch|busybox|openssl|wget|curl|mysql|psql|sqlite3|tmux|screen'
# _sudo_cmds LINE: the commands of a rule, of every host part (": HOST = ..."), without the runas lists and the tags; blanks around
# the colon of a tag are allowed.
_sudo_cmds() {
  # a label or branch ends at the line for BSD's sed: each in a -e of its own
  sed -E -e ':t' -e 's/(^|[^\\A-Z_])((NO)?(PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT|MAIL|FOLLOW|INTERCEPT))[[:space:]]*:[[:space:]]*/\1/' -e 'tt' -e '
    s/\\[:=,]/_/g; s/\([^)]*\)//g; s/^[^=]*=//; s/:[^=:]*=/,/g' <<<"$1"
}
sudo_rule_escape() {
  local l=$1 who cmds c
  who=${l%%[[:space:]]*}
  case $who in Defaults*|*_Alias|root|%sudo|%admin|%wheel|'#'*|@*) return 1 ;; esac
  [[ $who == ALL || $who == %* ]] || return 1
  [[ $l == *=* ]] || return 1
  cmds=$(_sudo_cmds "$l")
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
SUDO_WEAK_ERE='rootpw|targetpw|runaspw|!tty_tickets|closefrom_override|!sudoedit_checkdir|sudoedit_follow|timestamp_timeout[[:space:]]*=[[:space:]]*"?-[0-9]+"?|exempt_group[[:space:]]*=.*|visiblepw|!syslog|!use_pty|timestamp_type[[:space:]]*=[[:space:]]*global|umask[[:space:]]*=[[:space:]]*0*[0-7]?[0-7]?[0145]'
sudo_weak_default() {
  [[ $1 =~ ^[[:space:]]*Defaults ]] || return 1
  local t; t=$(sed -E 's/^[[:space:]]*Defaults[^[:space:]]*[[:space:]]*//' <<<"$1")
  tr ',' '\n' <<<"$t" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g' | grep -xE "$SUDO_WEAK_ERE" | head -1
}
# sudo_mailer_unknown LINE: the program a Defaults mailerpath= names when no package installed it. sudo runs its
# mailer as root for every warning mail (a wrong password, an unlisted user), so that program is a root hook.
sudo_mailer_unknown() {
  [[ $1 =~ ^[[:space:]]*Defaults ]] || return 1
  local m; m=$(sed -nE -e 's/.*mailerpath[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' -e t -e 's/.*mailerpath[[:space:]]*=[[:space:]]*([^",[:space:]]+).*/\1/p' <<<"$1")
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
# path_clean PATH: an absolute path without ".", "..", "//" and a "/" at the end (the file need not exist; readlink -m is GNU only).
path_clean() {
  local p=$1 x; local -a out=() parts=()
  IFS=/ read -ra parts <<<"$p"
  for x in "${parts[@]}"; do
    case $x in ''|.) ;; ..) (( ${#out[@]} )) && unset 'out[${#out[@]}-1]' ;; *) out+=("$x") ;; esac
  done
  p=$(IFS=/; echo "/${out[*]}"); echo "$p"
}
# sudo_includes_outside FILE DIR: the include lines of FILE (@include, @includedir and the old #include, #includedir) that
# make sudo read a file or folder outside DIR (its sudoers.d), as they stand in FILE, one per line. sudoers.d itself and a
# file in it are fine; the rules of an included file are judged with the others, the line that reads them is what this finds.
sudo_includes_outside() {
  local f=$1 d raw kind p
  d=$(path_clean "$2")
  while IFS= read -r raw; do
    [[ $raw =~ ^[[:space:]]*[@#](include(dir)?)[[:space:]]+(.*[^[:space:]])[[:space:]]*$ ]] || continue
    kind=${BASH_REMATCH[1]}; p=${BASH_REMATCH[3]}
    p=${p#\"}; p=${p%%\"*}; p=${p//\\ / }; p=${p//%h/$(hostname -s 2>/dev/null)}; [[ $p == /* ]] || p=${f%/*}/$p
    p=$(path_clean "$p")
    [[ $p == "$d" ]] && continue
    [[ $kind == include && ${p%/*} == "$d" ]] && continue
    printf '%s\n' "$raw"
  done < <(grep -E '^[[:space:]]*[@#]include(dir)?[[:space:]]' "$1" 2>/dev/null)
}
# sudo_full USER: sudo itself says USER may run every command.
sudo_full() { "${SUDO:-sudo}" -n -l -U "$1" 2>/dev/null | grep -qE '^[[:space:]]+\([^)]*\) ([A-Z_]+: )*ALL(,|[[:space:]]|$)'; }
# sudo_keep_accounts: the accounts that must keep their sudo rights: your own, AUTHORIZED_ADMINS, and SUDO_GROUPS_KEEP (a
# user, or a group's members).
sudo_keep_accounts() {
  local g m
  { [[ -n ${SELF_USER:-} ]] && echo "$SELF_USER"; printf '%s\n' "${AUTHORIZED_ADMINS[@]}"
    for g in "${SUDO_GROUPS_KEEP[@]}"; do g=${g#%}; [[ -z $g ]] && continue
      if m=$(getent group "$g" 2>/dev/null); then m=${m##*:}; tr ',' '\n' <<<"$m"; else echo "$g"; fi; done
  } | awk 'NF && $1 != "root" && !s[$1]++' | while IFS= read -r m; do id "$m" >/dev/null 2>&1 && echo "$m"; done
}
# sudoers_include_off FILE LINE CHECK: that include line is commented out once visudo takes FILE alone and then the whole of
# sudo's rules (visudo -c). CHECK USER (sudo_full) must still succeed afterwards for every account of sudo_keep_accounts for
# which it did before; else FILE goes back as it was, and that is a warning at the end.
sudoers_include_off() {
  local f=$1 l=$2 t b u had=() lost=""; shift 2
  t=$(mktemp /root/.cp-sudoers.XXXXXX) || return 1
  L=$l awk '!d && ($0 "") == ENVIRON["L"] { print "# disabled by cp scripts: " $0; d = 1; next } { print }' "$f" >"$t"
  if cmp -s "$t" "$f"; then echo "$f has no line \"$l\" any more; left unchanged"; rm -f "$t"; return 1; fi
  if [[ ! -s $t ]] || ! "${VISUDO:-visudo}" -cqf "$t"; then echo "visudo rejects the edited $f; left unchanged"; rm -f "$t"; return 1; fi
  if (( $# )); then while IFS= read -r u; do "$@" "$u" && had+=("$u"); done < <(sudo_keep_accounts); fi
  b=$(mktemp /root/.cp-sudoers.XXXXXX) || { rm -f "$t"; return 1; }
  cp -p "$f" "$b"; backup_file "$(readlink -f "$f")"; put_back "$t" "$f" || { rm -f "$b"; return 1; }
  if ! "${VISUDO:-visudo}" -cq >/dev/null 2>&1; then cat "$b" >"$f"; rm -f "$b"; echo "visudo -c fails without the line; $f put back"; return 1; fi
  for u in "${had[@]}"; do "$@" "$u" || lost+="$u "; done
  if [[ -n $lost ]]; then
    cat "$b" >"$f"; rm -f "$b"
    end_warn "$f: \"$l\" stays: ${lost% } would lose full sudo rights without it - move those rules into the sudoers.d folder"
    echo "${lost% } would lose full sudo rights without the line; $f put back"; return 1
  fi
  rm -f "$b"
}
sudoers_strip_stream() { # NOPASSWD:, SETENV: and !authenticate out of active lines
  awk '/^[ \t]*#/ { print; next } { gsub(/NOPASSWD:[ \t]*/, ""); while (match($0, /(^|[ \t:=,)])SETENV:[ \t]*/)) { c = substr($0, RSTART, 1); $0 = substr($0, 1, RSTART - 1) (c ~ /[ \t:=,)]/ ? c : "") substr($0, RSTART + RLENGTH) } gsub(/(,[ \t]*)?!authenticate/, ""); if ($0 ~ /^Defaults[ \t]*$/) $0 = ""; print }' "$1"
}
sudoers_option_off_stream() { sudo_drop_default_stream "$2" "$1"; }   # ERE FILE ("" for the weak options)
# sudo_rule_all LINE: true when the rule allows every command (ALL, with or without tags).
sudo_rule_all() {
  local c; [[ $1 == *=* ]] || return 1
  c=$(_sudo_cmds "$1"); c=${c//[[:space:]]/}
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
  if [[ $l =~ [[:space:]\"\'=]-u[[:space:]]*[A-Za-z0-9_] ]]; then sed -E "s/([[:space:]\"'=])-u[[:space:]]*[A-Za-z0-9_-]+/\1-u bind/" <<<"$l"
  elif [[ $l =~ =[[:space:]]*[\"\'] ]]; then sed -E "s/^([[:space:]]*OPTIONS[[:space:]]*=[[:space:]]*[\"'])/\1-u bind /" <<<"$l"
  else sed -E 's/^([[:space:]]*OPTIONS[[:space:]]*=)[[:space:]]*(.*)$/\1"-u bind \2"/' <<<"$l"; fi
}
# PII_PRUNE: find(1) words that leave out the profile stores of browsers and mail programs in a home (their own forms,
# address books and caches); every other folder of a home, hidden ones included, is searched for files of personal information.
PII_PRUNE=( \( -path '*/.mozilla' -o -path '*/.config/mozilla' -o -path '*/.cache/mozilla' -o -path '*/snap/firefox' -o -path '*/snap/chromium' -o -path '*/snap/thunderbird'
  -o -path '*/.config/google-chrome*' -o -path '*/.cache/google-chrome*' -o -path '*/.config/chromium' -o -path '*/.cache/chromium' -o -path '*/.config/BraveSoftware' -o -path '*/.cache/BraveSoftware'
  -o -path '*/.config/microsoft-edge*' -o -path '*/.config/opera*' -o -path '*/.var/app/org.mozilla.*' -o -path '*/.var/app/org.chromium.*' -o -path '*/.librewolf' -o -path '*/.waterfox'
  -o -path '*/.thunderbird' -o -path '*/.icedove' -o -path '*/.mozilla-thunderbird' -o -path '*/.cache/thunderbird' -o -path '*/.local/share/evolution' -o -path '*/.config/evolution' -o -path '*/.cache/evolution'
  -o -path '*/.claws-mail' -o -path '*/.sylpheed*' -o -path '*/.local/share/geary' -o -path '*/.local/share/kmail2' -o -path '*/.local/share/akonadi' -o -path '*/Maildir' -o -path '*/.maildir' \) -prune -o )
# pth_runs_code FILE: true when a Python .pth file has an "import" line that runs a program or code (every python
# start executes those lines; stock .pth files only add paths or import a package's own hook).
pth_runs_code() { grep -Eq '^[[:space:]]*import[[:space:]].*(os\.system|subprocess|popen|exec[[:space:]]*\(|eval[[:space:]]*\(|spawn|urllib|socket)' "$1" 2>/dev/null; }
# py_site_dirs: every site-packages and dist-packages folder (the system's, /usr/local's, applications' and virtual
# environments in /opt, /srv, /var and the homes), and the folders of the standard library, where sitecustomize is found too.
py_site_dirs() {
  { find /usr/lib /usr/local/lib /opt /srv /home /usr/home /root /var/lib /var/www -xdev -type d \( -name site-packages -o -name dist-packages \) -prune -print 2>/dev/null
    for d in /usr/lib/python3* /usr/local/lib/python3* /etc/python3*; do [[ -d $d ]] && printf '%s\n' "$d"; done; } |
    grep -vE -e '/cp-(backup|state)/' ${CP_STATE_DIR:+-e "^$CP_STATE_DIR/"} ${CP_BACKUP:+-e "^${CP_BACKUP%/*}/"} | sort -u   # not the copies these scripts keep
}
# py_pip_owned FILE: a distribution pip or setuptools installed beside it lists it (*.dist-info/RECORD, *.egg-info/installed-files.txt).
py_pip_owned() {
  local d=${1%/*} n=${1##*/} r
  for r in "$d"/*.dist-info/RECORD; do [[ -f $r ]] && N=$n awk -F, '$1 == ENVIRON["N"] || $1 == "./" ENVIRON["N"] { f = 1 } END { exit !f }' "$r" && return 0; done
  for r in "$d"/*.egg-info/installed-files.txt; do [[ -f $r ]] && grep -qxF -e "../$n" -e "$n" "$r" && return 0; done
  return 1
}
# py_venv_stock FILE: the start-up file virtualenv itself writes into every environment it makes (_virtualenv.pth beside
# _virtualenv.py, in a folder with pyvenv.cfg above it): the business's own environment, not a plant.
py_venv_stock() {
  local d=${1%/*}
  [[ ${1##*/} == _virtualenv.pth && -f $d/_virtualenv.py ]] || return 1
  [[ -f $d/../../../pyvenv.cfg || -f $d/../../pyvenv.cfg ]] || return 1
  ! grep -Ev '^[[:space:]]*(#|$)' "$1" | grep -qvxE '[[:space:]]*import[[:space:]]+_virtualenv[[:space:]]*'
}
# py_pth_stock FILE: true when every import line of the .pth is a stock shape setuptools writes and puts in no RECORD: the two
# "sys.__plen / sys.__egginsert" lines of an older easy-install.pth, or the namespace line of a *-nspkg.pth (a develop install).
# Moving those away breaks the business's Python programs. Anything more on a line is judged as any other .pth.
py_pth_stock() {
  local f=$1 l st n='[A-Za-z_][A-Za-z0-9_.]*' q="'[^';\\\\]*'" ok=1
  case ${f##*/} in
    easy-install.pth)
      grep -E '^import[[:space:]]' "$f" | sed 's/[[:space:]]*$//' | grep -qvxF -e 'import sys; sys.__plen = len(sys.path)' \
        -e "import sys; new = sys.path[sys.__plen:]; del sys.path[sys.__plen:]; p = getattr(sys, '__egginsert', 0); sys.path[p:p] = new; sys.__egginsert = p + len(new)" \
        && return 1; return 0 ;;
    *-nspkg.pth) ;;
    *) return 1 ;;
  esac
  while IFS= read -r l; do
    [[ $l == "import sys, types, os;"* ]] || return 1
    while IFS= read -r st; do
      st=${st#"${st%%[![:space:]]*}"}; st=${st%"${st##*[![:space:]]}"}; [[ -z $st ]] && continue
      grep -qxE -e 'import sys, types, os' -e 'has_mfs = sys\.version_info > \(3, 5\)' \
        -e "p = os\.path\.join\((sys\._getframe\(1\)\.f_locals\['sitedir'\]|$q), \*\(('$n',[[:space:]]*)+\)\)" \
        -e "importlib = has_mfs and __import__\('importlib\.util'\)" -e "has_mfs and __import__\('importlib\.machinery'\)" \
        -e "m = has_mfs and sys\.modules\.setdefault\('$n', importlib\.util\.module_from_spec\(importlib\.machinery\.PathFinder\.find_spec\('$n', \[os\.path\.dirname\(p\)\]\)\)\)" \
        -e "ie = os\.path\.exists\(os\.path\.join\(p,'__init__\.py'\)\)" \
        -e "m = (not ie and |m or )sys\.modules\.setdefault\('$n', types\.ModuleType\('$n'\)\)" \
        -e "mp = \(m or \[\]\) and m\.__dict__\.setdefault\('__path__',\[\]\)" -e '\(p not in mp\) and mp\.append\(p\)' \
        -e "m and setattr\(sys\.modules\['$n'\], '$n', m\)" <<<"$st" || return 1
    done < <(tr ';' '\n' <<<"$l")
    ok=0
  done < <(grep -E '^import[[:space:]]' "$f")
  return $ok
}
# py_start_hooks: "PATH<tab>WHY" for each file that every Python start runs and that no package (system or pip) installed: a .pth
# file with an "import" line (site.py executes those lines), sitecustomize.py and usercustomize.py.
py_start_hooks() {
  local d f
  while IFS= read -r d; do
    for f in "$d"/*.pth "$d"/sitecustomize.py "$d"/usercustomize.py "$d"/sitecustomize.pyc "$d"/usercustomize.pyc; do
      [[ -f $f ]] || continue
      is_protected_path "$f" && continue
      is_pkg_file "$f" && continue
      py_pip_owned "$f" && continue
      case $f in
        *.pth) grep -Eq '^import[[:space:]]' "$f" || continue; py_venv_stock "$f" && continue; py_pth_stock "$f" && continue
               printf '%s\t%s\n' "$f" "a .pth file whose import line runs at every Python start: $(grep -m1 -E '^import[[:space:]]' "$f" | cut -c1-100)" ;;
        *) printf '%s\t%s\n' "$f" "${f##*/} runs at every Python start" ;;
      esac
    done
  done < <(py_site_dirs)
}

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
# mqtt_empty_pwfiles FILE...: the password files of mosquitto settings without any account, one a line: with one of these
# and no anonymous clients nobody could log in.
mqtt_empty_pwfiles() {
  local v; while IFS= read -r v; do v=${v#\"}; v=${v%\"}; [[ -f $v ]] && grep -qE '^[^#:[:space:]][^:]*:.' "$v" || echo "$v"; done < <(cat "$@" | sed -nE 's/^[[:space:]]*password_file[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1/p' | sort -u)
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
# caller ("" value = generate one). The values are those Redis runs with: of every file it reads, the last line (redis_eff_get).
redis_todo() {
  local f=$1 min=$2 v
  v=$(redis_eff_get "$f" bind)
  local p; p=$(redis_eff_get "$f" port); [[ $p =~ ^[0-9]+$ ]] || p=6379
  # the config opens its port, or the README names bind: the address stays (listen_stays)
  if { [[ -z $v ]] || grep -Eqv '^(127\.0\.0\.1|-?::1|localhost)$' < <(tr ' ' '\n' <<<"$v" | grep -v '^$'); } && ! STDERR=1 listen_stays Redis "$p" bind "$f"; then
    printf 'bind\t127.0.0.1\tlistens beyond this machine (bind %s)\n' "${v:-unset}"
  fi
  v=$(redis_eff_get "$f" protected-mode); [[ ${v,,} == no ]] && printf 'protected-mode\tyes\tprotected mode is off\n'
  v=$(redis_eff_get "$f" requirepass); (( ${#v} < min )) && printf 'requirepass\t\tpassword %s\n' "$([[ -z $v ]] && echo unset || echo "shorter than $min")"
  for k in enable-debug-command enable-module-command; do
    v=$(redis_eff_get "$f" "$k"); [[ -n $v && ${v,,} != no ]] && printf '%s\tno\t%s is %s\n' "$k" "$k" "$v"
  done
  return 0
}
# Redis reads each file an include line names at the place of that line, and a later line wins over an earlier one: a
# file included at the end of redis.conf decides every key it sets. REDIS_CWD: the folder Redis starts in ("/" when unset),
# from which a relative include or dir is taken; a dir line moves it on, as Redis changes into that folder when it reads
# the line. REDIS_SKIP: "FILE:LINENO" of include lines read as gone (those the step comments out; redis_includes_out).
declare -gA REDIS_SKIP=()
REDIS_INC=()
# redis_conf_lines FILE: "FILE<TAB>LINENO<TAB>KEY<TAB>VALUE" for each active line Redis reads, in its order (key in lower
# case, value without its quotes), and "FILE<TAB>0" when it starts reading a file. An include line (VALUE: the full path or
# pattern) comes before the lines of the files it reads; a pattern reads its files in sorted order. An include of a file that
# is being read already (a loop, which Redis cannot start with) is not followed: "FILE<TAB>LINENO<TAB>loop<TAB>THAT FILE"
# instead. Deeper than 16 or past 200 files nothing more is read.
redis_conf_lines() {
  local _rw_cwd=${REDIS_CWD:-/} _rw_n=0; local -A _rw_on=()
  _redis_walk "$1" 0
  return 0
}
_redis_walk() {
  local f=$1 d=$2 n k v x r me
  [[ -f $f && -r $f ]] && (( d <= 16 && _rw_n < 200 )) || return 0
  me=$(readlink -f -- "$f" 2>/dev/null); me=${me:-$f}
  _rw_on[$me]=1; _rw_n=$((_rw_n+1)); printf '%s\t0\n' "$f"
  while IFS=$'\t' read -r n k v; do
    [[ $k == include || $k == dir ]] && [[ -n $v && $v != /* ]] && v=${_rw_cwd%/}/$v
    printf '%s\t%s\t%s\t%s\n' "$f" "$n" "$k" "$v"
    if [[ $k == dir ]]; then _rw_cwd=$v
    elif [[ $k == include && -z ${REDIS_SKIP[$f:$n]:-} ]]; then
      while IFS= read -r x; do
        r=$(readlink -f -- "$x" 2>/dev/null); r=${r:-$x}
        if [[ -n ${_rw_on[$r]:-} ]]; then printf '%s\t%s\tloop\t%s\n' "$f" "$n" "$x"; else _redis_walk "$x" $((d+1)); fi
      done < <(redis_include_files "$v")
    fi
  done < <(LC_ALL=C awk '{ s = $0; sub(/\r$/, "", s); sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); if (s == "" || s ~ /^#/) next
      k = s; sub(/[ \t].*$/, "", k); v = ""; if (s ~ /[ \t]/) { v = s; sub(/^[^ \t]+[ \t]+/, "", v) }
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2); gsub(/\t/, " ", v)
      print NR "\t" tolower(k) "\t" v }' "$f" 2>/dev/null)
  unset '_rw_on[$me]'
  return 0
}
# redis_include_files PATH: the files an include reads - a pattern (* ? [) its matches in sorted order, else the file.
redis_include_files() {
  local x
  if [[ $1 == *[*?[]* ]]; then
    while IFS= read -r -d '' x; do [[ -f $x ]] && printf '%s\n' "$x"; done < <(LC_ALL=C bash -c 'shopt -s nullglob; for x in $1; do printf "%s\0" "$x"; done' _ "$1")
  elif [[ -f $1 ]]; then printf '%s\n' "$1"; fi
  return 0
}
# redis_eff FILE KEY: "FILE<TAB>LINENO<TAB>VALUE" of the KEY line Redis reads last (the one that wins), or nothing.
# redis_eff_get FILE KEY: its value. redis_conf_files FILE: every file Redis reads, once each.
redis_eff() { redis_conf_lines "$1" | awk -F'\t' -v k="$2" '$3 == k { w = $1 "\t" $2 "\t" $4 } END { if (w != "") print w }'; }
redis_eff_get() { redis_conf_lines "$1" | awk -F'\t' -v k="$2" '$3 == k { v = $4 } END { print v }'; }
redis_conf_files() { redis_conf_lines "$1" | awk -F'\t' '$2 == 0 && !s[$1]++ { print $1 }'; }
# redis_rules FILE: the lines of the settings Redis reads that decide who gets in and what they may do - for bind,
# protected-mode, requirepass, enable-debug-command, enable-module-command, enable-protected-configs and aclfile the one that
# wins, and every user, rename-command and loop line - "FILE<TAB>LINENO<TAB>KEY<TAB>VALUE", sorted.
redis_rules() {
  redis_conf_lines "$1" | LC_ALL=C awk -F'\t' '
    $3 ~ /^(bind|protected-mode|requirepass|enable-(debug|module|protected-configs?)-command|enable-protected-configs|aclfile)$/ { w[$3] = $0 }
    $3 == "user" || $3 == "rename-command" || $3 == "loop" { print }
    END { for (k in w) print w[k] }' | LC_ALL=C sort
}
# redis_includes_out FILE: the include lines (of FILE, or of a file it reads) that make Redis read a file from no package
# the README does not keep (is_pkg_file: README_SETTINGS FILE, the keep lists, a full path in the README) and through which a
# line of redis_rules comes that wins (a later line of the main file overrides the rest: then the include is left, with an
# INFO line). Each goes into REDIS_SKIP and REDIS_INC ("include<TAB>FILE:LINENO<TAB>why", a change for the step: the line
# commented out); the settings are then judged as Redis reads them without it. Runs in the step's own shell.
redis_includes_out() {
  local f n k v x o hit base w; local -A left=()
  REDIS_SKIP=(); REDIS_INC=()
  is_pkg_file "$1" >/dev/null 2>&1   # the package list, loaded once in this shell
  while :; do
    hit=""; left=(); base=$(redis_rules "$1")
    while IFS=$'\t' read -r f n k v; do
      [[ $k == include && -z ${REDIS_SKIP[$f:$n]:-} ]] || continue
      o=""; while IFS= read -r x; do is_protected_path "$x" || is_pkg_file "$x" || o+="${o:+, }$x"; done < <(redis_include_files "$v")
      [[ -n $o ]] || continue
      REDIS_SKIP[$f:$n]=$o
      w=$(LC_ALL=C comm -23 <(printf '%s\n' "$base") <(redis_rules "$1") | cut -f3,4 | sed -E 's/^(requirepass|masterauth)\t.+/\1\t.../I; s/>[^[:space:]]+/>.../g; s/^loop\t/an include back to\t/; s/\t/ /' | paste -sd';' - | sed 's/;/; /g')
      if [[ -z $w ]]; then unset 'REDIS_SKIP[$f:$n]'; left[$f:$n]="line $n of $f (include $v) reads $o, from no package, but a later line wins over each of its rules"; continue; fi
      REDIS_INC+=("include"$'\t'"$f:$n"$'\t'"line $n of $f (include $v) makes it read $o - from no package, not kept by the README - and these lines from there win over the main file: ${w} - commented out")
      hit=1; break
    done < <(redis_conf_lines "$1")
    [[ -n $hit ]] || break
  done
  for x in "${left[@]}"; do info "redis: $x - left"; done
  return 0
}
# redis_line_off FILE LINENO: that line commented out ("# disabled by cp scripts: "), a copy in the backup folder first.
redis_line_off() {
  local nt
  [[ $(sed -n "${2}p" "$1") =~ ^[[:space:]]*# ]] && return 0
  backup_file "$1"; nt=$(mktemp) || return 1
  awk -v n="$2" 'NR == n { print "# disabled by cp scripts: " $0; next } { print }' "$1" >"$nt" && put_back "$nt" "$1"
}
# redis_set_line_stream FILE LINENO KEY VALUE: FILE with line LINENO as "KEY VALUE"; LINENO 0: the line added at the end.
redis_set_line_stream() { awk -v n="$2" -v k="$3" -v v="$4" 'NR == n { print k " " v; next } { print } END { if (n == 0) print k " " v }' "$1"; }
# redis_set_eff FILE KEY VALUE: the KEY line Redis reads last becomes "KEY VALUE", in the file that holds it (backed up
# first); with none anywhere, the line is added at the end of FILE, after its last include. So the value set is the one
# that wins.
redis_set_eff() {
  local w f=$1 n=0 nt
  w=$(redis_eff "$1" "$2"); [[ -n $w ]] && { f=${w%%$'\t'*}; n=${w#*$'\t'}; n=${n%%$'\t'*}; }
  backup_file "$f"; nt=$(mktemp) || return 1
  redis_set_line_stream "$f" "$n" "$2" "$3" >"$nt" && put_back "$nt" "$f"
}
# redis_default_nopass FILE: "FILE<TAB>LINENO" of each "user default ... nopass" line of the settings Redis reads.
redis_default_nopass() { redis_conf_lines "$1" | awk -F'\t' '$3 == "user" && tolower($4) ~ /^default[ \t].*nopass/ { print $1 "\t" $2 }'; }
# redis_change_conf FILE ITEM: one change of the step to the settings Redis reads ("key<TAB>value<TAB>why"): include (value
# FILE:LINENO: that line commented out), acl (every "user default ... nopass" line commented out), acloff (value NAME: the
# ACL user switched off where it is defined), anything else: redis_set_eff.
redis_change_conf() {
  local m=$1 k v f n
  IFS=$'\t' read -r k v _ <<<"$2"
  case $k in
    include) f=${v%:*}; n=${v##*:}; [[ $(sed -n "${n}p" "$f" 2>/dev/null) =~ ^[[:space:]]*include[[:space:]] ]] && redis_line_off "$f" "$n" ;;
    acl) while IFS=$'\t' read -r f n; do redis_line_off "$f" "$n"; done < <(redis_default_nopass "$m") ;;
    acloff) redis_acl_user_off "$m" "$v" ;;
    *) redis_set_eff "$m" "$k" "$v" ;;
  esac
  return 0
}
# redis_acl_user_off FILE NAME: the ACL user NAME switched off ("on" becomes "off") on each of its lines - in the aclfile,
# or else in the user lines of the settings - each file backed up first.
redis_acl_user_off() {
  local a f n nt; a=$(redis_aclfile "$1")
  while IFS=$'\t' read -r f n; do
    backup_file "$f"; nt=$(mktemp) || return 1
    awk -v n="$n" 'NR == n { for (i = 3; i <= NF; i++) if (tolower($i) == "on") $i = "off" } { print }' "$f" >"$nt" && put_back "$nt" "$f"
  done < <(if [[ -n $a ]]; then awk -v u="$2" 'tolower($1) == "user" && $2 == u { print FILENAME "\t" NR }' "$a" 2>/dev/null
           else redis_conf_lines "$1" | awk -F'\t' -v u="$2" '$3 == "user" { split($4, w, /[ \t]+/); if (w[1] == u) print $1 "\t" $2 }'; fi)
  return 0
}
# redis_files_save FILE DIR, redis_files_restore DIR: every file Redis reads (and the aclfile) copied to DIR, and back.
redis_files_save() {
  local f i=0 a; mkdir -p "$2"; : >"$2/list"
  a=$(redis_aclfile "$1")
  while IFS= read -r f; do [[ -f $f ]] || continue; i=$((i+1)); cp -p "$f" "$2/$i" && printf '%s\t%s\n' "$i" "$f" >>"$2/list"; done < <(redis_conf_files "$1"; [[ -n $a ]] && echo "$a")
}
redis_files_restore() { local i f; while IFS=$'\t' read -r i f; do cp -p "$1/$i" "$f"; done <"$1/list"; }
# redis_aclfile FILE: the aclfile in effect (the last one Redis reads), or nothing.
redis_aclfile() { redis_eff_get "$1" aclfile; }
# redis_acl_users FILE: the ACL user lines in effect - the aclfile's, or else the user lines of the settings Redis reads. The
# "user default ... nopass" lines of the settings are left out: the step comments them out (the acl change).
redis_acl_users() {
  local a; a=$(redis_aclfile "$1")
  if [[ -n $a ]]; then grep -Ei '^[[:space:]]*user[[:space:]]' "$a" 2>/dev/null; return 0; fi
  redis_conf_lines "$1" | awk -F'\t' '$3 == "user" && tolower($4) !~ /^default[ \t].*nopass/ { print "user " $4 }'
  return 0
}
# redis_acl_in_use FILE: an aclfile or user lines decide the logins. Redis then does not take requirepass for them, so a
# requirepass added would only lock the checks out.
redis_acl_in_use() { [[ -n $(redis_aclfile "$1") || -n $(redis_acl_users "$1") ]]; }
# redis_acl_weak FILE: "NAME: why" for each ACL user that is on with no password, with nopass, or with every command;
# and the default user when the ACL users leave it out and requirepass is unset (Redis keeps it on, with no password).
redis_acl_weak() {
  redis_acl_users "$1" | awk -v rp="$(redis_eff_get "$1" requirepass)" '
    { n = $2; on = 0; pw = 0; np = 0; all = 0
      for (i = 3; i <= NF; i++) { t = tolower($i)
        if (t == "on") on = 1; else if (t == "off") on = 0
        else if (t == "nopass") { np = 1; pw = 0 } else if (t == "resetpass") { np = 0; pw = 0 }
        else if (t ~ /^[>#]/) { pw = 1; np = 0 }
        else if (t == "allcommands" || t == "+@all") all = 1; else if (t == "nocommands" || t == "-@all") all = 0
        else if (t == "reset") { on = 0; pw = 0; np = 0; all = 0 } }
      if (n == "default") seen = 1
      if (!on) next
      if (np) print n ": nopass (no password asked)"; else if (!pw) print n ": no password"
      if (all) print n ": every command (allcommands or +@all)" }
    END { if (!seen && rp == "") print "default: not among the ACL users and requirepass is unset, so on with no password" }'
}
# redis_answers PORT PASSWORD: Redis answers a PING - PONG, or a refused login (NOAUTH, WRONGPASS, NOPERM: the ACL users
# decide who gets in, and it runs). No answer or a refused connection: it is down. True when there is no redis-cli.
redis_answers() {
  command -v redis-cli >/dev/null || return 0
  local p=$1; [[ $p =~ ^[0-9]+$ ]] || p=6379
  REDISCLI_AUTH=$2 redis-cli -p "$p" ping 2>&1 | grep -Eq 'PONG|NOAUTH|WRONGPASS|NOPERM'
}
# redis_live_get PORT PASSWORD KEY: the value the running Redis gives for KEY (CONFIG GET), or nothing when it gives none (no
# redis-cli, a refused login, CONFIG refused or renamed).
redis_live_get() {
  command -v redis-cli >/dev/null || return 0
  local p=$1 o; [[ $p =~ ^[0-9]+$ ]] || p=6379
  o=$(REDISCLI_AUTH=$2 redis-cli -p "$p" config get "$3" 2>/dev/null)
  [[ $(sed -n 1p <<<"$o") == "$3" ]] && sed -n 2p <<<"$o"
  return 0
}
# redis_live_check FILE [SKIP...]: after the restart, protected-mode, enable-debug-command and enable-module-command as
# Redis runs with them - asked of the running Redis (CONFIG GET), or, when it does not answer that, the last line of every
# file it reads (unset: Redis's default). "KEY<TAB>HAS<TAB>WANT<TAB>SOURCE" for each (WANT: the safe value); the keys SKIP
# names (changes that were undone) are not asked.
redis_live_check() {
  local m=$1 k w h s p pw; shift
  p=$(redis_eff_get "$m" port); pw=$(redis_eff_get "$m" requirepass)
  for k in protected-mode enable-debug-command enable-module-command; do
    [[ " $* " == *" $k "* ]] && continue
    [[ $k == protected-mode ]] && w=yes || w=no
    s="the running Redis (CONFIG GET)"; h=$(redis_live_get "$p" "$pw" "$k")
    [[ -n $h ]] || { s="the files Redis reads"; h=$(redis_eff_get "$m" "$k"); h=${h:-$w}; }
    printf '%s\t%s\t%s\t%s\n' "$k" "${h,,}" "$w" "$s"
  done
  return 0
}
# redis_plan FILE: the changes the Redis step of either system makes to the settings, in RTODO ("key<TAB>value<TAB>why"),
# each reported: first the include lines to comment out (redis_includes_out), then what redis_todo finds in the settings as
# Redis reads them without those files, the "user default ... nopass" lines, and the weak ACL users. RACL=1 when an aclfile
# or user lines decide the logins: no requirepass is added then. An ACL user other than default with no password, nopass or
# every command is switched off (acloff) when REDIS_ACL_USERS lists the README's Redis users and does not name it, as with
# other programs' own user lists; with REDIS_ACL_USERS empty it is named in red and left, and so is a user the list names.
redis_plan() {
  local m=$1 l w u a; local -A seen=()
  RTODO=(); RACL=0
  redis_includes_out "$m"
  for l in "${REDIS_INC[@]}"; do RTODO+=("$l"); report "redis: ${l##*$'\t'}"; done
  redis_acl_in_use "$m" && RACL=1
  while IFS= read -r l; do
    [[ $l == requirepass$'\t'* ]] && (( RACL )) && continue
    RTODO+=("$l"); report "redis: ${l##*$'\t'}"
  done < <(redis_todo "$m" "${REDIS_PW_MIN:-16}")
  [[ -n $(redis_default_nopass "$m") ]] && { report "redis: the ACL line of the default user asks for no password"; RTODO+=($'acl\t\tdefault user without a password'); }
  if (( RACL )); then
    a=$(redis_aclfile "$m"); info "redis: ACL users (${a:-user lines of the settings}) decide the logins - no requirepass is added"
    while IFS= read -r w; do
      u=${w%%:*}
      if [[ $u != default ]] && (( ${#REDIS_ACL_USERS[@]} )) && ! in_list "$u" "${REDIS_ACL_USERS[@]}"; then
        [[ -n ${seen[$u]:-} ]] && continue
        seen[$u]=1; report "redis: ACL user $w, and REDIS_ACL_USERS (the README's users) does not name it"; RTODO+=("acloff"$'\t'"$u"$'\t'"ACL user $u switched off")
      else
        report_red "redis: ACL user $w - not changed: give it a password (>...) or switch it off, unless the README needs it so$( [[ $u != default ]] && (( ! ${#REDIS_ACL_USERS[@]} )) && echo " (REDIS_ACL_USERS with the README's users switches the others off)")"
      fi
    done < <(redis_acl_weak "$m")
  fi
  REDIS_SKIP=()
  return 0
}
# redis_live_report FILE: redis_live_check after the restart, a red line for each setting Redis runs with that is not the
# safe one (a file it reads overrides it), an INFO line when all are.
redis_live_report() {
  local k h w s bad=0 o=""
  while IFS=$'\t' read -r k h w s; do
    if [[ $h != "$w" ]]; then bad=1; report_red "redis runs with $k $h ($s), not $w: a line of the settings it reads wins over the step's - files read: $(redis_conf_files "$1" | paste -sd' ' -)"
    else o+="${o:+, }$k $h ($s)"; fi
  done < <(redis_live_check "$1" ${REDIS_UNDONE:-})
  (( bad )) || [[ -z $o ]] || info "redis after the restart: $o"
  return 0
}
# redis_apply_each ITEM...: the changes ("key<TAB>value<TAB>why") with functions the step defines: redis_change ITEM (one
# change), redis_save DIR and redis_restore DIR (the settings as they are, and back to them), redis_restart, redis_ok (it
# runs). All changes and one restart first. When Redis then stops, the old settings come back and the changes go in one at
# a time: one after which it stops is undone and named in REDIS_UNDONE, the others stay. False when one was undone.
redis_apply_each() {
  local d l k n=0; REDIS_UNDONE=""; d=$(mktemp -d) || return 1
  redis_save "$d/0"
  for l in "$@"; do redis_change "$l"; done
  redis_restart; if redis_ok; then rm -rf "$d"; return 0; fi
  echo "redis did not answer after the changes; the old settings come back and the changes go in one at a time"
  redis_restore "$d/0"; redis_restart
  if ! redis_ok; then
    echo "redis does not answer with its old settings either; they stay"; REDIS_UNDONE=$(printf '%s\n' "$@" | cut -f1 | tr '\n' ' ')
    rm -rf "$d"; return 1
  fi
  for l in "$@"; do
    k=${l%%$'\t'*}; n=$((n+1)); redis_save "$d/$n"; redis_change "$l"; redis_restart
    redis_ok && continue
    echo "redis stops with the change $k (${l##*$'\t'}); only that change is undone"; REDIS_UNDONE+="$k "
    redis_restore "$d/$n"; redis_restart
  done
  rm -rf "$d"; [[ -z $REDIS_UNDONE ]]
}

_REQ_UNITS=(); _REQ_FOR=""   # the units behind REQUIRED_SERVICES, looked up once per list
is_protected_service() {
  local k e r with=""; k=$(svc_key "$1")
  case $k in *ccs*|*cyberpatriot*|*scoring*|*bluefire*) return 0 ;; esac
  # A part of a required service, unless DISABLE_SERVICES names it: Samba's name service, what NFS clients need.
  case $k in nmbd|winbind) with=" smbd " ;; rpcbind|rpc-statd|nfs-mountd|nfs-idmapd|nfs-blkmap) with=" nfs-server nfsd " ;; esac
  in_list "$1" "${DISABLE_SERVICES[@]}" && with=""
  for e in "${REQUIRED_SERVICES[@]}"; do r=$(svc_key "$e"); [[ $r == "$k" || $with == *" $r "* ]] && return 0; done
  (( ${#REQUIRED_SERVICES[@]} )) && command -v systemctl >/dev/null || return 1
  # Two names of one unit (an alias, a link): the units behind them are compared.
  if [[ $_REQ_FOR != "${REQUIRED_SERVICES[*]}" ]]; then
    _REQ_FOR=${REQUIRED_SERVICES[*]}; _REQ_UNITS=(); for e in "${REQUIRED_SERVICES[@]}"; do r=$(resolve_unit "$e"); [[ -n $r ]] && _REQ_UNITS+=("$r" "${r%.socket}" "${r%.timer}"); done
  fi
  in_list "$(svc_id "${1%.service}")" "${_REQ_UNITS[@]}"
}

svc_packages() { # packages that provide a required service
  case ${1,,} in ftp) echo "vsftpd proftpd* pure-ftpd*"; return ;; tftp|tftpd) echo "tftpd-hpa atftpd"; return ;; esac   # a general word: any of them
  case $(svc_key "$1") in
    ssh) echo "openssh-server openssh-sftp-server openssh-client" ;;
    vsftpd) echo "vsftpd" ;;
    apache2) echo "apache2 apache2-bin apache2-data apache2-utils" ;;
    nginx) echo "nginx nginx-*" ;;
    mysql) echo "mysql-server* mariadb-server* mysql-common mariadb-common" ;;
    smbd) echo "samba samba-*" ;;
    named) echo "bind9 bind9-*" ;;
    x2goserver) echo "x2goserver x2goserver-*" ;;
    redis-server) echo "redis redis-server redis-tools" ;;
    nfs-server) echo "nfs-kernel-server nfs-common rpcbind" ;;
    postgresql) echo "postgresql postgresql-[0-9]* postgresql-client* postgresql-common" ;;
    exim4) echo "exim4 exim4-*" ;;
    docker*|containerd*) echo "docker.io docker-ce* containerd containerd.io runc" ;;
    dovecot*) echo "dovecot-*" ;;
    cups) echo "cups cups-daemon cups-client cups-common cups-bsd cups-server-common cups-core-drivers cups-ppdc cups-filters*" ;;
    proftpd*) echo "proftpd*" ;;
    wg-quick*|wireguard*) echo "wireguard wireguard-*" ;;
    postfix*) echo "postfix postfix-*" ;;
    squid) echo "squid squid-common squid-langpack squid-openssl" ;;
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
  local -a pats
  for e in "${REQUIRED_SERVICES[@]}"; do
    read -ra pats <<<"$(svc_packages "$e")"      # read -a: the globs are not expanded against the cwd
    for pat in "${pats[@]}"; do
      # shellcheck disable=SC2053
      [[ $p == $pat ]] || continue
      # a family pattern (dovecot-*) does not shield a package REMOVE_PACKAGES names by its exact name (dovecot-pop3d):
      # that is the README asking for one part to go; a package the service needs is still kept by purge_takes_kept
      [[ $pat == *[*?[]* ]] && in_list "$p" "${REMOVE_PACKAGES[@]}" && continue
      return 0
    done
  done
  return 1
}

# ---------- what the README keeps ----------
# readme_kept PATH: the README or a keep list of the config names PATH (or the file a link at PATH ends at), so a step that
# would take a file, plug-in, job or hook out because no package installed it leaves it. REPLY says which source. Sources:
#  - the FILE field of README_SETTINGS entries ("/etc/default/x:ARGS" counts as /etc/default/x);
#  - the path keep lists: HOOK_KEEP (also its patterns, through hook_kept), MAIL_KEEP_PROGRAMS, LOGGING_PROGRAMS_KEEP,
#    MEDIA_PROGRAMS_KEEP, RSYNC_EXEC_KEEP, GIT_HOOKS_KEEP, IMMUTABLE_KEEP, APP_CONF_FILES, HAPROXY_EXTRA_CONF,
#    WEB_BACKUP_KEEP and MEDIA_KEEP_PATHS (without its stock folders). An entry is a file, or a folder whose files are all
#    kept, unless it is a folder of the whole system or of everybody's files (/usr/local/bin, /etc, /var/www, /home ...);
#  - full paths in the README text itself: README_FILE (the README saved as text or HTML), else a README file on a
#    desktop (not a .desktop link) that the player's own account (SELF_USER, on its own desktop) or root owns and that
#    neither its group nor others can write to: an intruder's account can leave a README that names its own backdoor.
#    Only the path itself, and not from a line that calls it unauthorized or says to remove it.
# What is read from the machine and not from the config passes the same test (_rk_trusted): a file in a kept folder or
# matched by a HOOK_KEEP pattern, and a link the config names or a link to a kept file.
# Kept is "from no package" only: what a kept file holds still counts (readme_kept_check, through readme_kept_say).
# Worked out once per set of values and kept in _RK_*. readme_kept_say PATH does the same and notes the kept file once.
declare -A _RK_FILE=() _RK_SAID=()
_RK_DIRS=(); _RK_DSRC=(); _RK_SIG=unset; _RK_ANY=0; _RK_RF=()
_RK_BROAD='^/(usr|usr/local|etc|bin|sbin|lib|lib32|lib64|libexec|boot|var|var/tmp|var/lib|var/www|var/www/html|var/ftp|var/spool|tmp|dev|dev/shm|run|home|usr/home|home/ftp|root|opt|srv|srv/ftp|srv/www|mnt|media|usr/bin|usr/sbin|usr/local/bin|usr/local/sbin|usr/lib|usr/local/lib|usr/libexec|usr/local/libexec|usr/share|usr/local/share|usr/local/etc|usr/local/www|etc/systemd|etc/systemd/system|etc/cron.d|etc/init.d|etc/rc.d|usr/local/etc/rc.d)$'
_rk_list() { # NAME: the words of a list or string option, when it is set
  [[ -v $1 ]] || return 0
  local -n _rk_a=$1; local -a _rk_w
  if [[ $(declare -p "$1" 2>/dev/null) == "declare -a"* ]]; then printf '%s\n' "${_rk_a[@]}"
  else read -ra _rk_w <<<"$_rk_a"; (( ${#_rk_w[@]} )) && printf '%s\n' "${_rk_w[@]}"; fi   # GIT_HOOKS_KEEP: blanks between paths
  return 0
}
# _rk_trusted FILE [FOLDER]: FILE (a link: the link itself) belongs to root, to the player's own account (SELF_USER) or
# to the owner of FOLDER (a folder of the config the file is in) when _rk_owner_ok takes that owner, and neither its group nor others can write to it (the
# mode of a link is not asked). For what is read from the machine: an account other than those could have put it there.
_rk_trusted() {
  local m o fo su
  read -r m _ o _ < <(LC_ALL=C ls -nd -- "$1" 2>/dev/null) || return 1
  [[ $m == l* || ( ${m:5:1} != w && ${m:8:1} != w ) ]] || return 1
  [[ $o == 0 ]] && return 0
  [[ -n ${SELF_USER:-} ]] && su=$(id -u "$SELF_USER" 2>/dev/null) && [[ $o == "$su" ]] && return 0
  [[ -n ${2:-} ]] && read -r _ _ fo _ < <(LC_ALL=C ls -nd -- "$2" 2>/dev/null) && [[ $fo == "$o" ]] || return 1
  # the kept folder's own owner: only an account the README lists, or a service account a required service runs as
  _rk_owner_ok "$o" && return 0
  [[ -n ${_RK_SAID_OWNER[$o]:-} ]] || { _RK_SAID_OWNER[$o]=1
    printf '%s\n' "[INFO] the files of $2 that belong to its owner (uid $o) are not taken as kept: that account is neither listed in the README nor one a required service runs as" >&2; }
  return 1
}
declare -gA _RK_SAID_OWNER=()
# _rk_owner_ok UID: an account of AUTHORIZED_ADMINS/AUTHORIZED_USERS, or a system account (below UID_MIN, not a second
# uid 0) that one of REQUIRED_SERVICES runs as (its configured user or the owner of one of its running processes).
_rk_owner_ok() {
  local o=$1 n u min=1000 s pid x
  n=$(getent passwd "$o" 2>/dev/null | cut -d: -f1); [[ -n $n ]] || return 1
  for u in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do [[ $u == "$n" ]] && return 0; done
  x=$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null); [[ $x =~ ^[0-9]+$ ]] && min=$x
  (( o > 0 && o < min )) || return 1
  [[ -n ${_RK_SVC_UIDS+x} ]] || {
    _RK_SVC_UIDS=" "
    for s in "${REQUIRED_SERVICES[@]}"; do
      if command -v systemctl >/dev/null 2>&1; then
        x=$(systemctl show -p User --value "$s" 2>/dev/null); [[ -n $x ]] && _RK_SVC_UIDS+="$(id -u "$x" 2>/dev/null) "
        x=$(systemctl show -p ControlGroup --value "$s" 2>/dev/null)
        [[ -n $x && -r /sys/fs/cgroup$x/cgroup.procs ]] && for pid in $(cat "/sys/fs/cgroup$x/cgroup.procs" 2>/dev/null); do
          _RK_SVC_UIDS+="$(awk '/^Uid:/ { print $2 }' "/proc/$pid/status" 2>/dev/null) "; done
      else
        x=$(sysrc -n "${s}_user" 2>/dev/null); [[ -n $x ]] && _RK_SVC_UIDS+="$(id -u "$x" 2>/dev/null) "
        pid=$(service "$s" status 2>/dev/null | grep -oE 'pid [0-9]+' | grep -oE '[0-9]+' | head -1)
        [[ -n $pid ]] && for pid in $pid $(pgrep -P "$pid" 2>/dev/null); do _RK_SVC_UIDS+="$(ps -o uid= -p "$pid" 2>/dev/null | tr -d ' ') "; done
      fi
    done; }
  [[ $_RK_SVC_UIDS == *" $o "* ]]
}
_rk_add() { # SOURCE PATH [dir]: PATH and the file it ends at; with "dir" a folder whose files are kept too
  local p=${2%/} r q
  [[ $p == /?* && $p != *$'\n'* ]] || return 0
  local -a qs=("$p")
  # a link the config names: the file it ends at only when root or the player made the link
  r=$(readlink -f "$p" 2>/dev/null); [[ -n $r && $r != "$p" ]] && { [[ ! -L $p ]] || _rk_trusted "$p"; } && qs+=("$r")
  for q in "${qs[@]}"; do
    [[ -n ${_RK_FILE[$q]:-} ]] || _RK_FILE[$q]=$1
    [[ ${3:-} == dir && ! $q =~ $_RK_BROAD ]] && { _RK_DIRS+=("$q"); _RK_DSRC+=("$1"); }
  done
  _RK_ANY=1
}
readme_text_paths() { # FILE...: the full paths a README names, one a line
  LC_ALL=C awk -v q="'" '
    { s = $0; gsub(/\r/, "", s)
      gsub(/<\/?([Bb][Rr]|[Pp]|[Ll][Ii]|[Dd][Ii][Vv]|[Tt][Rr]|[Hh][1-6])([ \/][^>]*)?>/, "\n", s); gsub(/<[^>]*>/, " ", s)
      gsub(/&nbsp;/, " ", s); gsub(/&quot;/, "\"", s); gsub(/&#39;|&apos;/, q, s)
      gsub(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^ \t"<>]*/, " ", s)
      n = split(s, L, "\n")
      for (i = 1; i <= n; i++) { l = tolower(L[i])
        if (l ~ /unauthori[sz]ed|malicious|backdoor|prohibited|forbidden|not (be )?(allowed|permitted)|illegal|hacking tool/) continue
        if (l ~ /remov|delet|uninstall/ && l !~ /(not|n.t|never)[^.]*(remov|delet|uninstall)/) continue
        t = " " L[i]; re = "[ \t\"(`=" q "]/[A-Za-z0-9._+@%~-]+(/[A-Za-z0-9._+@%~-]+)*"
        while (match(t, re)) { p = substr(t, RSTART + 1, RLENGTH - 1); t = substr(t, RSTART + RLENGTH); sub(/[.]+$/, "", p); if (p ~ /^\/./) print p } } }' "$@" 2>/dev/null
}
_readme_kept_load() {
  local sig e f k x
  # no command substitution here: this runs for every file from no package a step asks about
  sig="${README_SETTINGS[*]-}|${README_FILE[*]-}|${HOOK_KEEP[*]-}|${MAIL_KEEP_PROGRAMS[*]-}|${LOGGING_PROGRAMS_KEEP[*]-}|${MEDIA_PROGRAMS_KEEP[*]-}|${RSYNC_EXEC_KEEP[*]-}|${GIT_HOOKS_KEEP[*]-}|${IMMUTABLE_KEEP[*]-}|${APP_CONF_FILES[*]-}|${HAPROXY_EXTRA_CONF[*]-}|${WEB_BACKUP_KEEP[*]-}|${MEDIA_KEEP_PATHS[*]-}"
  [[ $sig == "$_RK_SIG" ]] && return 0
  _RK_SIG=$sig; unset _RK_SVC_UIDS; _RK_FILE=(); _RK_DIRS=(); _RK_DSRC=(); _RK_ANY=0; _RK_RF=()
  if [[ -v README_SETTINGS ]]; then
    for e in "${README_SETTINGS[@]}"; do
      IFS='|' read -ra x <<<"${e//\\|/$'\x01'}|"; f=${x[1]:-}; f=${f#"${f%%[![:space:]]*}"}; f=${f%"${f##*[![:space:]]}"}
      [[ $f =~ ^(/[^:]*):[A-Za-z_][A-Za-z0-9_]*$ ]] && f=${BASH_REMATCH[1]}
      _rk_add "README_SETTINGS (FILE)" "$f"
    done
  fi
  for k in HOOK_KEEP MAIL_KEEP_PROGRAMS LOGGING_PROGRAMS_KEEP MEDIA_PROGRAMS_KEEP RSYNC_EXEC_KEEP GIT_HOOKS_KEEP IMMUTABLE_KEEP APP_CONF_FILES HAPROXY_EXTRA_CONF WEB_BACKUP_KEEP MEDIA_KEEP_PATHS; do
    while IFS= read -r e; do
      [[ $k == MEDIA_KEEP_PATHS && ${e%/} =~ ^/(srv|var/www|usr/local/www|var/ftp|home/ftp)$ ]] && continue   # the example's stock folders
      [[ $k == HOOK_KEEP && $e == *[*?[]* ]] && continue                                                      # a pattern: hook_kept
      _rk_add "$k" "$e" dir
    done < <(_rk_list $k)
  done
  local -a rf=()
  [[ -v README_FILE ]] && rf=("${README_FILE[@]}")
  if (( ! ${#rf[@]} )); then
    local m o su="" own="" out=""
    [[ -n ${SELF_USER:-} ]] && su=$(id -u "$SELF_USER" 2>/dev/null)
    if [[ ${SELF_USER:-} == root ]]; then own=/root/Desktop/; elif [[ -n ${SELF_USER:-} ]]; then own="/home/$SELF_USER/Desktop/ /usr/home/$SELF_USER/Desktop/"; fi
    for f in /root/Desktop/README* /home/*/Desktop/README* /usr/home/*/Desktop/README*; do
      [[ -f $f && ! -L $f && $f != *.desktop ]] && (( $(wc -c <"$f") < 4194304 )) || continue
      # root's, or the player's own on the player's own desktop; never another account's, never one others can write to
      read -r m _ o _ < <(LC_ALL=C ls -nd -- "$f" 2>/dev/null)
      if [[ ${m:5:1} != w && ${m:8:1} != w ]] && { [[ $o == 0 ]] || { [[ -n $su && $o == "$su" ]] && [[ " $own " == *" ${f%/*}/ "* ]]; }; }; then rf+=("$f")
      else out+=" $f"; fi
    done
    [[ -n $out ]] && info "README files left out of what the README keeps (another account's, or others can write to them):$out" >&2
  fi
  for f in "${rf[@]}"; do [[ -f $f && -r $f ]] || continue
    _RK_RF+=("$f")
    while IFS= read -r e; do _rk_add "the README ($f)" "$e"; done < <(readme_text_paths "$f")
  done
  [[ -v HOOK_KEEP ]] && (( ${#HOOK_KEEP[@]} )) && _RK_ANY=1
  return 0
}
# readme_sentences: the sentences of the README text (the same README files readme_kept reads: README_FILE, else a desktop
# README root or the player's own account owns), in lower case, one a line. Tags and entities are gone, a line is a line,
# paragraph or list item, cut into sentences at . ! ? and ; followed by a blank or the line end. readme_says and readme_one_file read these.
readme_sentences() {
  local f
  _readme_kept_load
  for f in "${_RK_RF[@]}"; do
    LC_ALL=C awk -v q="'" '
      { s = $0; gsub(/\r/, "", s)
        gsub(/<\/?([Bb][Rr]|[Pp]|[Ll][Ii]|[Dd][Ii][Vv]|[Tt][Rr]|[Hh][1-6])([ \/][^>]*)?>/, "\n", s); gsub(/<[^>]*>/, " ", s)
        gsub(/&nbsp;/, " ", s); gsub(/&quot;/, "\"", s); gsub(/&#39;|&apos;/, q, s); gsub(/&amp;/, "\\&", s)
        n = split(s, L, "\n")
        for (i = 1; i <= n; i++) { m = split(tolower(L[i]), SN, /[.!?;]([ \t]|$)/); for (j = 1; j <= m; j++) if (SN[j] != "") print SN[j] } }' "$f" 2>/dev/null
  done
  return 0
}
# readme_says ERE [ERE2]: a sentence of the README (readme_sentences) matches ERE, case ignored, and does not call it
# unauthorized, forbid it or say to take it out; with ERE2 the same sentence matches that too. A sentence that says no, never,
# nobody, none or nothing about it does not count.
readme_says() {
  readme_sentences | LC_ALL=C awk -v re="$1" -v re2="${2:-}" '
    found { next }
    { l = $0
      if (l ~ /unauthori[sz]ed|malicious|prohibited|forbidden|not (be )?(allowed|permitted)|n.t (allow|permit)|must not|should not|disabl|turn(ed)? off|no longer|remov|delet/) next
      if (l ~ /(^|[^a-z])(no|never|nobody|none|nothing)([^a-z]|$)/) next
      if (l ~ tolower(re) && (re2 == "" || l ~ tolower(re2))) found = 1 }
    END { exit !found }'
}
readme_kept() {
  local p=${1:-} c i d r=""
  REPLY=""
  [[ $p == /?* ]] || return 1
  _readme_kept_load
  (( _RK_ANY )) || return 1
  local -a cs=("$p")
  # through a link only when root or the player made it: a link anywhere to a kept file would make its own place kept
  if [[ -L $p ]]; then _rk_trusted "$p" && r=$(readlink -f "$p" 2>/dev/null)
  elif [[ -L ${p%/*} ]]; then _rk_trusted "${p%/*}" && r=$(readlink -f "$p" 2>/dev/null); fi
  [[ -n $r && $r != "$p" ]] && cs+=("$r")
  for c in "${cs[@]}"; do
    [[ -n ${_RK_FILE[$c]:-} ]] && { REPLY=${_RK_FILE[$c]}; return 0; }
    # a file in a kept folder or one a HOOK_KEEP pattern matches: the machine says it is there, so it passes _rk_trusted
    for i in "${!_RK_DIRS[@]}"; do d=${_RK_DIRS[i]}; [[ $c == "$d"/* ]] && _rk_trusted "$c" "$d" && { REPLY="${_RK_DSRC[i]}, folder $d"; return 0; }; done
    hook_kept "$c" && _rk_trusted "$c" && { REPLY=HOOK_KEEP; return 0; }
  done
  return 1
}
readme_kept_say() { # PATH: readme_kept, and an INFO line (on stderr: callers read stdout) the first time for each path;
  # then readme_kept_check: what the kept file holds still counts
  readme_kept "${1:-}" || return 1
  [[ -n ${_RK_SAID[$1]:-} ]] && return 0
  _RK_SAID[$1]=1
  # a step that asked inside $(...) does not keep _RK_SAID: once a run, by the log
  grep -qsF "] $1 is from no package, but " "${CP_LOG:-/dev/null}" && return 0
  local src=$REPLY
  info "$1 is from no package, but $src names it: it stays" >&2
  readme_kept_check "$1" >&2
  REPLY=$src
  return 0
}
# ---------- never close a program the config opens ----------
# listen_stays WHO PORT [KEYS] [FILE] [LOCAL]: every step asks this before it narrows where a program listens (listen_addresses,
# bind-address, bindIp, bind_address, ListenAddress, inet_interfaces, http-address, a start option such as --bind_ip, or a
# setting that switches the TCP port off, skip-networking and the like). PORT: the port the program really uses (from its
# settings, else its default), "5432" (TCP), "53/udp", or several with blanks. 0: the address stays, and one INFO line says why:
#  - the config's firewall list lets PORT in: UFW_ALLOW on Linux, FW_ALLOW on FreeBSD ("5432", "5432/tcp", "30000:30049/tcp",
#    "80,443/tcp", a service or ufw application name, "from 10.0.0.0/8 to any port 5432");
#  - a README_SETTINGS entry names one of KEYS ("listen_addresses", "bind-address|bind_address"): its KEY field without
#    section or path, case, "-", "_" and "." not counted;
#  - the README or a keep list keeps FILE (readme_kept), other than as the FILE of a README_SETTINGS entry of another key.
# LOCAL: the config's own local-only setting that asks for this narrowing (e.g. "DATABASES_LOCAL_ONLY=(mongod)"). It wins:
# 1, and when one of the reasons above holds as well, a red line says the config says both. 1: narrow it as before.
# The line goes to stderr when stdout is captured (STDERR=1 in the caller's environment), once a run for each reason.
declare -gA _LISTEN_SAID=()
listen_rule_ports() { # one UFW_ALLOW or FW_ALLOW entry -> "LOW:HIGH/PROTO" a line (PROTO empty: tcp and udp)
  local r=$1 pr="" ps="" x i lo hi; local -a w parts
  r=${r%% comment *}; r=${r#ufw }; r=${r#allow }; r=${r#limit }; r=${r#in }; r=${r#"${r%%[![:space:]]*}"}; r=${r%"${r##*[![:space:]]}"}
  [[ -n $r ]] || return 0
  read -ra w <<<"$r"
  for (( i = 0; i < ${#w[@]}; i++ )); do
    [[ ${w[i]} == proto ]] && pr=${w[i+1]:-}
    [[ ${w[i]} == port ]] && ps=${w[i+1]:-}
  done
  # "allow OpenSSH", "allow Apache Full": a ufw application profile
  if [[ -z $ps && ( ${#w[@]} -gt 1 || ! ${w[0]} =~ ^[0-9] ) ]] && [[ -d /etc/ufw/applications.d ]]; then
    x=$(awk -v n="[${r,,}]" 'tolower($0) == n { on = 1; next } /^\[/ { on = 0 } on && /^ports=/ { sub(/^ports=/, ""); print; exit }' /etc/ufw/applications.d/* 2>/dev/null)
    if [[ -n $x ]]; then
      for x in ${x//|/ }; do
        [[ $x == */* ]] && pr=${x#*/} || pr=""; x=${x%/*}
        IFS=, read -ra parts <<<"$x"; for i in "${parts[@]}"; do [[ $i =~ ^([0-9]+)([:-]([0-9]+))?$ ]] && echo "${BASH_REMATCH[1]}:${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}/$pr"; done
      done
      return 0
    fi
  fi
  [[ -n $ps ]] || ps=${w[0]}
  [[ $ps == */* ]] && { pr=${ps#*/}; ps=${ps%%/*}; }
  IFS=, read -ra parts <<<"$ps"
  for x in "${parts[@]}"; do
    if [[ $x =~ ^([0-9]+)([:-]([0-9]+))?$ ]]; then lo=${BASH_REMATCH[1]}; hi=${BASH_REMATCH[3]:-$lo}; echo "$lo:$hi/$pr"
    elif [[ $x =~ ^[A-Za-z][A-Za-z0-9-]*$ ]]; then
      getent services "$x${pr:+/$pr}" 2>/dev/null | awk -v p="$pr" '{ split($2, a, "/"); print a[1] ":" a[1] "/" p; exit }'
    fi
  done
}
# listen_port_allowed PORT[/PROTO]: the config's firewall list lets that port in; REPLY: 'UFW_ALLOW ("5432/tcp")'
listen_port_allowed() {
  local n=${1%%/*} q=tcp l e r lo hi pr
  [[ $1 == */* ]] && q=${1#*/}
  REPLY=""
  [[ $n =~ ^[0-9]+$ ]] || return 1
  for l in UFW_ALLOW FW_ALLOW; do
    [[ -v $l ]] || continue
    local -n _lpa=$l
    for e in "${_lpa[@]}"; do
      # FreeBSD: a bare number is a TCP port
      while IFS= read -r r; do
        [[ $r =~ ^([0-9]+):([0-9]+)/(.*)$ ]] || continue
        lo=${BASH_REMATCH[1]}; hi=${BASH_REMATCH[2]}; pr=${BASH_REMATCH[3]}
        [[ $l == FW_ALLOW && -z $pr ]] && pr=tcp
        (( n >= lo && n <= hi )) && [[ -z $pr || $pr == "$q" ]] && { REPLY="$l (\"$e\")"; unset -n _lpa; return 0; }
      done < <(listen_rule_ports "$e")
    done
    unset -n _lpa
  done
  return 1
}
_listen_key() { local k=${1##*/}; k=${k##*]}; k=${k,,}; k=${k//[-_.]/}; echo "$k"; }
listen_stays() {
  local who=$1 ports=${2:-} keys=${3:-} file=${4:-} loc=${5:-} why="" p e k x f
  for p in $ports; do listen_port_allowed "$p" && { why="the config opens port $p in $REPLY"; break; }; done
  if [[ -z $why && -n $keys && -v README_SETTINGS ]]; then
    for e in "${README_SETTINGS[@]}"; do
      IFS='|' read -r _ f k _ <<<"${e//\\|/$'\x01'}"; k=$(_listen_key "$(sed 's/^[[:space:]]*//; s/[[:space:]]*$//' <<<"$k")")
      [[ -n $k ]] || continue
      for x in ${keys//|/ }; do [[ $(_listen_key "$x") == "$k" ]] && { why="README_SETTINGS names $x"; break 2; }; done
    done
  fi
  if [[ -z $why && -n $file ]] && readme_kept "$file" && [[ $REPLY != "README_SETTINGS (FILE)" ]]; then why="$REPLY keeps $file"; fi
  [[ -n $why ]] || return 1
  local line
  if [[ -n $loc ]]; then
    line="$who: the config says both: $loc, and $why - it is narrowed to this machine as $loc asks; one of the two is wrong"
    [[ -n ${_LISTEN_SAID[$line]:-} ]] || { _LISTEN_SAID[$line]=1; grep -qsF -- "$line" "${CP_LOG:-/dev/null}" || { if [[ ${STDERR:-} == 1 ]]; then report_red "$line" >&2; else report_red "$line"; fi; }; }
    return 1
  fi
  line="$who: where it listens stays as it is: $why"
  [[ -n ${_LISTEN_SAID[$line]:-} || ${_APP_REPLAY:-0} == 1 ]] || { _LISTEN_SAID[$line]=1; grep -qsF -- "] $line" "${CP_LOG:-/dev/null}" || { if [[ ${STDERR:-} == 1 ]]; then info "$line" >&2; else info "$line"; fi; }; }
  return 0
}
# readme_kept_check FILE: the README keeps FILE from "no package installed it", not from what it holds. A line that opens a
# listener or a shell or downloads and runs something, and a line that calls a program no package installed and the README
# does not name, are named in a red REPORT with the file, the line and the program. Nothing is taken out or switched off:
# the README keeps the file, so the line goes by hand.
readme_kept_check() {
  local f=$1 kind n t q r seen=" "
  [[ -f $f && -r $f ]] && (( $(wc -c <"$f") < 1048576 )) && LC_ALL=C grep -Iq . "$f" || return 0
  case $f in
    */systemd/*|*.service|*.timer|*.socket|*.path|*.mount) kind="the unit $f" ;;
    */cron*|*/crontabs/*|*/anacrontab|*/periodic/*) kind="the cron job $f" ;;
    */hooks/*|*hook*) kind="the hook $f" ;;
    *) kind=$f ;;
  esac
  # comment lines become empty, so the numbers stay those of the file
  local strip='{ t = $0; sub(/\r$/, "", t); s = t; sub(/^[ \t]+/, "", s); if (s ~ /^[#;]/) print ""; else print t }'
  while IFS=: read -r n t; do
    t=${t#"${t%%[![:space:]]*}"}; (( ${#t} > 200 )) && t="${t:0:200}..."
    seen+="$n "
    report_red "$kind, line $n: $t - it opens a listener or a shell, or downloads and runs something; the README keeps this file: take the line out by hand"
  done < <(awk "$strip" "$f" | grep -nE -- "$LISTEN_RE|$DECSH_SURE_RE|$_PBW_DL")
  while IFS=: read -r n q; do
    [[ $seen == *" $n "* ]] && continue
    [[ $q == /* ]] || q=${q#?}
    [[ $q != "$f" && -f $q && -x $q ]] || continue
    pkg_listed "$q" && continue
    r=$(readlink -f "$q" 2>/dev/null); [[ -n $r && $r != "$q" ]] && pkg_listed "$r" && continue
    is_protected_path "$q" && continue
    readme_kept "$q" && continue
    seen+="$n "
    t=$(awk "$strip" "$f" | sed -n "${n}p"); t=${t#"${t%%[![:space:]]*}"}; (( ${#t} > 200 )) && t="${t:0:200}..."
    report_red "$kind, line $n, calls $q, which no package installed and the README does not name: $t - nothing is switched off; the README keeps this file: take the line out by hand"
  done < <(awk "$strip" "$f" | grep -noE -- '(^|[][:space:]"'"'"'=;|&(`:@+!-])/[A-Za-z0-9._+@%~/-]+')
  return 0
}

# ---------- include lines of a program's main settings file ----------
# A line of the main file that reads a second file (pgbouncer and tor %include, sshd Include, nginx include, MySQL/MariaDB
# !include and !includedir, dnsmasq conf-file and conf-dir, squid include, unbound include:, mosquitto include_dir, proftpd
# Include) makes the program read that file as its own: the weak values there count, and a scored "second file" is only
# repaired when nothing reads it any more. include_lines WHO NAMES MAIN KIND [CHECK] [WEAK]:
#  - WHO: the name in the messages; NAMES: an ERE of the names a README uses for the program ("pgbouncer|pg-bouncer");
#  - MAIN: the main settings file; KIND: how its include lines are written (one of the words of include_list);
#  - CHECK: the program's own config test, run after the edit outside lib/apps (inside, app_commit runs its own check);
#  - WEAK: an ERE of the lines the toolkit would change in MAIN (lower case), to name them in the included file.
# An include line is left alone when what it reads is from a package (a folder: the folder), the README or a keep list names it
# (readme_kept), it is a file of the scoring engine, or it is not there (nothing is read). The others:
#  - the README says the program reads no other settings file, or names the one file it reads (readme_one_file): the line is
#    commented out ("# disabled by cp scripts: "), a copy of MAIN in the backup folder first, each line named in the output;
#    in lib/apps through app_edit (its check and restart, put back alone when refused), elsewhere through fix with CHECK, the
#    line put back when CHECK fails;
#  - without such a sentence: a red REPORT of the line and of the weak lines in the file it reads; nothing is changed.
# INCLUDE_OFF: the number of lines commented out (or that an audit would comment out), for callers that list the files again;
# INCLUDE_FOUND: the number of include lines that read a file from no package the README does not name (out or reported).
INCLUDE_OFF=0; INCLUDE_FOUND=0
# SSHD_WEAK_RE: the sshd_config lines (lower case) 30-ssh.sh of either system changes, for include_lines
SSHD_WEAK_RE='^(permitrootlogin[ \t=]+(yes|without-password)|permitemptypasswords[ \t=]+yes|passwordauthentication[ \t=]+yes|permituserenvironment[ \t=]+yes|permituserrc[ \t=]+yes|hostbasedauthentication[ \t=]+yes|ignorerhosts[ \t=]+no|x11forwarding[ \t=]+yes|usepam[ \t=]+no|strictmodes[ \t=]+no|maxauthtries[ \t=]+([4-9]|[1-9][0-9])|revokedkeys[ \t=]+none|authorizedkeys(file|command)[ \t=]|exposeauthinfo[ \t=]+yes|printlastlog[ \t=]+no|gatewayports[ \t=]+yes|permittunnel[ \t=]+yes|loglevel[ \t=]+quiet|(ciphers|macs|kexalgorithms)[ \t=]|acceptenv[ \t=]|forcecommand[ \t=]|chrootdirectory[ \t=]|match[ \t])'
# TOR_WEAK_RE: the torrc lines torrc_stream changes (lower case), for include_lines
TOR_WEAK_RE='^(safelogging[ \t]+0|connectionpadding[ \t]+0|reducedconnectionpadding[ \t]+1|disabledebuggerattachment[ \t]+0|safesocks[ \t]+0|httptunnelport[ \t]+[1-9]|control(port|socket)[ \t]|bridge[ \t]|usebridges[ \t]+1|sockspolicy[ \t]+accept[ \t]+[*]|exitrelay[ \t]+1|user[ \t]+(root|toor|0)[ \t]*$|log[ \t]+(debug|info))'
# DNSMASQ_WEAK_RE: the dnsmasq lines its hardeners change or judge (lower case), for include_lines
DNSMASQ_WEAK_RE='^(user[ \t]*=[ \t]*(root|toor|0)|(dhcp-(lua)?script|conf-script)[ \t]*=|log-facility[ \t]*=|log-queries|address[ \t]*=|server[ \t]*=|enable-tftp|tftp-root[ \t]*=|interface[ \t]*=|listen-address[ \t]*=|except-interface)'
# SQUID_WEAK_RE, MQTT_WEAK_RE: the squid.conf and mosquitto.conf lines their hardeners change or judge (lower case)
SQUID_WEAK_RE='^(http_access[ \t]+allow[ \t]+all|url_rewrite_program|store_id_program|redirect_program|auth_param[ \t]+[a-z]+[ \t]+program|external_acl_type|httpd_suppress_version_string[ \t]+off|forwarded_for[ \t]+on|request_body_max_size[ \t]+0|(icp|htcp)_port[ \t]+[1-9]|dns_nameservers|cache_peer|http_port[ \t])'
MQTT_WEAK_RE='^(allow_anonymous[ \t]+true|listener[ \t]|password_file[ \t]|acl_file[ \t]|user[ \t]+(root|toor|0)[ \t]*$|(auth_|global_)?plugin[ \t]|connection[ \t]|address(es)?[ \t]|bind_address[ \t]|allow_zero_length_clientid[ \t]+true|connection_messages[ \t]+false)'
# include_list KIND FILE -> "LINENO<TAB>TARGET...<TAB>LINE" for each active include line; TARGET is a full path (a relative one
# is taken from FILE's folder), a pattern or a folder, several with blanks (sshd and squid take more than one on a line).
include_list() {
  local d; d=$(dirname -- "$(readlink -f -- "$2" 2>/dev/null || echo "$2")")
  [[ -f $2 && -r $2 ]] || return 0
  LC_ALL=C awk -v K="$1" -v D="$d" '
    function abs(p) { gsub(/^["\047]+|["\047]+$/, "", p); if (p == "") return ""; if (p !~ /^\//) p = D "/" p; return p }
    function words(v,   n, w, i, o) { o = ""; n = split(v, w, /[ \t]+/); for (i = 1; i <= n; i++) if (w[i] != "") o = o (o == "" ? "" : " ") abs(w[i]); return o }
    { t = $0; sub(/\r$/, "", t); s = t; sub(/^[ \t]+/, "", s); l = tolower(s); out = ""; v = s
      if (s == "" || s ~ /^(#|;)/) next }
    (K == "pgbouncer" || K == "tor") && s ~ /^%include[ \t]/ { sub(/^%include[ \t]+/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v); out = abs(v) }
    K == "sshd" && l ~ /^include([ \t]|=)/ { sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v); out = words(v) }
    K == "nginx" && s ~ /^include[ \t]/ { sub(/^include[ \t]+/, "", v); if (v !~ /^[^;]*;[ \t]*(#.*)?$/) next; sub(/[ \t]*;.*$/, "", v); out = abs(v) }
    K == "mysql" && l ~ /^!include(dir)?[ \t]/ { sub(/^![A-Za-z]+[ \t]+/, "", v); sub(/[ \t]+$/, "", v); out = abs(v) }
    K == "dnsmasq" && s ~ /^conf-(file|dir)[ \t]*=/ { sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/,.*$/, "", v); sub(/[ \t]+$/, "", v); out = abs(v) }
    K == "squid" && s ~ /^include[ \t]/ { sub(/^include[ \t]+/, "", v); sub(/[ \t]+#.*$/, "", v); out = words(v) }
    K == "unbound" && s ~ /^include(-toplevel)?:/ { sub(/^include(-toplevel)?:[ \t]*/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v); out = abs(v) }
    K == "mosquitto" && s ~ /^include_dir[ \t]/ { sub(/^include_dir[ \t]+/, "", v); sub(/[ \t]+$/, "", v); out = abs(v) }
    K == "proftpd" && l ~ /^include[ \t]/ { sub(/^[^ \t]+[ \t]+/, "", v); sub(/[ \t]+#.*$/, "", v); sub(/[ \t]+$/, "", v); out = abs(v) }
    out != "" { print NR "\t" out "\t" t }' "$2"
}
# include_files TARGET: the files a target reads (a pattern expanded, a folder: the files in it)
include_files() {
  local x
  if [[ $1 == *[*?[]* ]]; then for x in $1; do [[ -f $x ]] && printf '%s\n' "$x"; done
  elif [[ -d $1 ]]; then for x in "${1%/}"/*; do [[ -f $x ]] && printf '%s\n' "$x"; done
  elif [[ -f $1 ]]; then printf '%s\n' "$1"; fi
  return 0
}
# include_kept TARGET: 0 when what TARGET reads stays (see include_lines); REPLY says why. A pattern stands for its folder.
include_kept() {
  local t=${1%/} p
  REPLY=""
  if [[ $t == *[*?[]* ]]; then p=${t%%[*?[]*}; p=${p%/*}; [[ -n $p ]] || p=/
  else p=$t; fi
  [[ -e $p ]] || { REPLY="it is not there"; return 0; }
  [[ $t == *[*?[]* && -z $(include_files "$t") ]] && { REPLY="it reads no file now"; return 0; }
  is_protected_path "$p" && { REPLY="a file of the scoring engine"; return 0; }
  if [[ -d $p ]]; then pkg_dir_listed "$p" && { REPLY="its folder is from a package"; return 0; }
  else pkg_listed "$p" && { REPLY="from a package"; return 0; }; fi
  readme_kept "$p" && { REPLY="$REPLY names it"; return 0; }
  readme_kept "$t" && { REPLY="$REPLY names it"; return 0; }
  return 1
}
# pkg_dir_listed DIR: a package installed the folder (dpkg lists folders). freebsd/lib/common.sh has its own: pkg lists files only.
pkg_dir_listed() { pkg_listed "$1"; }
# readme_one_file NAMES MAIN: a sentence of the README (readme_sentences) names the program (NAMES, an ERE, as a word) or its
# MAIN file and says that it reads no other settings file, or names the one file it reads. REPLY: that sentence.
readme_one_file() {
  REPLY=$(readme_sentences | LC_ALL=C awk -v names="${1,,}" -v main="${2,,}" '
    found { next }
    { l = $0; gsub(/[ \t]+/, " ", l); w = " " l " "; gsub(/[^a-z0-9_.\/-]+/, " ", w)
      if (!(w ~ ("[ /](" names ")[ /.]") || (main != "" && index(l, main)))) next
      cf = "(settings?|configuration|config|conf|options?|include[ds]?)"
      if (l ~ ("(^|[^a-z])no (other|second|further|additional|extra|more|outside) (" cf " )?files?") ||
          l ~ ("(not|n.t|never) (read|use|load|include|take|pull|source)s?( in)? (any |an? |one )?(other|another|second|further|additional|extra|more|outside|included) ") ||
          l ~ ("(only|sole|single|one) " cf " files?( (it|that it|which it|the program) (reads|uses|loads|has))?( is| are|:)") ||
          l ~ ("(only|sole|single) " cf " file") && l ~ /\// ||
          l ~ ("(reads?|uses?|loads?|takes?|gets?|has) (all )?(its |his |the )?(settings|configuration|config|options) (only|just|solely|exclusively) (from|in) ") ||
          l ~ ("(settings|configuration|options) (are|is|live|lives|stay|stays|come|comes) (only|just|solely|exclusively) (in|from) ") ||
          l ~ ("(reads?|uses?|loads?) (only|just|solely) (one|a single|its own|its main|the main|the one) (" cf " )?file") ||
          l ~ ("(reads?|uses?|loads?) (only|just|solely) \\/")) { print l; found = 1 } }')
  [[ -n $REPLY ]]
}
# include_off_stream FILE LINE: FILE with every active line equal to LINE (blanks around it not counted) commented out
include_off_stream() {
  _IO_X=$2 LC_ALL=C awk 'function trim(v) { sub(/\r$/, "", v); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v); return v }
    BEGIN { x = trim(ENVIRON["_IO_X"]) } trim($0) == x { print "# disabled by cp scripts: " $0; next } { print }' "$1"
}
# include_off_apply FILE CHECK LINE: the line out of FILE (backed up), put back when CHECK fails
include_off_apply() {
  local f=$1 chk=$2 x=$3
  cmp -s <(include_off_stream "$f" "$x") "$f" && { echo "$f has no active line '$x' (any more)"; return 1; }
  undo_save "$f" || return 1
  edit_file_with "$f" include_off_stream "$f" "$x" || { undo_back "$f"; return 1; }
  if [[ -n $chk ]] && ! eval "$chk" >/dev/null 2>&1; then echo "$chk refused $f without the line '$x': put back"; undo_back "$f"; return 1; fi
  undo_drop; return 0
}
# include_weak WEAK FILE...: the lines of those files that match WEAK (lower case), "file:line: text", at most 8
include_weak() {
  local re=$1; shift
  (( $# )) || return 0
  _IW_RE=$re LC_ALL=C awk 'BEGIN { re = ENVIRON["_IW_RE"] } FNR == 1 { f = FILENAME } { t = $0; sub(/\r$/, "", t); s = t; sub(/^[ \t]+/, "", s)
      if (s == "" || s ~ /^(#|;)/ || re == "" || tolower(s) !~ re) next
      if (tolower(s) ~ /(pass(word)?|secret|token|psk|key)[^a-z]*[ \t=:]/) sub(/[ \t=:].*$/, " (value hidden)", s)
      if (++n <= 8) print f ":" FNR ": " s }' "$@"
}
include_lines() {
  local who=$1 names=$2 main=$3 kind=$4 chk=${5:-} weak=${6:-} n tg x line why say=0 f apps=0 w nf
  local -a fs ts
  INCLUDE_OFF=0; INCLUDE_FOUND=0
  [[ -f $main ]] || return 0
  [[ -n ${_APP_T:-} ]] && declare -F app_edit >/dev/null && apps=1
  while IFS=$'\t' read -r n tg line; do
    why="" x="" nf=0; read -ra ts <<<"$tg"   # read: a pattern stays a pattern
    for x in "${ts[@]}"; do include_kept "$x" || { why+="${why:+, }$x"; nf=$((nf+1)); }; done
    [[ -n $why ]] || continue
    INCLUDE_FOUND=$((INCLUDE_FOUND+1))
    if (( nf < ${#ts[@]} )); then
      report_red "$who: $main line $n ($line) reads $why, from no package and not named in the README, together with other files on the same line - take $why out of the line by hand"
      continue
    fi
    if (( say == 0 )); then readme_one_file "$names" "$main" && say=1 || say=2; fi
    if (( say == 1 )); then
      INCLUDE_OFF=$((INCLUDE_OFF+1))
      w="the include line '$line' (line $n) reads $why, from no package and not named in the README, and the README says: \"$REPLY\""
      if (( apps )); then app_edit "$main" "$w - commented out" include_off_stream "$line"
      else fix "$who: $main: comment out $w (a copy is kept${chk:+; $chk checks it, the line goes back when it fails})" include_off_apply "$main" "$chk" "$line"; fi
    else
      fs=(); while IFS= read -r f; do fs+=("$f"); done < <(for x in "${ts[@]}"; do include_files "$x"; done)
      w=$(include_weak "$weak" "${fs[@]}" | paste -sd';' - | sed 's/;/; /g')
      report_red "$who: $main line $n ($line) makes it read $why, a file from no package that the README does not name, as its own settings: ${w:-no line there that the script would change in $main}${w:+ (weak lines there)}. Nothing changed: the README does not say $who reads no other settings file - when it does, or names the one file, the line is commented out; else take it out by hand"
    fi
  done < <(include_list "$kind" "$main")
  return 0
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
# is_pkg_file PATH: a package installed PATH, or the README keeps it (readme_kept: the steps that take out what no package
# brought ask this). pkg_listed PATH: only the package list, for the steps that judge a packaged file in some other way.
is_pkg_file() { # REPLY of the caller stays as it is: many steps hold the path they judge in it
  pkg_listed "$@" && return 0
  local REPLY
  readme_kept_say "${1:-}"
}
pkg_listed() { # call directly, not inside $(...), so the cache is kept
  local c
  [[ -n ${1:-} ]] || return 1
  pkg_cache_load
  [[ -n ${_DPKG_FILES[$1]:-} ]] && return 0   # as dpkg writes it: no need to follow links (a few ms each)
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
# "env ... apt-get" and "timeout ... apt-get" start the program, not this function: they get the wait from the file.
[[ -n ${APT_CONFIG:-} || ! -r $CP_ROOT/lib/apt-wait.conf ]] || export APT_CONFIG="$CP_ROOT/lib/apt-wait.conf"
apt-get() { DEBIAN_FRONTEND=${DEBIAN_FRONTEND:-noninteractive} command apt-get -o DPkg::Lock::Timeout=300 "$@"; }

# apt_would_remove <apt-get args...> : packages a command would remove (simulation only)
apt_would_remove() { apt-get -s "$@" 2>/dev/null | awk '/^(Remv|Purg) /{print $2}' | sort -u; }

# purge_takes_kept NAME...: the protected packages (a required service's, REQUIRED_PACKAGES ...) that purging NAME would
# take with it, because they depend on it; nothing when there are none.
purge_takes_kept() { local p; while read -r p; do [[ -n $p ]] && is_protected_pkg "${p%%:*}" && echo "$p"; done < <(apt_would_remove purge "$@"); return 0; }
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

# ---------- network time limit of the updates step ----------
# A package mirror that does not answer made every fetch wait the tools' long default timeouts (17 minutes on one image).
# The network part of 120-updates.sh (package index, downloads) gets UPDATE_MAX_MIN minutes in all. Nothing that installs
# runs under it: stopping dpkg or pkg half way breaks the package database.
net_limit_start() { NET_END=$(( $(date +%s) + $(awk -v m="${UPDATE_MAX_MIN:-12}" 'BEGIN { m += 0; printf "%d", (m > 0 ? m : 12) * 60 }') )); NET_LATE=0; }
net_run() { # CMD ARGS...: CMD in the time that is left; 124 and NET_LATE=1 when the limit cuts it (no limit before net_limit_start)
  [[ -n ${NET_END:-} ]] || { "$@"; return; }
  local s=$(( NET_END - $(date +%s) )) rc
  (( s > 0 )) || { NET_LATE=1; return 124; }
  timeout -k 10 "$s" "$@"; rc=$?
  (( rc == 124 || rc == 137 )) && { NET_LATE=1; rc=124; }
  return $rc
}
# net_why OUTPUT RC HOST: why a test download failed, in a few words, from what curl, wget, apt-helper or fetch printed.
net_why() {
  local o=${1,,} c
  if (( $2 == 124 || $2 == 137 )); then
    local h=${3%:*}
    # An address needs no lookup; for a name, the lookup alone tells a dead DNS server from a dead mirror.
    if [[ $h =~ ^[0-9.]+$ || $h == *:* ]] || timeout 2 getent hosts "$h" >/dev/null 2>&1; then echo "no answer"; else echo "no answer to the name lookup"; fi
    return
  fi
  case $o in
    *resolv*|*"no address record"*|*"name or service not known"*|*"host not found"*|*"nodename nor servname"*) echo "name lookup failed" ;;
    *"timed out"*|*timeout*) echo "connection timed out" ;;
    *refused*|*unreachable*|*"could not connect"*|*"failed to connect"*|*"connection failed"*) echo "no connection" ;;
    *)
      c=$(grep -oE '(^|[^0-9.])[45][0-9]{2}([^0-9.]|$)' <<<"$o" | grep -oE '[45][0-9]{2}' | head -1)
      [[ -n $c ]] && echo "answered HTTP $c" || echo "download failed (exit $2)" ;;
  esac
}
# second_mirror HOST: the mirror to use for HOST when it does not answer: the last UPDATE_SECOND_MIRRORS entry
# "host=other" for it, else the built-in one (MIRRORS_BUILTIN of the module). "other" may carry a path, or a scheme.
second_mirror() {
  local e h=${1,,} m="" found=0
  for e in "${MIRRORS_BUILTIN[@]}" "${UPDATE_SECOND_MIRRORS[@]}"; do
    [[ $e == *=* && ${e%%=*} == "$h" ]] || continue
    m=${e#*=}; found=1
  done
  # A country mirror of the Ubuntu archive (us.archive.ubuntu.com) takes the archive's second mirror.
  (( found )) || { [[ $h == *.archive.ubuntu.com ]] && m=$(second_mirror archive.ubuntu.com); }
  echo "$m"
}
# url_swap URL HOST NEW: URL with its scheme://HOST replaced: NEW with a scheme replaces both, else only the host.
url_swap() {
  local sch=${1%%://*} rest=${1#*://}; rest=${rest:${#2}}
  if [[ $3 == *://* ]]; then echo "${3%/}$rest"; else echo "$sch://${3%/}$rest"; fi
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
DEB_MAIN='^[^#]*//(deb|cdn-fastly\.deb|ftp(\.[a-z]+)?|http\.us)\.debian\.org/debian/?$'; DEB_SEC='security\.debian\.org|debian-security'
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
# .sources stanzas (deb822): field names in any letter case, and a value may go on in the next line, which starts with a space.
APT_STANZA_AWK='
  function parse(   i, f, p) { split("", V); f = ""
    for (i = 1; i <= n; i++) {
      F[i] = ""; if (L[i] ~ /^#/) continue
      if (L[i] ~ /^[ \t]/) { F[i] = f; V[f] = V[f] " " L[i]; continue }
      p = index(L[i], ":"); f = tolower(substr(L[i], 1, p - 1)); sub(/[ \t]+$/, "", f); F[i] = f; V[f] = substr(L[i], p + 1)
    } }
  function val(k,   v) { v = tolower(V[k]); gsub(/[ \t\r]+/, " ", v); sub(/^ /, "", v); sub(/ $/, "", v); return v }
'
# The words apt takes for yes and no (its StringToBool), in every kind of file.
APT_YES='(yes|true|1|on|with|enable)'; APT_NO='(no|false|0|off|without|disable)'
src_active() { # "address suite file" (tabs) of every active package source
  local f
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do [[ -f $f ]] && awk '
    /^[ \t]*deb[ \t]/ { l = $0; sub(/[ \t]#.*/, "", l); sub(/^[ \t]*deb[ \t]+/, "", l); sub(/^\[[^]]*\][ \t]*/, "", l); split(l, a, /[ \t]+/)
      if (a[1] !~ /^cdrom:/) print a[1] "\t" a[2] "\t" FILENAME }' "$f"; done
  for f in /etc/apt/sources.list.d/*.sources; do [[ -f $f ]] && awk -v no="^$APT_NO\$" "$APT_STANZA_AWK"'
    function flush(   i, j, u, s, a, b) { parse(); u = split(V["uris"], a, /[ \t\r]+/); s = split(V["suites"], b, /[ \t\r]+/)
      if (val("enabled") !~ no && (" " val("types") " ") ~ / deb /)
        for (i = 1; i <= u; i++) for (j = 1; j <= s; j++) if (a[i] != "" && b[j] != "") print a[i] "\t" b[j] "\t" FILENAME
      n = 0 }
    /^[ \t\r]*$/ { flush(); next } { L[++n] = $0 } END { flush() }' "$f"; done
}
fix_debian_sources() {
  [[ $OS_ID == debian && -f $DEB_SRC ]] || return 0
  # Only sources that are switched on count, in either kind of file: "Enabled: no" gives no updates.
  local act; act=$(src_active | cut -f1)
  # The security source alone can be missing while the main mirror is fine.
  if grep -Eq "$DEB_MAIN" <<<"$act" && ! grep -Eq "$DEB_SEC" <<<"$act"; then
    fix "add the Debian security source to $DEB_SRC (no security updates are configured)" debian_security_add
  fi
  grep -Eq "$DEB_MAIN|$DEB_SEC" <<<"$act" && return 0
  grep -E '^[[:space:]]*deb' "$DEB_SRC" | sed 's/^/      current: /'
  fix "replace the frozen/missing package sources in $DEB_SRC with the standard Debian main, updates and security sources [Debian documentation; untested for score]" debian_sources_repair
}
fix_os_sources() { fix_mint_sources; fix_debian_sources; }

# svc_snap FILE: the services that run now and the ports they listen on, for svc_back after a step that replaces
# programs or libraries. svc_back FILE WHAT: a service that ran before and does not now is started again and named,
# whether or not the README names it (a scoring program or a remote helper counts too); a listener that went away is named.
svc_snap() {
  { systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{ print "svc " $1 }'
    ss -Hltnu 2>/dev/null | awk '{ print "port " $1 " " $5 }'; } | sort -u >"$1"
}
svc_back() {
  local f=$1 what=$2 now u p; now=$(mktemp) || return 0
  svc_snap "$now"
  while read -r u; do
    if systemctl start "$u" >/dev/null 2>&1 && systemctl is-active --quiet "$u"; then end_warn "$u stopped while $what; started again"
    else err "$u stopped while $what and does not start again - look at it: systemctl status $u"; fi
  done < <(comm -23 <(sed -n 's/^svc //p' "$f") <(sed -n 's/^svc //p' "$now"))
  sleep 2; svc_snap "$now"
  while read -r p; do report "after $what nothing listens on $p any more (it did before)"; done < <(comm -23 <(sed -n 's/^port //p' "$f") <(sed -n 's/^port //p' "$now"))
  rm -f "$now"
}
# deb_file_restore PACKAGE PATH: only PATH comes back as the package has it. The .deb is fetched into a folder of its own,
# that one file is taken out of it and checked against dpkg's md5sum, then put in place in one move, with the package's
# owner and mode. No other file and no other package is touched. 1, and REPLY says why, when that cannot be done.
deb_file_restore() {
  local pk=$1 rel=${2#/} t d ms want got dir tgt
  t=$(mktemp -d) || { REPLY="no temporary folder"; return 1; }
  # the version that is installed: dpkg's checksums are of that one, a newer one in the sources has others
  local v; v=$(dpkg-query -W -f='${Version}' "$pk" 2>/dev/null | head -n 1)
  if ! ( cd "$t" && apt-get download -q -o APT::Sandbox::User=root "$pk${v:+=$v}" ) >/dev/null 2>&1; then REPLY="apt-get download of $pk${v:+ $v} failed (package sources, or that version is no longer in them)"; rm -rf "$t"; return 1; fi
  d=$(ls "$t"/*.deb 2>/dev/null | head -n 1); mkdir -p "$t/x"
  if [[ -z $d ]] || ! dpkg-deb --fsys-tarfile "$d" 2>/dev/null | tar -xpf - -C "$t/x" "./$rel" 2>/dev/null || [[ ! -f $t/x/$rel ]]; then
    REPLY="the package $pk has no file $rel"; rm -rf "$t"; return 1; fi
  ms=$(ls "/var/lib/dpkg/info/$pk.md5sums" "/var/lib/dpkg/info/$pk":*.md5sums 2>/dev/null | head -n 1)
  want=$(awk -v f="$rel" 'substr($0, 35) == f { print $1 }' "$ms" 2>/dev/null); got=$(md5sum <"$t/x/$rel"); got=${got%% *}
  if [[ -z $want || $got != "$want" ]]; then REPLY="the copy in the downloaded package does not match dpkg's checksum"; rm -rf "$t"; return 1; fi
  dir=$(readlink -f "$(dirname "/$rel")"); tgt=$dir/${rel##*/}
  chattr -i -a "$tgt" 2>/dev/null
  if ! cp -p -- "$t/x/$rel" "$dir/.cp-restore.$$" || ! mv -f -- "$dir/.cp-restore.$$" "$tgt"; then rm -f -- "$dir/.cp-restore.$$"; REPLY="the copy into $dir failed"; rm -rf "$t"; return 1; fi
  rm -rf "$t"; return 0
}
# REINSTALL_CORE: packages whose reinstall replaces libraries under every running program; never reinstalled by a step
REINSTALL_CORE_RE='^(libc6|libc-bin|libc6-[a-z0-9]+|libpam[a-z0-9-]*|systemd|systemd-[a-z-]+|libsystemd[0-9]*|libudev[0-9]*|udev)$'
# deb_reinstall_safe PACKAGE: apt-get install --reinstall of that one package, after a dry run; 1 when it would replace
# a core package (REPLY names them) or fails
deb_reinstall_safe() {
  local core
  core=$(apt-get install --reinstall -s -y "$1" 2>/dev/null | awk '$1 == "Inst" || $1 == "Reinst" { print $2 }' | grep -E "$REINSTALL_CORE_RE" | sort -u | tr '\n' ' ')
  [[ -z $core ]] || { REPLY="it would replace ${core% } under every running program"; return 1; }
  apt-get install --reinstall -y -o Dpkg::Options::=--force-confold "$1"
}
# ---------- file editing ----------
# backup_file FILE: a copy in the backup folder, as FILE was before the first change of this run. For a link to a file
# (sites and apps are linked in from an "available" folder) it is the content that is kept, under the link's name and under
# the real one: a copy of the link alone brought nothing back.
backup_file() {
  local f=$1 r=$1
  is_apply || return 0
  [[ $f == /* && -e $f ]] || return 0
  [[ -L $f && -f $f ]] && r=$(readlink -f "$f")
  if [[ $r != "$f" ]]; then
    [[ -e "$CP_BACKUP$r" ]] || { mkdir -p "$CP_BACKUP$(dirname "$r")" && cp -a "$r" "$CP_BACKUP$r"; } || { rm -rf -- "${CP_BACKUP:?}$r"; return 1; }
    r=$CP_BACKUP$r   # changed earlier in this run under its real name: that first copy is the one to keep
  fi
  [[ -e "$CP_BACKUP$f" ]] && return 0
  # a copy that broke off (a full disk) must not stay: the next call would take it for the good one
  mkdir -p "$CP_BACKUP$(dirname "$f")" && cp -a "$r" "$CP_BACKUP$f" || { rm -rf -- "${CP_BACKUP:?}$f"; return 1; }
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
  if grep -Eq "^[[:space:]]*${k}[[:space:]]" "$f"; then
    sed -E -i --follow-symlinks "s|^[[:space:]]*${k}[[:space:]].*|$k\t$v|" "$f"
  elif grep -Eq "^#[[:space:]]*${k}[[:space:]]" "$f"; then
    sed -E -i --follow-symlinks "0,/^#[[:space:]]*${k}[[:space:]].*/s||$k\t$v|" "$f"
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
  if grep -Eq "^[[:space:]]*${re}[[:space:]]*=" "$f"; then
    sed -E -i --follow-symlinks "s|^[[:space:]]*${re}[[:space:]]*=.*|$k=$v|" "$f"
  elif grep -Eq "^#[[:space:]]*${re}[[:space:]]*=" "$f"; then
    sed -E -i --follow-symlinks "0,/^#[[:space:]]*${re}[[:space:]]*=.*/s||$k=$v|" "$f"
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
  pam_sane_lines "$1" && grep -qE 'pam_unix\.so|^[[:space:]]*@include[[:space:]]+common-|^[[:space:]]*(auth|account|password|session)[[:space:]]+include[[:space:]]+[[:alnum:]_-]+' < <(tr '[:upper:]' '[:lower:]' <"$1")
}
# pam_sane_lines FILE: every active line is a PAM line (a service's own stack with a module of its own, such as a
# virtual users' password file, has no pam_unix to look for).
pam_sane_lines() {
  awk '
    /^[[:space:]]*(#|$)/ { next }
    $1 == "@include" { if (NF < 2) bad = 1; next }
    { t = tolower($1); sub(/^-/, "", t); if (t !~ /^(auth|account|password|session)$/ || NF < 3) bad = 1 }
    END { exit bad }' "$1"
}

# Smallest value of key=N across active lines naming the module ("" if no such line, 0 if a line lacks the key).
pam_opt_min() { # file module-regex key
  CP_RE=$2 awk -v k="$3" '
    /^[[:space:]]*#/ { next }
    $0 ~ ENVIRON["CP_RE"] {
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
  [[ -z $h || $h == '!'* || $h == '*'* ]] && return 1   # old DES hashes start with neither $ nor these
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
    { t = $0; sub(/\r$/, "", t); gsub(/"/, "", t); sub(/^[ \t]+/, "", t); n = split(t, a, /[ \t=]+/); k = tolower(a[1]) }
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
WEBSHELL_RE="(^|[^[:alnum:]_>:.\$\\])${_WS_F}[[:space:]]*\([[:space:]@]*$_WS_D$_WS_R|\`[[:space:]]*$_WS_R|${_WS_R}[[:space:]]*\[[^]]*\][[:space:]]*\([[:space:]]*$_WS_R|getRuntime\(\)\.exec\([[:space:]]*request\.getParameter"
WEBSHELL_MAYBE_RE="(^|[^[:alnum:]_])${_WS_F}[[:space:]]*\([^;]*$_WS_R|(^|[^[:alnum:]_])(eval|assert)[[:space:]]*\([[:space:]@]*(base64_decode|gzinflate|gzuncompress|str_rot13|strrev)[[:space:]]*\(|${_WS_R}[[:space:]]*\[[^]]*\][[:space:]]*\([[:space:]]*$_WS_R|(echo|print|=)[[:space:]]*\`[^\`]*$_WS_R|exec\([[:space:]]*request\.getParameter"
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
  local b=$CP_BACKUP$1 n=1
  backup_file "$1"
  cmp -s "$1" "$b" || { b=$b.before-removal; while [[ -e $b ]] && ! cmp -s "$1" "$b"; do n=$((n+1)); b=$CP_BACKUP$1.before-removal-$n; done; mkdir -p "$(dirname "$b")"; cp -p "$1" "$b" && cmp -s "$1" "$b"; } || { echo "no good copy of $1 in the backup folder - left in place"; return 1; }
  rm -f -- "$1"
}
# undo_save FILE...: keep the files as they are now (the backup folder has them as they were before the whole run, so
# restoring from there would also undo the run's earlier fixes). undo_back puts them back; undo_drop forgets them.
UNDO_DIR=""
# ser2net_rules FILE MODE [PORTS]: ser2net.yaml (top-level "connection:", "admin:", "define:" blocks, block or
# flow style). MODE "fix" prints the file with:
#  - trace-read / trace-write / trace-both / tracefile options taken out (they copy everything on a serial line into
#    a file); a flow map left empty, or an "options:" key left with no option, is commented out;
#  - an admin: block (the control port: anyone who reaches it can change or read every port) commented out unless it
#    listens on the loopback address;
#  - with PORTS (the README's ports, space separated): a connection whose accepter port is not one of them commented
#    out, unless it listens on the loopback address or its anchor is used elsewhere in the file.
# MODE "report" prints one line per finding instead (also connections that relay to another machine and, without
# PORTS, connections the README may not name), and nothing else.
ser2net_rules() {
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
          if (anc != "" && match(alltxt, "[*]" anc "([^A-Za-z0-9_-]|$)")) { if (mode == "report") print "connection on port " port " (" con ") is not one of the README ports but its anchor *" anc " is used elsewhere - read it" }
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
# ser2net_plain FILE: every accepter as "tcp,[HOST,]PORT", the form ser2net_rules reads: ser2net itself takes a list of
# layers in front of it ("telnet,tcp,0.0.0.0,2001", "telnet(rfc2217),tcp,2001").
ser2net_plain() {
  awk '/^[ \t]*#/ || !match($0, /accepter:[ \t]*("[^"]*"|[^"].*$)/) { print; next }
    { a = substr($0, 1, RSTART - 1); v = substr($0, RSTART, RLENGTH); z = substr($0, RSTART + RLENGTH); sub(/^accepter:[ \t]*/, "", v); q = (v ~ /^"/) ? "\"" : ""
      if (q != "") v = substr(v, 2, length(v) - 2); else sub(/[ \t]+#.*$/, "", v); sub(/[ \t\r]+$/, "", v)
      n = 1; d = 0; split("", p); for (i = 1; i <= length(v); i++) { c = substr(v, i, 1); if (c == "(") d++; if (c == ")") d--; if (c == "," && d == 0) n++; else p[n] = p[n] c }
      h = p[n - 1]; if (n < 2 || p[n] !~ /^[0-9]+$/) { print; next }
      if (h !~ /[.:*]/ && (h ~ /\(/ || h ~ /^(tcp|udp|sctp|telnet|ssl|certauth|mux|msgdelim|relpkt|ratelimit|trace|perf|ipv4|ipv6|ipv6n4)$/)) h = ""
      print a "accepter: " q "tcp," (h == "" ? "" : h ",") p[n] q z }' "$1"
}
# ser2net_conf_stream FILE report|fix PORTS: ser2net_rules on the plain form; a kept line has its own accepter again.
ser2net_conf_stream() {
  local n rc; n=$(mktemp) || return 1
  ser2net_plain "$1" >"$n" || { rm -f "$n"; return 1; }
  if [[ $2 == report ]]; then ser2net_rules "$n" report "$3"; rc=$?; else
  ser2net_rules "$n" fix "$3" | awk 'function seg(l) { return match(l, /accepter:[ \t]*("[^"]*"|[^"].*$)/) ? substr(l, RSTART, RLENGTH) : "" }
    m == 1 { A[FNR] = seg($0); next } m == 2 { B[FNR] = seg($0); next }
    { if (A[FNR] != B[FNR] && (i = index($0, B[FNR]))) $0 = substr($0, 1, i - 1) A[FNR] substr($0, i + length(B[FNR])); print }' m=1 "$1" m=2 "$n" m=3 -; rc=$?; fi
  rm -f "$n"; return $rc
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

cap_split() { # getcap line ("/a b cap_x=ep", older "/a b = cap_x+ep") -> CAPF, CAPS; a path may hold spaces
  local r=$1 re='^[a-z0-9_,]*[=+-][eip]*([ =+-][a-z0-9_,=+-]*)*$'; CAPF=""; CAPS=""
  while [[ $r == *" "* ]]; do
    CAPF+="${CAPF:+ }${r%% *}"; r=${r#* }; CAPS=${r#= }
    [[ -f $CAPF && $CAPS =~ $re ]] && return 0
  done; return 1
}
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
# An interactive shell with a job of its own ("bash -i -c JOB", "bash -i FILE" load the user's settings) is none.
_SHI="${_SH}[[:space:]]+-i[[:space:]]*([0-9]*[<>&|;)}\"'\`]|\$)"
LISTEN_RE="$_NCL|$_NCX|$_SOX|$_SOL|$_DEVSH|$_SHI"
# DECSH_RE, for one line: decoded text that a shell or an interpreter runs, whatever the decoder is: "base64 -d | sh", rev, tr,
# xxd -r, openssl ... -d, gunzip, printf or echo with \x41 or \101, further commands in between ("base64 -d | gunzip | sh"),
# eval, sh -c "$(...)", sh <(...), and a decoded file that the same line starts. "tr" and an unpacker alone say little about a
# line of a whole script: DECSH_SURE_RE is without them. "| sha256sum" and "| python3 -m json.tool" run nothing.
_PST="([^|;&]|'[^']*'|\"[^\"]*\"|[<>]&[0-9-])*"
_DECS="(rev([[:space:]<]$_PST)?|(base64|base32|basenc|b64decode|uudecode)[[:space:]]$_PST(-[[:alpha:]]*[dDr][[:alpha:]]*|--decode)$_PST|uudecode|xxd[[:space:]]$_PST-([[:alpha:]]*r[[:alpha:]]*)$_PST|openssl[[:space:]]${_PST}[[:space:]]-d$_PST|(printf|echo)[[:space:]]$_PST\\\\(x[0-9a-fA-F]|[0-7]|u[0-9a-fA-F])$_PST|[^|;&]*(b64decode|decode_base64|fromhex|unhexlify|rot_?13)$_PST)"
_DECW="((tr|zcat|gunzip|bzcat|xzcat|zstdcat)([[:space:]<]$_PST)?|(gzip|bzip2|xz|zstd)[[:space:]]$_PST(-[[:alpha:]]*d[[:alpha:]]*|--decompress)$_PST)"
_RUNSH="[|][[:space:]({]*((sudo|env|nohup|exec|command|busybox|nice|setsid)[[:space:]]+)*(/[a-z/]*)?((ba|da|z|k|c|tc|a)?sh([][[:space:];|&()<>\"}'\`]|\$)|(python|perl|ruby|php)[0-9.]*[[:space:]]*(-[[:space:]]*)?([0-9]*[];|&()<>\"}'\`]|\$))"
_DECB='(^|[^[:alnum:]_.-])'
_DECE="${_DECB}(eval|source|[.]|(/[a-z/]*)?(ba|da|z|k|a)?sh([[:space:]]+-[[:alpha:]]+)*)[[:space:]]*(<<<[[:space:]]*|<[[:space:]]+)?[\"']?(\\\$\(|\`|<\()([^)\`]*[^[:alnum:]_.-])?$_DECS"
_DECF="${_DECB}(base64|base32|xxd|openssl)[[:space:]]$_PST(-[[:alpha:]]*[dr][[:alpha:]]*|--decode)$_PST>.*[;&][[:space:]]*(chmod[[:space:]]+([ugoa]*[+=][rw]*x|[0-7]?[1357][0-7][0-7][[:space:]])|(/[a-z/]*)?(ba|da)?sh[[:space:]]|[.][[:space:]]|[.]?/)"
DECSH_SURE_RE="${_DECB}$_DECS([|]$_PST)*$_RUNSH|$_DECE|$_DECF"
DECSH_RE="$DECSH_SURE_RE|${_DECB}$_DECW([|]$_PST)*$_RUNSH"
# script_kind FILE, for a whole script: "backdoor" when a line hands a shell or program to the network, when a script of up to
# three lines runs decoded text, or when two different weaker signs are there; "maybe" for one weaker sign (a plain nc -l, a downloaded or decoded script piped into
# a shell, an interactive shell); nothing otherwise. Only "backdoor" is acted on.
script_kind() {
  local b n=0 e; b=$(grep -Ev '^[[:space:]]*#' "$1" 2>/dev/null)
  grep -Eq "$_NCX|$_SOX|$_DEVSH|$_NCL.*[|][[:space:]]*(/[a-z/]*)?(ba|da|z|k)?sh([[:space:];)&]|\$)|$_SH([[:space:]][^;|]*)?[|][^;]*$_NCL|mkfifo[^#]*$_NCL" <<<"$b" && { echo backdoor; return; }
  (( $(grep -c '[^[:space:]]' <<<"$b") <= 3 )) && grep -Eq "$DECSH_SURE_RE" <<<"$b" && { echo backdoor; return; }
  for e in "$_NCL" "$_SOL" "$_SHI" "(curl|wget|fetch)[[:space:]][^|]*[|][[:space:]]*(ba|da)?sh([[:space:];)&]|\$)" "$DECSH_SURE_RE"; do
    grep -Eq "$e" <<<"$b" && n=$((n+1))
  done
  (( n > 1 )) && echo backdoor; (( n == 1 )) && echo maybe; return 0
}
# shellcheck source=lib/base-tools.sh
. "$CP_ROOT/lib/base-tools.sh"
