#!/usr/bin/env bash
# freebsd/lib/common.sh - shared helpers for the FreeBSD modules. Sourced by every module; never run directly.
# It sources the Linux lib/common.sh for what is portable (logging, fix/confirm, forensics_gate, protected names,
# PAM file checks, sshd_config editing) and replaces what is not: OS detection, stat/sed/find flags, package
# ownership (pkg instead of dpkg), accounts (master.passwd and pw instead of shadow), crontabs, rc.conf and sysctl
# files. Sourcing has no side effects; nothing here runs a FreeBSD command until a function is called.
# BSD reminders for module authors: stat -f (not -c), sed -i '' (or write a temp file), no find -printf, no grep -P,
# no "0,/re/" or "\n" in sed scripts, a ";" before "}" in sed blocks, date -r EPOCH (not -d @EPOCH), tail -r (no tac).

[[ -n "${CP_BSD_LIB_LOADED:-}" ]] && return 0
CP_BSD_LIB_LOADED=1

CP_BSD="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CP_CONFIG="${CP_CONFIG:-$CP_BSD/config.conf}"
# shellcheck source=../../lib/common.sh
. "$CP_BSD/../lib/common.sh"
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:$PATH

# ---------- FreeBSD config defaults (freebsd/config.conf overrides these; see config.conf.example) ----------
MEDIA_KEEP_PATHS=(/usr/local/www /srv /var/ftp /home/ftp)
ADMIN_ONLY_GROUPS=(operator)
FW_ALLOW=()
# 10 users
USER_DELETE="yes"; HIDDEN_USER_FIX="yes"; UID0_FIX="yes"; TOOR_LOCK="yes"; ADMIN_GROUP_FIX="yes"; DOAS_FIX="yes"; DOAS_ADMIN_RULE="yes"
ROOT_EMPTY_LOCK="yes"
# 20 passwords
LOGIN_CONF_FIX="yes"; PASSWDQC_ENABLE="yes"; NULLOK_FIX="yes"; PASSWORD_EXPIRY_FIX="yes"; WEAK_PW_FIX="yes"
# 30 ssh
PERIODIC_MAIL_KEEP="no"; SSH_HARDEN="yes"; SSH_EXTRA="yes"; CONSOLE_FIX="yes"
# 40 firewall
FIREWALL="pf"; FIREWALL_ENABLE="yes"; PF_REWRITE="yes"; REDIS_HARDEN="yes"; MEMCACHED_FIX="yes"; MEMCACHED_REMOTE="no"
# 50 services
REQUIRED_SERVICES_START="yes"; SYSLOGD_NO_NETWORK="yes"; SENDMAIL_DISABLE="yes"; INETD_DISABLE="yes"
INETD_KEEP=(); INETD_TFTP_DIR="/tftpboot"; TFTP_UPLOADS="no"; INETD_FLAGS=(); NFS_FIX="yes"; NFS_EXPORTS=(); NFS_MAPROOT_KEEP="no"; SYSCTL_WX="yes"
# 60 software
PURGE_GAMES_SECTION="yes"; PKG_REMOVE_PROHIBITED="yes"
# 70 media
MEDIA_DELETE="yes"
# 80 permissions
PERM_FIX="yes"; WORLD_WRITABLE_FIX="yes"; SUID_FIX="yes"; CHFLAGS_FIX="yes"
# 90 sysctl / loader / rc.conf
SYSCTL_FIX="yes"; SECURELEVEL_BOOT=""; SYSCTL_EXTRA="yes"; LOADER_FIX="yes"; RC_HARDEN="yes"; ALLOW_IP_FORWARD="no"; SYSCTL_ACCEPT_RA="no"; BLACKLISTD_ENABLE="yes"
# 100 persistence
CRON_FIX="yes"; RCLOCAL_FIX="yes"; RCD_FIX="yes"; SHELL_RC_FIX="yes"; KLD_FIX="yes"; LISTENER_KILL="yes"
KLD_REMOVE=(linux linux64 linux_common if_tap if_tuntap if_bridge if_gre if_gif if_wg dtraceall dtrace fbt systrace ng_ubt ng_netflow ng_ipfw ng_ksocket dummynet mac_do)
# 110 apps
DM_HARDEN="yes"; APACHE_HARDEN="yes"; NGINX_HARDEN="yes"; PHP_HARDEN="yes"; VSFTPD_HARDEN="yes"; SAMBA_HARDEN="yes"
MYSQL_HARDEN="yes"; CHROMIUM_PROFILE_HARDEN="yes"; CHROMIUM_CLOSE="yes"; FIREFOX_POLICY="yes"
# 120 updates
ACCOUNTING="yes"; PERIODIC_FIX="yes"; FREEBSD_UPDATE="yes"; PKG_UPGRADE="yes"; PKG_AUDIT="yes"

MASTER_PASSWD="${MASTER_PASSWD:-/etc/master.passwd}"   # overridable for the offline tests
UID_MIN=1000

# ---------- OS ----------
detect_os() {
  OS_ID="unknown"; OS_VER="unknown"; OS_NAME="unknown"; IS_MINT=0
  if [[ $(uname -s 2>/dev/null) == FreeBSD ]]; then
    OS_ID=freebsd
    OS_VER=$(freebsd-version -u 2>/dev/null || uname -r)
    OS_NAME="FreeBSD $OS_VER (kernel $(freebsd-version -k 2>/dev/null || uname -r))"
  fi
  case "$OS_ID:$OS_VER" in
    freebsd:15.*|freebsd:14.*) OS_SUPPORTED=1 ;;
    *) OS_SUPPORTED=0 ;;
  esac
}

file_owner() { stat -f %Su "$1" 2>/dev/null; }
file_mode()  { stat -f %Lp "$1" 2>/dev/null; }          # octal, the rwx bits only: suid/sgid/sticky are in %Mp
file_mtime() { stat -f %m "$1" 2>/dev/null; }
file_flags() { stat -f %Sf "$1" 2>/dev/null; }          # e.g. "schg,uarch", or "-" when none

load_config() {
  if [[ ! -f "$CP_CONFIG" ]]; then
    if is_apply; then err "no config file at $CP_CONFIG - copy freebsd/config.conf.example to freebsd/config.conf and fill it in from the README"; exit 1; fi
    report "no config file at $CP_CONFIG - audit continues, but nothing README-dependent can be judged"
    return 0
  fi
  local owner mode
  owner=$(file_owner "$CP_CONFIG"); mode=$(file_mode "$CP_CONFIG")
  if [[ $owner != root && $owner != "${SUDO_USER:-${DOAS_USER:-root}}" ]]; then
    err "$CP_CONFIG is owned by '$owner' with mode $mode - it must belong to you or root"; exit 1
  fi
  # Yours but group/world-writable: an image with a planted umask 000 makes every file you save 666. Tightened
  # (chmod go-w) instead of refusing, which stopped every module on a practice image.
  if (( 8#${mode:-0} & 8#022 )); then
    chmod go-w "$CP_CONFIG" && echo "[CONFIG] $CP_CONFIG was mode $mode (writable by others - is the umask planted?); now $(file_mode "$CP_CONFIG")" >&2
  fi
  # As on Linux: Windows line endings and a byte order mark are read over. An unclosed "(" passes "bash -n" in some versions of
  # bash, which then drop lines while they read the file: a second bash must reach a last line of ours without a syntax error.
  local t said cr=$'\r' bom=$'\xef\xbb\xbf'
  if LC_ALL=C grep -qE "$cr\$|^$bom" "$CP_CONFIG"; then info "$CP_CONFIG has Windows line endings or a byte order mark (saved by a Windows editor?) - read without them"; fi
  t=$(mktemp) || { err "no temporary file can be made (is /tmp full?): $CP_CONFIG cannot be read"; exit 1; }
  { LC_ALL=C sed "1s/^$bom//; s/$cr\$//" "$CP_CONFIG"; printf '\nCP_CONFIG_END=1\n'; } >"$t"
  if ! bash -n "$t" 2>>"$CP_LOG" || ! said=$(LC_ALL=C bash -c '. "$1" 2>&1 >/dev/null; [[ ${CP_CONFIG_END:-} == 1 ]]' _ "$t" 2>&1) ||
     grep -Eq 'syntax error|unexpected EOF' <<<"$said"; then
    rm -f "$t"; err "$CP_CONFIG has a bash syntax error (a bracket or quote that is not closed?)"; exit 1
  fi
  # shellcheck disable=SC1090
  . "$t"
  rm -f "$t"; CONFIG_LOADED=1
  authorize_new_users
  local n l bad=0
  for n in "${AUTHORIZED_ADMINS[@]}" "${AUTHORIZED_USERS[@]}"; do
    valid_name "$n" || { err "config: '$n' is not a valid user name (no spaces, no commas, no '(you)')"; exit 1; }
    # jsmith in the list and JSmith on the machine: the account would be deleted as unauthorized
    l=$(awk -F: -v n="$n" '$1 == n { same = 1 } tolower($1) == tolower(n) { o = $1 } END { if (!same) print o }' "$MASTER_PASSWD" 2>/dev/null)
    [[ -z $l ]] || { err "config: '$n' has no account, but '$l' has: write the name as the account has it"; exit 1; }
  done
  # REQUIRED_SERVICES="sshd apache24" or (sshd, apache24) is one wrong name: the services would be stopped as not required
  for l in REQUIRED_SERVICES DISABLE_SERVICES REQUIRED_PACKAGES INSTALL_PACKAGES REMOVE_PACKAGES; do
    local -n _cl=$l
    for n in "${_cl[@]}"; do [[ $n == *[[:space:],\;]* ]] && { err "config: $l holds '${n//$'\r'/\\r}': write one name per entry, separated by spaces only: $l=(first second)"; bad=1; }; done
    unset -n _cl
  done
  if (( bad )); then is_apply && exit 1; report "config.conf has the entries above: --apply will stop until they are fixed"; fi
}
# pw(8) takes capitals and a leading digit in a login name (pw_checkname in pw_user.c); the Linux tools do not.
valid_name() { [[ $1 =~ ^[A-Za-z0-9_.][A-Za-z0-9_.-]*\$?$ ]]; }

cp_usage() {
  cat <<EOF
Usage: sudo $0 [--audit | --apply] [--config FILE]
  --audit   report what would change, change nothing (default)
  --apply   make the changes
  --config  path to config.conf (default: $CP_BSD/config.conf)
EOF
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
  detect_os
  if [[ $OS_ID != freebsd && ${CP_ALLOW_NON_FREEBSD:-0} != 1 ]]; then echo "These are the FreeBSD scripts; this is $(uname -s). Use the scripts in the repository root."; exit 1; fi
  # New files and folders must be readable for the program they are for: root's own umask may be 027 or 077 (20-passwords-pam.sh
  # sets 027 for every login), or a planted 000.
  umask 022
  # An audit leaves nothing but its log. The copies are for root alone: files that were open to everybody keep their mode there.
  is_apply && mkdir -p "$CP_STATE_DIR/cp-backup" && chmod 700 "$CP_STATE_DIR/cp-backup"
  touch "$CP_LOG"; chmod 600 "$CP_LOG"
  INVOKER="${SUDO_USER:-${DOAS_USER:-$(logname 2>/dev/null || echo root)}}"
  # Never below 1000: with a planted "minuid = 500" the system's own accounts would look like people nobody authorized.
  local m; m=$(awk -F= '{gsub(/[ \t]/,"",$1)} $1=="minuid"{gsub(/[^0-9]/,"",$2); v=$2} END{print v}' "${PW_CONF:-/etc/pw.conf}" 2>/dev/null); UID_MIN=$((10#${m:-1000}))
  (( UID_MIN >= 1000 )) || UID_MIN=1000
  section "$(basename "$0")  mode=$MODE  os=$OS_NAME  log=$CP_LOG"
  load_config
  self_pick "${CURRENT_USER:-}" "$INVOKER"; self_say
  (( OS_SUPPORTED )) || report "this OS ($OS_NAME) is not one the FreeBSD scripts were written for (FreeBSD 14/15)"
  if is_apply; then
    printf '%s%s%s\n' "$C_RED$C_BLD" "APPLY MODE. Keep a second root shell open (sudo -i in another terminal) until you have tested login and sudo." "$C_RST"
  fi
  base_tools_first   # lib/base-tools.sh: ps, sockstat, service, rc.subr and the others against their package, before any step
}

# ---------- services (rc.d) ----------
# A README writes "rsync", "OpenLDAP" or "php-fpm"; the package is mysql84-server; the scripts are rsyncd, slapd, php_fpm and
# mysql-server. A required name that matched no script had its service switched off as not required.
_svc_has() { [[ -f /etc/rc.d/$1 || -f /usr/local/etc/rc.d/$1 ]]; }
_svc_first() { local n; for n; do _svc_has "$n" && { echo "$n"; return; }; done; echo "$1"; }   # the first name with a script here
_svc_find() { # name: itself, or the script here it can only mean: with a "d", "_" for "-", a "-daemon", a version behind it
  local s=$1 u=${1//-/_} n
  for n in "$s" "${s}d" "$u" "${u}d" "${s//_/-}" "${s}-daemon" "${s%[-_]server}" "${s%[-_]server}d"; do [[ -n $n ]] && _svc_has "$n" && { echo "$n"; return; }; done
  [[ -n $s ]] && n=$(compgen -G "/usr/local/etc/rc.d/${s}[0-9]*" | head -1) && [[ -n $n ]] && { echo "${n##*/}"; return; }
  echo "$s"
}
svc_key() { # normalise a service name to its FreeBSD rc.d script name ("sshd" stands for either sshd, see ssh_rcname)
  local s=${1,,}; s=${s%.service}
  case $s in
    sshd|ssh|openssh|openssh-server|openssh-portable) echo sshd ;;
    ftp|vsftp|vsftpd) echo vsftpd ;;
    ftpd) echo ftpd ;;
    apache|apache2|apache24|apache24-*|httpd) echo apache24 ;;
    nginx-*) _svc_first "$s" nginx ;;
    mysql|mysqld|mariadb|mariadbd|mysql_server|mysql*-server|mariadb*-server) echo mysql-server ;;
    samba|smb|smbd|nmbd|samba_server|samba-server|samba4*) echo samba_server ;;
    bind|bind9*|named) echo named ;;
    cups|cupsd) echo cupsd ;;
    postgres|postgresql|postgresql[0-9]*|postgresql-server|pgsql) echo postgresql ;;
    telnet|telnetd) echo telnetd ;;
    rwho|rwhod) echo rwho ;;
    pureftpd|pure-ftpd|pure_ftpd) echo pure-ftpd ;;
    nfs|nfs-server|nfs_server|nfsd) echo nfsd ;;
    dhcp|dhcpd|isc-dhcp|isc-dhcpd|isc-dhcp*-server) echo isc-dhcpd ;;
    smtpd|opensmtpd) echo smtpd ;;
    tftp|tftpd) echo tftpd ;;
    redis|redis-server) echo redis ;;
    snmp|snmpd|net-snmp) echo snmpd ;;
    rsync|rsyncd) echo rsyncd ;;
    ldap|openldap|openldap*-server|slapd) echo slapd ;;
    mongo|mongodb*|mongod) echo mongod ;;
    php_fpm|php-fpm|phpfpm|php[0-9]*[-_]fpm) _svc_first php_fpm php-fpm ;;
    freeradius*|radius|radiusd) echo radiusd ;;
    transmission-daemon|transmission_daemon) _svc_first "$s" transmission ;;
    rdp) echo xrdp ;;
    powerdns) echo pdns ;;
    mqtt) echo mosquitto ;;
    influx|influxdb|influxd) echo influxd ;;
    tacacs|tacacs+|tacplus|tac-plus|tac_plus) echo tac_plus ;;
    mumble|mumble-server|mumble_server|murmur|murmurd) _svc_first mumble_server murmur ;;
    mpd|musicpd) _svc_first musicpd mpd ;;
    3proxy|threeproxy) echo 3proxy ;;
    minidlna|minidlnad|dlna) echo minidlna ;;
    sane|saned|sane-utils|sane-backends) echo saned ;;
    afp|afpd|netatalk|netatalk[34]) echo netatalk ;;
    snapcast|snapcast-server|snapserver) _svc_first snapserver snapcast ;;
    powerdns-recursor|pdns-recursor|pdns_recursor|recursor) echo pdns_recursor ;;
    dnscrypt|dnscrypt-proxy|dnscrypt-proxy2) echo dnscrypt-proxy ;;
    conserver|conserver-com|conserver-server) echo conserver ;;
    vnstat|vnstatd) echo vnstat ;;
    opendkim|milteropendkim|milter-opendkim) echo milter-opendkim ;;
    spamassassin|spamd|sa-spamd) _svc_first sa-spamd spamd ;;
    exim|exim4) echo exim ;;
    stunnel|stunnel[45]) echo stunnel ;;
    nrpe|nrpe[23]|nagios-nrpe|nagios-nrpe-server|nrpe-server) _svc_first nrpe nrpe3 ;;
    munin|munin-node) _svc_first munin-node munin ;;
    nghttpx|nghttp2|nghttp2-proxy) echo nghttpx ;;
    firebird|firebird*-server|firebird[0-9]*) echo firebird ;;
    clamav|clamd) _svc_first clamav_clamd clamav-clamd ;;
    wg|wg-quick|wireguard|wireguard-*) echo wireguard ;;
    vnc|vncserver|tigervnc|tigervnc-server|tigervncserver|tightvnc|tightvncserver) _svc_first vncserver "$s" ;;
    unbound) _svc_first unbound local_unbound ;;
    *) _svc_find "$s" ;;
  esac
}

svc_packages() { # package globs that provide a required service (sshd and sendmail are in base)
  case $(svc_key "$1") in
    sshd) echo "openssh-portable" ;;
    vsftpd) echo "vsftpd vsftpd-ext" ;;
    apache24) echo "apache24 ap24-* mod_php* php*-*" ;;
    nginx) echo "nginx nginx-*" ;;
    mysql-server) echo "mysql*-server mysql*-client mariadb*-server mariadb*-client" ;;
    samba_server) echo "samba4*" ;;
    named) echo "bind9* bind-tools" ;;
    smtpd|opensmtpd) echo "opensmtpd" ;;
    cupsd) echo "cups cups-*" ;;
    postgresql) echo "postgresql*-server postgresql*-client" ;;
    postfix) echo "postfix*" ;;
    proftpd) echo "proftpd" ;;
    pure-ftpd) echo "pure-ftpd" ;;
    lighttpd) echo "lighttpd lighttpd-*" ;;
    telnetd) echo "freebsd-telnetd telnetd" ;;
    ftpd) echo "freebsd-ftpd ftpd" ;;
    isc-dhcpd) echo "isc-dhcp*-server dhcpd" ;;
    tftpd) echo "freebsd-tftpd tftpd tftp-hpa" ;;
    snmpd) echo "net-snmp" ;;
    rsyncd) echo "rsync" ;;
    slapd) echo "openldap*-server openldap*-client" ;;
    redis) echo "redis redis[0-9]*" ;;
    transmission|transmission-daemon) echo "transmission transmission-daemon transmission-cli transmission-web transmission-utils" ;;
    qbittorrent|qbittorrent-nox) echo "qbittorrent qbittorrent-*" ;;
    deluge|deluged) echo "deluge deluge-*" ;;
    xrdp|xrdp-sesman) echo "xrdp xrdp-* xorgxrdp*" ;;
    vncserver) echo "tigervnc-server tightvnc" ;;
    murmur|mumble_server) echo "mumble-server murmur" ;;
    musicpd|mpd) echo "musicpd" ;;
    netatalk) echo "netatalk3 netatalk4 netatalk" ;;
    saned) echo "sane-backends" ;;
    snapserver) echo "snapcast" ;;
    pdns_recursor) echo "powerdns-recursor pdns-recursor" ;;
    dnscrypt-proxy) echo "dnscrypt-proxy2 dnscrypt-proxy" ;;
    conserver) echo "conserver-com conserver" ;;
    chronyd) echo "chrony chrony-*" ;;
    milter-opendkim) echo "opendkim opendkim-*" ;;
    sa-spamd|spamd) echo "spamassassin spamassassin-*" ;;
    exim) echo "exim exim-*" ;;
    radiusd) echo "freeradius3 freeradius[0-9]*" ;;
    fail2ban) echo "py*-fail2ban" ;;
    nghttpx) echo "nghttp2" ;;
    firebird) echo "firebird*-server firebird*-client" ;;
    nrpe|nrpe3) echo "nrpe nrpe-* nrpe[0-9]*" ;;
    munin-node) echo "munin-node munin-common" ;;
    tac_plus) echo "tac_plus tac_plus4" ;;
    *) echo "$(svc_key "$1") ${1,,}" ;;      # the README's word may be the package's name (influxdb, script influxd)
  esac
}

# Packages that keep the desktop, package manager and admin tools working; never removed whatever a list says.
BSD_KEEP_PKGS=(pkg sudo doas bash 'xorg*' 'xorg-*' 'xf86-*' 'lightdm*' 'xfce*' 'xfce4-*' 'dbus*' 'open-vm-tools*'
               'virtualbox-ose-additions*' 'qemu-guest-agent*' 'drm-*' 'gpu-firmware*')
is_protected_pkg() {
  local p=$1 e pat
  case ${p,,} in *ccs*|*cyberpatriot*|*bluefire*|*scoring*) return 0 ;; esac
  for e in "${BSD_KEEP_PKGS[@]}" "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do
    # shellcheck disable=SC2053
    [[ ${p,,} == ${e,,} ]] && return 0      # a README writes "Nmap", the package is nmap
  done
  local -a pats
  for e in "${REQUIRED_SERVICES[@]}"; do
    read -ra pats <<<"$(svc_packages "$e")"      # read -a: the globs are not expanded against the cwd
    for pat in "${pats[@]}"; do
      # shellcheck disable=SC2053
      [[ ${p,,} == $pat ]] || continue
      # a family pattern does not shield a package REMOVE_PACKAGES names by its exact name (one part of it is to go)
      if [[ $pat == *[*?[]* ]]; then local r named=0; for r in "${REMOVE_PACKAGES[@]}"; do [[ ${r,,} == "${p,,}" ]] && named=1; done; ((named)) && continue; fi
      return 0
    done
  done
  return 1
}

# What a required service cannot work without (rc.d/nfsd: force_depend rpcbind and mountd; statd and lockd do its locks).
svc_needs() { # svc_key name -> the services that go with it
  case $1 in
    nfsd|mountd) echo "nfsd mountd rpcbind statd lockd nfsuserd gssd" ;;
    statd|lockd|ypserv|ypbind|yppasswdd|ypxfrd) echo "rpcbind" ;;
    xrdp) echo "xrdp-sesman" ;;
    snmpd) svc_script snmpd >/dev/null || echo "bsnmpd" ;;    # no net-snmp here: the base system's own agent is meant
  esac
}
inetd_serves() { # name: 0 if an active line of inetd.conf runs it (service "tftp", or a program named tftpd)
  [[ -f ${INETD_CONF:-/etc/inetd.conf} ]] || return 1
  awk -v n="$1" '!/^[ \t]*#/ && NF >= 6 { s = $1; sub(/\/.*/, "", s); p = $6; sub(/.*\//, "", p); if (s == n || s "d" == n || p == n) f = 1 }
    END { exit !f }' "${INETD_CONF:-/etc/inetd.conf}"
}
is_protected_service() {
  local k e r; k=$(svc_key "$1")
  case $k in *ccs*|*cyberpatriot*|*scoring*|*bluefire*) return 0 ;; esac
  for e in "${REQUIRED_SERVICES[@]}"; do
    r=$(svc_key "$e")
    [[ $r == "$k" || " $(svc_needs "$r") " == *" $k "* ]] && return 0
    # a required service without an rc.d script of its own (tftpd, telnetd) that inetd starts
    [[ $k == inetd ]] && { [[ $r == ftpd ]] || ! svc_script "$r" >/dev/null; } && inetd_serves "$r" && return 0
  done
  return 1
}

# The machine's sshd is the base one, or the openssh-portable package's (rc.d/openssh, /usr/local/etc/ssh) when that is
# the one enabled and has its config, as in 30-ssh.sh. svc_exists, svc_enabled, svc_running and svc_rcvar answer for that one when asked
# about "sshd"; to start or stop it: service "$(ssh_rcname)" ...
ssh_rcname() { if [[ -x ${SSHD_PORT_BIN:-/usr/local/sbin/sshd} && -f ${SSHD_PORT_CONF:-/usr/local/etc/ssh/sshd_config} ]] && service openssh enabled >/dev/null 2>&1; then echo openssh; else echo sshd; fi; }
ssh_prog() { if [[ $(ssh_rcname) == openssh ]]; then echo "${SSHD_PORT_BIN:-/usr/local/sbin/sshd}"; else command -v sshd || echo /usr/sbin/sshd; fi; }
ssh_conf() { if [[ $(ssh_rcname) == openssh ]]; then echo "${SSHD_PORT_CONF:-/usr/local/etc/ssh/sshd_config}"; else echo /etc/ssh/sshd_config; fi; }
_svc_rc() { if [[ $1 == sshd ]]; then ssh_rcname; else echo "$1"; fi; }
# rcvar of an rc.d script ("sshd" -> "sshd_enable"); falls back to NAME_enable.
svc_rcvar() {
  local v s; s=$(_svc_rc "$1")
  v=$(service "$s" rcvar 2>/dev/null | awk -F= '/^[A-Za-z0-9_]+=/{print $1; exit}')
  echo "${v:-${s//-/_}_enable}"
}
svc_exists()  { local s; s=$(_svc_rc "$1"); service "$s" rcvar >/dev/null 2>&1 || [[ -x /etc/rc.d/$s || -x /usr/local/etc/rc.d/$s ]]; }
svc_enabled() { service "$(_svc_rc "$1")" enabled >/dev/null 2>&1; }
svc_running() {
  case $1 in jail) [[ -n $(jls -q jid 2>/dev/null) ]]; return ;; esac   # "service jail status" succeeds with no jails
  # "onestatus" looks at every daemon of a script (samba_server: nmbd, smbd and winbindd) and fails when one that is not
  # turned on is not running. When it fails but a daemon runs: a script that is turned on runs when "status" (only the
  # daemons its switches turn on) says so; one that is not turned on counts as running.
  local r out c p; r=$(_svc_rc "$1")
  out=$(service "$r" onestatus 2>&1) && return 0
  # rc asks ps; with a ps that is still replaced, the program's own process (procstat) counts
  if tools_untrusted ps && c=$(_bt_svc_prog "$r"); then
    for p in $(procstat -h -a 2>/dev/null | awk '{ print $1 }'); do [[ $(_bt_exe "$p") == "$c" ]] && return 0; done
  fi
  grep -q ' is running as pid ' <<<"$out" || return 1
  svc_enabled "$1" || return 0
  service "$r" status >/dev/null 2>&1
}
svc_script()  { local d; for d in /etc/rc.d /usr/local/etc/rc.d; do [[ -f $d/$1 ]] && { echo "$d/$1"; return 0; }; done; return 1; }

# ---------- rc.conf / loader.conf / periodic.conf (sh "key=value" files) ----------
RC_FILES=(/etc/defaults/rc.conf /etc/rc.conf /etc/rc.conf.local)
# defaults/periodic.conf names three files; /usr/local/etc/periodic.conf is the one read last.
PERIODIC_LOCAL=/usr/local/etc/periodic.conf
PERIODIC_FILES=(/etc/defaults/periodic.conf /etc/periodic.conf /etc/periodic.conf.local "$PERIODIC_LOCAL")

sh_get() { # file key -> value of the last active assignment (quotes stripped); exit 1 if not set
  [[ -f $1 ]] || return 1
  awk -v k="$2" '
    { line = $0; sub(/^[ \t]+/, "", line) }
    line ~ /^#/ { next }
    index(line, k "=") == 1 {
      v = substr(line, length(k) + 2)
      if (v ~ /^"/) { v = substr(v, 2); i = index(v, "\""); if (i) v = substr(v, 1, i - 1) }
      else if (v ~ /^\047/) { v = substr(v, 2); i = index(v, "\047"); if (i) v = substr(v, 1, i - 1) }
      else { sub(/[ \t]*#.*$/, "", v); sub(/[ \t;]+$/, "", v) }
      val = v; found = 1
    }
    END { if (found) { print val; exit 0 } exit 1 }' "$1"
}
layered_get() { # key files... -> effective value (last file that sets it wins); exit 1 if none
  local k=$1 f v out="" found=1; shift
  for f in "$@"; do
    v=$(sh_get "$f" "$k") && { out=$v; found=0; }
  done
  printf '%s\n' "$out"; return $found
}
rc_d_files() { # key -> the rc.conf.d files rc.subr reads for the service the key belongs to (sshd_flags -> .../sshd)
  local k=$1 d f n
  for d in /etc/rc.conf.d /usr/local/etc/rc.conf.d; do
    for f in "$d"/*; do
      n=$(basename "$f")
      [[ $k == "${n}"_* ]] || continue
      if [[ -d $f ]]; then local g; for g in "$f"/*; do [[ -f $g ]] && echo "$g"; done; elif [[ -f $f ]]; then echo "$f"; fi
    done
  done
}
# rc.subr reads rc.conf, then /etc/rc.conf.d/<service> and /usr/local/etc/rc.conf.d/<service>: those win.
rc_get()       { local fs; mapfile -t fs < <(rc_d_files "$1"); layered_get "$1" "${RC_FILES[@]}" "${fs[@]}"; }
periodic_get() { layered_get "$1" "${PERIODIC_FILES[@]}"; }
yes_value() { [[ ${1,,} == yes || ${1,,} == true || ${1,,} == on || $1 == 1 ]]; }

# kld_tunnel_in_use MODULE: prints why a tunnel driver is in use by the machine's own setup (nothing when it is not):
# if_wg when wireguard is a required service or a wg interface is set up (wireguard_enable/_interfaces, cloned_interfaces
# or ifconfig_wg* in rc.conf, a config in /usr/local/etc/wireguard); if_gif / if_gre when rc.conf creates or sets up such
# an interface; the same for if_bridge, if_tap and if_tuntap, and these three also when jails, virtual machines or a VPN are
# required: unloading if_bridge takes their bridges away. Such a driver is reported, not unloaded. WG_DIR and the rc files
# can be pointed elsewhere for tests.
kld_tunnel_in_use() {
  local m=$1 kind f rc=() r
  case $m in if_wg) kind=wg ;; if_gif) kind=gif ;; if_gre) kind=gre ;; if_bridge) kind=bridge ;; if_tap) kind=tap ;; if_tuntap) kind='(tun|tap)' ;; *) return 0 ;; esac
  case $m in if_bridge|if_tap|if_tuntap)
    for r in "${REQUIRED_SERVICES[@]}" "${REQUIRED_PACKAGES[@]}"; do
      case ${r,,} in jail|jails|iocage*|bastille*|ezjail*|podman*|vm|vm-bhyve*|bhyve*|openvpn*|ocserv*|tincd|tinc) echo "$r is required and may use it"; return 0 ;; esac
    done ;;
  esac
  for f in "${RC_FILES[@]:1}" /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* /usr/local/etc/rc.conf.d/*/*; do [[ -f $f ]] && rc+=("$f"); done
  if [[ $kind == wg ]]; then
    for r in "${REQUIRED_SERVICES[@]}"; do [[ $r == wireguard* || $r == wg* ]] && { echo "wireguard is a required service"; return 0; }; done
    yes_value "$(rc_get wireguard_enable 2>/dev/null)" && { echo "wireguard_enable=YES in rc.conf"; return 0; }
    [[ -n $(rc_get wireguard_interfaces 2>/dev/null) ]] && { echo "wireguard_interfaces is set in rc.conf"; return 0; }
    compgen -G "${WG_DIR:-/usr/local/etc/wireguard}/*.conf" >/dev/null && { echo "a WireGuard config is in ${WG_DIR:-/usr/local/etc/wireguard}"; return 0; }
  fi
  [[ " $(rc_get cloned_interfaces 2>/dev/null) " =~ [[:space:]]${kind}[0-9]*[[:space:]] ]] && { echo "cloned_interfaces in rc.conf creates a $kind interface"; return 0; }
  (( ${#rc[@]} )) && grep -Eqs "^[[:space:]]*(ifconfig_${kind}[0-9]+|create_args_${kind}[0-9]+)=" "${rc[@]}" && { echo "rc.conf sets up a $kind interface"; return 0; }
  return 0
}

# sh_set file key value: replace every active assignment of key (or append one), quoted. Pure awk, no sed -i.
sh_set_stream() { # file key value -> stdout
  awk -v k="$2" -v v="$3" '
    { line = $0; t = line; sub(/^[ \t]+/, "", t) }
    t !~ /^#/ && index(t, k "=") == 1 { if (!done) { print k "=\"" v "\""; done = 1 } next }
    { print }
    END { if (!done) print k "=\"" v "\"" }' "$1"
}
sh_set() {
  local f=$1 t; t=$(mktemp) || return 1
  [[ -f $f ]] || : >"$f"
  backup_file "$f"
  sh_set_stream "$f" "$2" "$3" >"$t" && put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
sh_unset() { # file key: comment out active assignments
  local f=$1 t; [[ -f $f ]] || return 0; t=$(mktemp) || return 1
  backup_file "$f"
  awk -v k="$2" '{ t = $0; sub(/^[ \t]+/, "", t) } t !~ /^#/ && index(t, k "=") == 1 { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" &&
    put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}
# rc_set key value: written with sysrc to /etc/rc.conf, and to rc.conf.local as well when that file sets the key
# (rc.conf.local is read last and would otherwise win).
rc_set() {
  local k=$1 v=$2
  backup_file /etc/rc.conf
  sysrc -f /etc/rc.conf "$k=$v" || return 1
  if sh_get /etc/rc.conf.local "$k" >/dev/null 2>&1; then backup_file /etc/rc.conf.local; sysrc -f /etc/rc.conf.local "$k=$v" || return 1; fi
  local g; while IFS= read -r g; do  # an rc.conf.d/<service> file that sets the key overrides rc.conf
    sh_get "$g" "$k" >/dev/null 2>&1 && { backup_file "$g"; sysrc -f "$g" "$k=$v" || return 1; }
  done < <(rc_d_files "$k")
  return 0
}
# loader.conf(5) is read by the boot loader, not by sh: blanks around "=" are allowed there (sh_get and sh_set
# are for rc.conf, where they are not).
ldr_file_get() { # file key -> value of the last active line; exit 1 when there is none
  [[ -f $1 ]] || return 1
  awk -v k="$2" '
    /^[ \t]*#/ { next }
    { e = index($0, "="); if (!e) next; n = substr($0, 1, e - 1); gsub(/[ \t]/, "", n); if (n != k) next
      v = substr($0, e + 1); sub(/^[ \t]+/, "", v)
      if (v ~ /^"/) { v = substr(v, 2); i = index(v, "\""); if (i) v = substr(v, 1, i - 1) } else sub(/[ \t#].*$/, "", v)
      val = v; found = 1 }
    END { if (found) print val; exit !found }' "$1"
}
LDR_FILES=(/boot/defaults/loader.conf /boot/loader.conf "/boot/loader.conf.d/*.conf" /boot/loader.conf.local)
ldr_get() { # key -> effective value; exit 1 when no file sets it
  local g f v out="" rc=1
  for g in "${LDR_FILES[@]}"; do
    # shellcheck disable=SC2086
    for f in $g; do v=$(ldr_file_get "$f" "$1") && { out=$v; rc=0; }; done
  done
  printf '%s\n' "$out"; return $rc
}
ldr_stream() { # file key value add(1|0) -> stdout: every active line of the key becomes key="value" (once)
  awk -v k="$2" -v v="$3" -v add="$4" '
    { e = index($0, "="); n = e ? substr($0, 1, e - 1) : ""; gsub(/[ \t]/, "", n) }
    $0 !~ /^[ \t]*#/ && e && n == k { if (!done) print k "=\"" v "\""; done = 1; next }
    { print }
    END { if (!done && add) print k "=\"" v "\"" }' "$1"
}
ldr_set() { # key value: /boot/loader.conf, and each other file of yours that sets the key
  local g f
  [[ -f ${LDR_FILES[1]} ]] || : >"${LDR_FILES[1]}"
  edit_file_with "${LDR_FILES[1]}" ldr_stream "${LDR_FILES[1]}" "$1" "$2" 1 || return 1
  for g in "${LDR_FILES[@]:2}"; do
    # shellcheck disable=SC2086
    for f in $g; do ldr_file_get "$f" "$1" >/dev/null || continue; edit_file_with "$f" ldr_stream "$f" "$1" "$2" 0 || return 1; done
  done
  return 0
}
loader_get() { ldr_get "$1"; }
loader_set() { ldr_set "$1" "$2"; }
periodic_set() { # key value: /etc/periodic.conf, and each file read after it that sets the key
  local f
  sh_set "${PERIODIC_FILES[1]}" "$1" "$2" || return 1
  for f in "${PERIODIC_FILES[@]:2}"; do if sh_get "$f" "$1" >/dev/null 2>&1; then sh_set "$f" "$1" "$2" || return 1; fi; done
  return 0
}

# ---------- sysctl.conf: "key=value", no blanks (rc.d/sysctl splits on them) ----------
kv_eq_get() { # file key -> last active value
  awk -F= -v k="$2" '/^[ \t]*#/ {next} {key=$1; gsub(/[ \t]/,"",key)} key==k {v=$2; sub(/[ \t]*#.*$/,"",v); gsub(/[ \t]/,"",v)} END{print v}' "$1" 2>/dev/null
}
autologin_off_stream() { sed -E 's/^([[:space:]]*autologin-user[[:space:]]*=.*)/# disabled by cp scripts: \1/' "$1"; }  # file -> stdout
kv_eq_set_stream() { # file key value -> stdout (every active line for key replaced by one key=value)
  awk -v k="$2" -v v="$3" '
    /^[ \t]*#/ { print; next }
    { split($0, a, "="); key = a[1]; gsub(/[ \t]/, "", key) }
    key == k && index($0, "=") { if (!done) { print k "=" v; done = 1 } next }
    { print }
    END { if (!done) print k "=" v }' "$1"
}
kv_eq_set() { # file key value
  local f=$1 t; [[ -f $f ]] || : >"$f"; t=$(mktemp) || return 1
  backup_file "$f"
  kv_eq_set_stream "$f" "$2" "$3" >"$t" && put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}

# ---------- login.conf capability database ----------
# logincap_get file class cap -> value of cap in that class ("" if absent; "true" for a bare boolean)
# pure-ftpd.conf ("Key value" lines), to stdout. $1 the file, $2 "yes" when the README keeps anonymous FTP.
# NoAnonymous yes (unless $2), ChrootEveryone, ProhibitDotFilesWrite, AntiWarez and CustomerProof yes, AllowUserFXP and
# AllowAnonymousFXP no, MinUID at least 1000, and an Umask that lets group or others write becomes 133:022. A key no
# active line sets is added at the end. Other lines stay as they are. With $2 yes, anonymous users only read unless $3 is "yes".
pureftpd_conf_stream() {
  awk -v anon="${2:-no}" -v upload="${3:-no}" '
    BEGIN { want["ChrootEveryone"] = "yes"; want["ProhibitDotFilesWrite"] = "yes"; want["AntiWarez"] = "yes"
            want["CustomerProof"] = "yes"; want["AllowUserFXP"] = "no"; want["AllowAnonymousFXP"] = "no"
            if (anon != "yes") want["NoAnonymous"] = "yes"; else if (upload != "yes") { want["AnonymousCantUpload"] = "yes"; want["AnonymousCanCreateDirs"] = "no" }
            n = split("NoAnonymous AnonymousCantUpload AnonymousCanCreateDirs ChrootEveryone ProhibitDotFilesWrite AntiWarez CustomerProof AllowUserFXP AllowAnonymousFXP MinUID Umask", order, " ") }
    function wr(u,   d) { if (u !~ /^[0-7][0-7][0-7]$/) return 1; d = substr(u, 2, 1) + 0; if (int(d / 2) % 2 == 0) return 1
                          d = substr(u, 3, 1) + 0; return int(d / 2) % 2 == 0 }
    /^[ \t]*(#|$)/ { print; next }
    { k = $1; v = $2
      if (k in want) { seen[k] = 1; if (tolower(v) != want[k]) { print k "    " want[k]; next } }
      else if (k == "MinUID") { seen[k] = 1; if (v !~ /^[0-9]+$/ || v + 0 < 1000) { print "MinUID    1000"; next } }
      else if (k == "Umask") { seen[k] = 1; split(v, um, ":"); if (wr(um[1]) || wr(um[2])) { print "Umask    133:022"; next } }
      print }
    END { for (i = 1; i <= n; i++) { k = order[i]; if (k in seen) continue
            if (k in want) print k "    " want[k]; else if (k == "MinUID") print "MinUID    1000" } }' "$1"
}
logincap_get() {
  awk -v cls="$2" -v cap="$3" '
    # getcap(3): the FIRST occurrence of a capability in a record wins (a planted ":umask=000:" above the stock
    # ":umask=022:" is the one login uses), so later ones are ignored.
    function flush() { if (inc) { n = split(buf, f, ":"); for (i = 2; i <= n && !got; i++) { x = f[i]; gsub(/^[ \t\\]+|[ \t\\]+$/, "", x)
                         if (x == cap || index(x, cap "=") == 1 || index(x, cap "#") == 1) got = 1
                         if (x == cap) val = "true"; else if (index(x, cap "=") == 1) { val = substr(x, length(cap) + 2) } else if (index(x, cap "#") == 1) { val = substr(x, length(cap) + 2) } } }
                       buf = ""; inc = 0 }
    /^[ \t]*#/ { next }
    !cont { flush(); split($0, h, ":"); nn = split(h[1], names, "|"); for (i = 1; i <= nn; i++) if (names[i] == cls) inc = 1 }
    { buf = buf $0; cont = ($0 ~ /\\[ \t]*$/) }
    END { flush(); print val }' "$1"
}
# logincap_set_stream file class cap value -> stdout: replaces ":cap=...:" inside the class's record, or adds a
# continuation line "\t:cap=value:\" right after the record's first line.
logincap_set_stream() {
  local add=0; [[ -z $(logincap_get "$1" "$2" "$3") ]] && add=1
  awk -v cls="$2" -v cap="$3" -v val="$4" -v add="$add" '
    function isclass(l,   h, names, nn, i) { split(l, h, ":"); nn = split(h[1], names, "|"); for (i = 1; i <= nn; i++) if (names[i] == cls) return 1; return 0 }
    /^[ \t]*#/ { print; next }
    !cont { inrec = isclass($0); added = 0; first = inrec }
    {
      line = $0; cont = ($0 ~ /\\[ \t]*$/)
      if (inrec) {
        n = split(line, f, ":"); out = f[1]
        for (i = 2; i <= n; i++) {
          x = f[i]; t = x; gsub(/^[ \t]+/, "", t)
          if (t == cap || index(t, cap "=") == 1 || index(t, cap "#") == 1) { if (!done[cls]) { x = substr(x, 1, length(x) - length(t)) cap "=" val; done[cls] = 1 } else { x = "\001" } }
          out = out ":" x
        }
        gsub(/:\001/, "", out); line = out
      }
      print line
      if (add && first && !done[cls] && cont) { printf "\t:%s=%s:\\\n", cap, val; done[cls] = 1 }
      first = 0
    }' "$1"
}
logincap_set() { # file class cap value, then cap_mkdb
  local f=$1 t; t=$(mktemp) || return 1
  backup_file "$f"
  logincap_set_stream "$f" "$2" "$3" "$4" >"$t" || { rm -f "$t"; return 1; }
  [[ $(logincap_get "$t" "$2" "$3") == "$4" ]] || { echo "login.conf edit did not take; $f left unchanged"; rm -f "$t"; return 1; }
  put_back "$t" "$f"
  cap_mkdb "$f"
}

# ---------- accounts ----------
login_path_clean() { # login.conf path value -> the same list without temp, relative or other-writable directories
  local d out=()
  for d in $1; do
    case $d in
      /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|.|./*|..|../*) continue ;;
      /*|~/bin|'~/bin') ;;
      *) continue ;;   # relative entries search the current directory
    esac
    if [[ $d == /* && -d $d ]]; then local m; m=$(file_mode "$d/."); [[ -n $m ]] && (( 8#$m & 8#002 )) && continue; fi
    out+=("$d")
  done
  echo "${out[*]}"
}
human_users() { awk -F: -v min="$UID_MIN" '$3>=min && $3<60000 {print $1}' /etc/passwd; }
user_hash() { awk -F: -v u="$1" '$1==u {print $2; exit}' "$MASTER_PASSWD" 2>/dev/null; }
user_exists() { pw usershow -n "$1" >/dev/null 2>&1 || id "$1" >/dev/null 2>&1; }
group_exists() { getent group "$1" >/dev/null 2>&1; }
group_members() { # supplementary members plus users whose primary group it is
  local g=$1 gid
  gid=$(getent group "$g" | cut -d: -f3) || return 0
  [[ -n $gid ]] || return 0
  { getent group "$g" | cut -d: -f4 | tr ',' '\n'; awk -F: -v g="$gid" '$4==g {print $1}' /etc/passwd; } | sed '/^$/d' | sort -u
}
in_group() { id -Gn "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }
backup_accounts() { local f; for f in /etc/master.passwd /etc/passwd /etc/group; do backup_file "$f"; done; }
# hash_usable HASH: some password matches it: $6$..., $2b$..., $1$... and the DES forms of crypt(3), 13 characters or "_" and 19
# more (passwd_format=des in login.conf makes them).
hash_usable() { [[ $1 == \$* || $1 =~ ^([./0-9A-Za-z]{13}|_[./0-9A-Za-z]{19})$ ]]; }
hash_locked() { [[ $1 == '*LOCKED*'* || $1 == '*'* ]]; }

# mp_install NEW: pwd_mkdb -p renames NEW (in the same folder, mode 600) to master.passwd, so a loop that is reading the
# old file goes on with the old lines. Written in place, the loop's next line came from the middle of another.
mp_install() { local rc; pwd_mkdb -p "$1"; rc=$?; rm -f -- "$1"; return $rc; }
# Drop a user's line from master.passwd and rebuild the databases (pw refuses to remove a UID 0 account).
master_passwd_drop() { # user
  local u=$1 t
  awk -F: -v u="$u" '$1 == u { f = 1 } END { exit !f }' "$MASTER_PASSWD" || { echo "$u has no line in $MASTER_PASSWD"; return 1; }
  t=$(mktemp "$MASTER_PASSWD.cp.XXXXXX") || return 1
  backup_accounts
  awk -F: -v u="$u" '$1 != u' "$MASTER_PASSWD" >"$t"
  [[ -s $t ]] && pwd_mkdb -C "$t" || { echo "pwd_mkdb -C rejects the edited master.passwd; nothing changed"; rm -f "$t"; return 1; }
  mp_install "$t"
}
# Replace a user's hash field in master.passwd directly (used for UID 0 accounts pw will not modify).
master_passwd_sethash() { # user hash
  local u=$1 h=$2 t; t=$(mktemp "$MASTER_PASSWD.cp.XXXXXX") || return 1
  backup_accounts
  awk -F: -v OFS=: -v u="$u" -v h="$h" '$1 == u { $2 = h } { print }' "$MASTER_PASSWD" >"$t"
  [[ -s $t ]] && pwd_mkdb -C "$t" || { echo "pwd_mkdb -C rejects the edited master.passwd; nothing changed"; rm -f "$t"; return 1; }
  mp_install "$t"
}

set_password() { printf '%s\n' "$2" | pw usermod -n "$1" -h 0; }   # user password (read from fd 0, not argv)
gen_password() { printf 'Cp%s-7q!' "$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-14)"; }
# Generated passwords are written here (mode 600) so a teammate can hand them out.
GEN_PW_FILE="$CP_STATE_DIR/cp-state/generated-passwords.txt"
record_password() { mkdir -p "$(dirname "$GEN_PW_FILE")"; ( umask 077; printf '%s  %s:%s\n' "$(date '+%F %T')" "$1" "$2" >>"$GEN_PW_FILE" ); }
generated_password() { awk -v u="$1" '{ l = $0; sub(/^[^ ]+ [^ ]+  /, "", l) } index(l, u ":") == 1 { p = substr(l, length(u) + 2) } END { if (p != "") print p }' "$GEN_PW_FILE" 2>/dev/null; }

# pw_matches user password : 0 = matches the stored hash, 1 = does not, 2 = cannot tell
pw_matches() {
  local h id salt calc
  h=$(user_hash "$1")
  hash_usable "$h" || return 1
  IFS='$' read -r _ id salt _ <<<"$h"
  if [[ $id =~ ^(1|5|6)$ && $salt != rounds=* ]] && command -v openssl >/dev/null; then
    calc=$(printf '%s\n' "$2" | openssl passwd -"$id" -salt "$salt" -stdin 2>/dev/null)
    if [[ -n $calc ]]; then [[ $calc == "$h" ]] && return 0; return 1; fi
  fi
  command -v python3 >/dev/null || return 2
  CP_PW="$2" CP_H="$h" python3 - 2>/dev/null <<'EOF'
import os, sys
try:
    import crypt
    r = crypt.crypt(os.environ["CP_PW"], os.environ["CP_H"])
except Exception:
    sys.exit(2)
sys.exit(2 if not r or len(r) < 13 else (0 if r == os.environ["CP_H"] else 1))
EOF
}

# ---------- packages ----------
declare -A _PKG_FILES=()
_PKG_LOADED=0
_path_spellings() { # path -> SPELLINGS array (the path and its real path)
  local p=$1 r
  r=$(realpath "$p" 2>/dev/null)
  SPELLINGS=("$p")
  [[ -n $r && $r != "$p" ]] && SPELLINGS+=("$r")
}
# _pkg_load: the list of every file a package registered. It comes through a pipe that ends with pkg's exit status, so a
# failed query (another pkg holds the lock) or one cut short is seen. Then nothing may count as foreign: sudo would
# lose its SUID bit. _PKG_LOADED: 1 read, 2 could not be read.
PKG_DB=/var/db/pkg/local.sqlite
_pkg_load() {
  local l n
  mapfile -t _pl < <(pkg query -a '%Fp' 2>/dev/null; echo "rc=$?")
  n=$(( ${#_pl[@]} - 1 )); _PKG_LOADED=1
  # without a package database pkg fails too: no package was ever installed, and the empty list is right
  if [[ -e $PKG_DB ]] && { (( n < 0 )) || [[ ${_pl[n]} != rc=0 ]] || { (( n == 0 )) && [[ -n $(pkg info -q 2>/dev/null) ]]; }; }; then
    _PKG_LOADED=2
    grep -qsF "[$CP_CAT] [ERROR] the package file list" "$CP_LOG" ||
      err "the package file list could not be read (is another pkg running?): no file is treated as foreign in this step - run it again" >&2
  else
    (( n < 0 )) || unset "_pl[n]"
    for l in "${_pl[@]}"; do _PKG_FILES[$l]=1; [[ $l == /bin/sh ]] && _BASE_PKG=1; done
  fi
  unset _pl
}
# 0 for a file an installed package registered (pkgbase FreeBSD-* packages included), or one of the base system on a
# machine installed from distribution sets, where no package lists it. Call directly, not in $(...).
# This is pkg_listed; is_pkg_file (lib/common.sh) asks it and then whether the README keeps the file (readme_kept).
_BASE_PKG=0
pkg_listed() {
  local c
  [[ -n ${1:-} ]] || return 1
  (( _PKG_LOADED )) || _pkg_load
  (( _PKG_LOADED == 2 )) && return 0
  # Fast path: the path as given (no realpath fork); a full audit asks about 100 000+ paths.
  [[ -n ${_PKG_FILES[$1]:-} ]] && return 0
  (( ! _BASE_PKG )) && is_base_file "$1" && return 0
  case $1 in /usr/local/*|/usr/bin/*|/usr/sbin/*|/usr/lib/*|/usr/libexec/*|/usr/share/*|/bin/*|/sbin/*|/lib/*|/libexec/*|/etc/*|/boot/*) [[ ! -L ${1%/*} ]] && return 1 ;; esac
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do [[ -n $c && -n ${_PKG_FILES[$c]:-} ]] && return 0; done
  return 1
}
# pkg_dir_listed DIR: a folder a package or the base set made. pkg lists files, not folders: a registered file anywhere below
# DIR counts, and so does the folder itself in the stock /etc copy of etcupdate. For include_lines in
# lib/common.sh (an include of a folder from no package is taken out when the README says so).
pkg_dir_listed() {
  local d=${1%/} k
  [[ -d $d ]] || return 1
  (( _PKG_LOADED )) || _pkg_load
  (( _PKG_LOADED == 2 )) && return 0
  [[ $d == /etc/* && -d $ETC_STOCK$d ]] && return 0
  for k in "${!_PKG_FILES[@]}"; do [[ $k == "$d"/* ]] && return 0; done
  return 1
}
on() { [[ ${!1:-yes} != [Nn][Oo] ]]; }   # option switch: on unless "no" (every module; some define their own)
# cupsd.conf with Browsing set to $2 (Yes/No): replaces every Browsing line, or appends one. Used by 50-services.sh.
cups_browsing_stream() { # file Yes|No -> stdout
  if grep -qiE '^[[:space:]]*Browsing[[:space:]]' "$1"; then sed -E "s/^[[:space:]]*[Bb][Rr][Oo][Ww][Ss][Ii][Nn][Gg][[:space:]].*/Browsing $2/" "$1"
  else cat "$1"; echo "Browsing $2"; fi
}
# syslog.conf pipe actions ("selector<TAB>|command"): every message is fed to that program. syslog_pipes FILE prints
# "lineno<TAB>program" for each; syslog_pipe_comment FILE LINENO... prints the file with those lines commented out.
syslog_pipes() {
  awk '/^[[:space:]]*#/ || !/\|/ {next}
       { a = $0; sub(/^[^|]*\|[[:space:]]*/, "", a); sub(/^exec[[:space:]]+/, "", a); split(a, w, /[[:space:]]+/)
         if ($0 ~ /^[^[:space:]]+[[:space:]]+\|/ || $0 ~ /^[*a-z0-9.,;=!<>]+[[:space:]]+\|/) print NR "\t" w[1] }' "$1"
}
syslog_pipe_comment() {
  local f=$1; shift
  awk -v ls=" $* " 'index(ls, " " NR " ") { print "# disabled by cp scripts (pipe to an unknown program): " $0; next } { print }' "$f"
}
pkg_strip_version() { sed -E 's/-[^-]+$//'; }           # "bash-5.2.37" -> "bash"
pkg_owner() { # prints the owning package name
  local c out
  _path_spellings "$1"
  for c in "${SPELLINGS[@]}"; do
    out=$(pkg which -q "$c" 2>/dev/null | head -1)
    [[ -n $out && $out != *"not found"* ]] && { pkg_strip_version <<<"$out"; return 0; }
  done
  # "pkg which" has no answer for an owned file when base came from distribution sets, or when another pkg holds the lock
  is_pkg_file "$1" || return 1
  if (( _PKG_LOADED == 1 && ! _BASE_PKG )) && is_base_file "$1"; then echo FreeBSD-base; else echo unknown-package; fi
}
pkg_installed() { pkg info -e "$1" 2>/dev/null; }
pkgs_matching() { # installed package names matching shell globs
  local p
  for p in "$@"; do pkg query -g '%n' "$p" 2>/dev/null; done | sort -u
}
is_pkgbase() { pkg query -g '%n' 'FreeBSD-*' 2>/dev/null | grep -q .; }   # base system installed as packages

# Base system files when base came from distribution sets (not pkgbase): everything in these trees, and an mtime no
# later than the base set (tar keeps the build time). A file there with a later mtime came from somewhere else
# (freebsd-update also gives new mtimes, which is why this is a hint, not proof).
BASE_DIRS=(/bin /sbin /lib /libexec /usr/bin /usr/sbin /usr/lib /usr/lib32 /usr/libexec /boot/kernel /rescue)
base_ref_mtime() { file_mtime /bin/freebsd-version || file_mtime /bin/sh; }
# pkg_set_it PACKAGE CTIME: the file's inode last changed when that package was installed (or within ten minutes
# after), so its mode is the package's own: a base package updated or put back after the install sets it again.
pkg_set_it() {
  local t
  [[ -n $1 && $2 =~ ^[0-9]+$ ]] || return 1
  t=$(pkg query %t "$1" 2>/dev/null | head -1)
  [[ $t =~ ^[0-9]+$ ]] && (( $2 <= t + 600 ))
}
in_base_tree() { local d; for d in "${BASE_DIRS[@]}"; do [[ $1 == "$d"/* ]] && return 0; done; return 1; }
# is_base_file PATH: a file of the base set. In /etc (rc.d scripts, pccard_ether, rc.suspend) it must be the stock copy
# etcupdate keeps, where there is one.
ETC_STOCK=/var/db/etcupdate/current
_BASE_REF=""
is_base_file() {
  local m
  [[ -f $1 && $1 != */../* ]] || return 1      # /usr/bin/../../tmp/x is no base file
  if [[ $1 == /etc/* ]]; then
    [[ -d $ETC_STOCK/etc ]] && { [[ -f $ETC_STOCK$1 ]] && cmp -s "$ETC_STOCK$1" "$1"; return; }
  else in_base_tree "$1" || return 1; fi
  [[ -n $_BASE_REF ]] || _BASE_REF=$(base_ref_mtime)
  m=$(file_mtime "$1"); [[ $m =~ ^[0-9]+$ && $_BASE_REF =~ ^[0-9]+$ ]] && (( m <= _BASE_REF + 86400 ))
}

# Packages "pkg delete -y NAME" would remove (it takes reverse dependencies with it). Reads "pkg delete -n" output.
pkg_delete_parse() { # stdin: pkg delete -n output -> package names
  awk '/to be REMOVED:/ {f = 1; next}
       f && /^[ \t]+[^ \t]/ { s = $1; if (s ~ /:$/) sub(/:$/, "", s); else sub(/-[^-]+$/, "", s); print s; next }
       f && /^[^ \t]/ { f = 0 }'
}
pkg_would_remove() { pkg delete -n "$@" 2>/dev/null | pkg_delete_parse | sort -u; }
pkg_safe() { # pkg names... : returns 1 and reports if deleting them would take a protected package along
  local p bad=0 sim
  # A base-system package (pkgbase) that a vital set package needs (FreeBSD-games <- FreeBSD-set-optional) cannot be
  # deleted on its own: pkg refuses and the delete only fails. Reported instead, with the by-hand command.
  sim=$(pkg delete -n "$@" 2>&1)
  if grep -q 'required by vital package' <<<"$sim"; then
    report "pkg will not delete $* on its own: $(grep -m1 -o 'required by vital package [^ ]*' <<<"$sim") (part of the base system sets). By hand, if the README wants it gone: pkg delete -f $*"
    return 1
  fi
  while read -r p; do
    [[ -z $p ]] && continue
    if is_protected_pkg "$p"; then err "refusing: 'pkg delete $*' would also remove protected package $p"; bad=1; fi
  done < <(pkg_would_remove "$@")
  return $bad
}
# pkg_takes_kept NAME...: the protected packages (a required service's, REQUIRED_PACKAGES ...) that "pkg delete NAME" would take
# with it, because they depend on it (a library <- another library <- the service); nothing when there are none.
pkg_takes_kept() { local p; while read -r p; do [[ -n $p ]] && ! in_list "$p" "$@" && is_protected_pkg "$p" && echo "$p"; done < <(pkg_would_remove "$@"); return 0; }
# the kept checksum list (lib/pkgsums.sh) goes with any package change: the next reader makes it again
pkg_delete() { local r; pkg delete -y "$@"; r=$?; pkg_sums_forget; return $r; }
pkg_install() { local r; env ASSUME_ALWAYS_YES=yes pkg install -y "$@"; r=$?; pkg_sums_forget; return $r; }
pkg_origin() { pkg query '%o' "$1" 2>/dev/null; }      # e.g. games/xmahjongg
# pkg_net ARGS: pkg for a call that goes on the network: fetch timeouts of 15 s and one retry instead of pkg's long
# defaults, the time limit of the updates step (net_run), and the repositories as PKG_MIRRORS changes them for this run.
PKG_MIRRORS=""; PKG_MDIR=""; PKG_RO=()
pkg_net() { pkg_ro; net_run env FETCH_TIMEOUT=15 FETCH_RETRY=1 pkg "${PKG_RO[@]}" "$@"; }
# pkg_ro: PKG_RO = the options that point pkg at this run's repositories: a fresh copy of the repository files in their
# order, then PKG_MIRRORS (later blocks of the same name change only the keys they hold). Empty when every mirror answered.
pkg_ro() {
  local i=10 f
  PKG_RO=(); [[ -n $PKG_MIRRORS && -d $PKG_MDIR ]] || return 0
  rm -f "$PKG_MDIR"/*.conf
  for f in /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf; do [[ -f $f ]] && cp "$f" "$PKG_MDIR/$i-${f##*/}" && i=$((i+1)); done
  printf '%s' "$PKG_MIRRORS" >"$PKG_MDIR/99-cp-mirrors.conf"
  PKG_RO=(-R "$PKG_MDIR")
}
pkg_comment() { pkg query '%c' "$1" 2>/dev/null; }

# Root's Linux helpers that call apt/dpkg are replaced with no-ops or pkg equivalents.
# pkg_sig_stream FILE [tags]: in every repository block with signature_type none it becomes fingerprints, with the key folder
# of that repository (base system packages have their own keys) unless the block names one. "tags": those blocks' names,
# without the ones that are switched off.
pkg_sig_stream() {
  awk -v mode="${2:-}" '
    function head(l) { if (l !~ /^[ \t]*#/ && match(l, /^[ \t]*"?[A-Za-z0-9_-]+"?[ \t]*[:=]?[ \t]*[{]/)) { t = substr(l, RSTART, RLENGTH); gsub(/["{:= \t]/, "", t); tag = t } }
    /^[ \t]*#/ { if (NR != FNR && mode == "") print; next }
    { head($0) }
    NR == FNR {
      l = $0; if (tolower(l) ~ /base/) base[tag] = 1
      if (l ~ /(^|[^"a-z_\/])fingerprints[ \t]*[:=]/) fp[tag] = 1
      if (l ~ /enabled[ \t]*[:=][ \t]*"?(no|false)/) off[tag] = 1
      if (l ~ /signature_type[ \t]*[:=][ \t]*"?none/) weak[tag] = 1
      next }
    mode == "tags" { next }
    {
      if (match($0, /signature_type[ \t]*[:=][ \t]*"?none"?/)) {
        k = (tag in fp) ? "" : ", fingerprints: \"/usr/share/keys/" ((tag in base) ? "pkgbase-${VERSION_MAJOR}" : "pkg") "\""
        $0 = substr($0, 1, RSTART - 1) "signature_type: \"fingerprints\"" k substr($0, RSTART + RLENGTH)
      }
      print }
    END { if (mode == "tags") for (t in weak) if (!(t in off)) print t }' "$1" "$1"
}
# The catalogue of each changed repository must load with the check on (it is fetched again), or the file goes back.
pkg_sig_fix() {
  local tags t; tags=$(pkg_sig_stream "$1" tags)
  undo_save "$1" && edit_file_with "$1" pkg_sig_stream "$1" || return 1
  pkg -vv >/dev/null 2>&1 || { echo "pkg cannot read its configuration with the edited $1; restored"; undo_back "$1"; return 1; }
  for t in $tags; do
    ASSUME_ALWAYS_YES=yes pkg_net update -f -r "$t" >/dev/null 2>&1 || { echo "pkg update of $t fails with signature checks on (no network, or the wrong keys); $1 restored - check it by hand"; undo_back "$1"; return 1; }
  done
  undo_drop
}
fix_os_sources() {
  local f
  for f in /etc/pkg/FreeBSD.conf /usr/local/etc/pkg/repos/*.conf; do
    [[ -f $f ]] || continue
    grep -Eq 'enabled:[[:space:]]*(no|false)' "$f" && report "$f disables a package repository: $(grep -E 'enabled:' "$f" | tr -s ' \t' ' ' | tr '\n' ' ') - pkg install/upgrade may fail"
    grep -Eq '^[^#]*signature_type[[:space:]]*[:=][[:space:]]*"?none' "$f" || continue
    # Unsigned packages are only acceptable from a repository the README names. For the FreeBSD project's own servers
    # the check goes back on; pkg must still be able to read its configuration afterwards. Option APT_SAFE_FIX.
    if [[ ${APT_SAFE_FIX,,} == no ]] || ! grep -Eqi '^[^#]*pkg\.freebsd\.org|^[[:space:]]*FreeBSD[A-Za-z0-9_-]*[[:space:]]*:' "$f" || grep -Eo 'url[[:space:]]*[:=][[:space:]]*"[^"]*"' "$f" | grep -qvi 'pkg\.freebsd\.org'; then
      report "$f turns package signature checking off"
    else fix "$f: package signatures are checked again (signature_type was none)" pkg_sig_fix "$f"; fi
  done
  return 0
}
apt_safe() { pkg_safe "$@"; }

# ---------- files ----------
backup_file() {
  local f=$1
  is_apply || return 0
  [[ $f == /* && -e $f ]] || return 0
  [[ -e "$CP_BACKUP$f" ]] && return 0
  mkdir -p "$CP_BACKUP$(dirname "$f")" || return 1
  # a settings file that is a symlink: its text is saved (a copied link would show the edited file)
  if [[ -L $f && -f $f ]]; then cp -pL "$f" "$CP_BACKUP$f"; else cp -Rp "$f" "$CP_BACKUP$f"; fi
}

# "key value" (space) files on BSD: no GNU sed.
kv_space_set() { # file key value
  local f=$1 t; t=$(mktemp) || return 1
  backup_file "$f"
  awk -v k="$2" -v v="$3" '
    $1 == k && !done { print k "\t" v; done = 1; next }
    $1 == k { next }
    { print }
    END { if (!done) print k "\t" v }' "$f" >"$t" && put_back "$t" "$f"; local rc=$?; rm -f "$t"; return $rc
}

# BSD sed needs ";" before "}".
pam_opt_script() { # module-regex key value -> sed script that sets key=value on the module's lines
  printf '/^[^#]*%s/ { s/[[:space:]]+%s=[^[:space:]]+//g; s/[[:space:]]*$/ %s=%s/; }' "$1" "$2" "$2" "$3"
}

# crontab files: user tables through crontab(1) so cron rereads them; system files written directly.
CRON_TABS=/var/cron/tabs
cron_install() { # cron-file new-content-file
  local f=$1 new=$2
  [[ -s $new || ! -s $f ]] || { echo "the edit of $f came out empty - left unchanged"; return 1; }
  backup_file "$f"
  case $f in
    $CRON_TABS/*) grep -vE '^# (DO NOT EDIT THIS FILE|\(.* installed on|\(Cron version)' "$new" | crontab -u "$(basename "$f")" - ;;
    *) cat "$new" >"$f" ;;
  esac
}
cron_files() { # every cron table on the system
  local f
  for f in /etc/crontab /etc/cron.d/* /usr/local/etc/cron.d/* "$CRON_TABS"/*; do [[ -f $f ]] && echo "$f"; done
}

# chflags that stop a file from being fixed (schg/sappnd need securelevel <= 0 to clear).
IMMUTABLE_FLAGS_RE='(^|,)(schg|schange|simmutable|sappnd|sappend|uchg|uchange|uimmutable|uappnd|uappend|sunlnk|uunlnk)(,|$)'
has_immutable_flag() { local fl; fl=$(file_flags "$1"); [[ $fl =~ $IMMUTABLE_FLAGS_RE ]]; }
clear_flags() { chflags noschg,nosappnd,nouchg,nouappnd,nosunlnk,nouunlnk "$1"; }

# ---------- processes and sockets ----------
# listeners: "proto local-address command pid user" per listening socket (sockstat -46l; header skipped).
sockstat_parse() { # stdin: sockstat -46l output
  awk '$1 == "USER" || NF < 6 { next } { print $5 "\t" $6 "\t" $2 "\t" $3 "\t" $1 }'
}
listeners() { sockstat -46l 2>/dev/null | sockstat_parse; }
proc_args() { ps -ww -o args= -p "$1" 2>/dev/null; }
proc_exe()  { procstat -hb "$1" 2>/dev/null | awk '{print $NF; exit}'; }
proc_ppid() { ps -o ppid= -p "$1" 2>/dev/null | tr -d ' '; }
proc_jail() { ps -o jid= -p "$1" 2>/dev/null | tr -d ' '; }
port_of() { local a=$1; echo "${a##*[:.]}"; }   # "*:22" / "127.0.0.1:631" / "[::]:22" -> port
# prog_ports PROG: the TCP ports beyond loopback that a process of PROG listens on now (PROG is its file, or a word of
# its arguments when an interpreter runs it).
prog_ports() {
  local proto addr cmd pid user
  while IFS=$'\t' read -r proto addr cmd pid user; do
    [[ $proto == tcp* ]] || continue
    [[ $addr == 127.* || $addr == '[::1]'* || $addr == ::1:* ]] && continue
    [[ $(proc_exe "$pid") == "$1" || " $(proc_args "$pid") " == *" $1 "* ]] && port_of "$addr"
  done < <(listeners) | sort -un
}
# fw_allowed PORT: FW_ALLOW lets that TCP port in ("8080", "8080/tcp" or a range "6000:6010/tcp").
fw_allowed() {
  local p lo hi
  for p in "${FW_ALLOW[@]}"; do
    [[ $p == *[!0-9]* ]] || p=$p/tcp
    [[ ${p#*/} == tcp ]] || continue; p=${p%/*}
    if [[ $p == *:* ]]; then lo=${p%:*}; hi=${p#*:}; [[ $lo =~ ^[0-9]+$ && $hi =~ ^[0-9]+$ ]] && (( $1 >= lo && $1 <= hi )) && return 0
    else [[ $p == "$1" ]] && return 0; fi
  done
  return 1
}

# ---------- doas ----------
DOAS_CONF=/usr/local/etc/doas.conf
# doas -C checks the syntax. When doas is not installed (a doas.conf was planted on its own) there is no program
# that could lock anyone out, so the edit goes ahead unchecked.
doas_check() {
  local d; d=$(command -v doas || { [[ -x /usr/local/bin/doas ]] && echo /usr/local/bin/doas; })
  [[ -z $d ]] && { echo "doas is not installed - doas.conf edited without doas -C"; return 0; }
  "$d" -C "$1"
}

# ---------- immutable files ----------
# A file with an immutable or append-only flag (chflags schg/uchg/sappnd/uappnd) cannot be edited, so every fix to it
# fails until 80-permissions.sh clears the flags, which runs after most other modules. backup_file runs before every
# edit: it clears those flags first (CHFLAGS_FIX="no" keeps them; logs keep append-only, as 80-permissions.sh does).
eval "$(declare -f backup_file | sed '1s/^backup_file/_cp_backup_file_portable/')"
backup_file() {
  local f=$1 fl
  if is_apply && [[ $f == /* && -e $f && $f != /var/log/* && ${CHFLAGS_FIX:-yes} != [Nn][Oo] ]]; then
    [[ -L $f && -f $f ]] && f=$(realpath "$f")   # the flags are on the file the link names
    fl=$(file_flags "$f")
    if [[ $fl =~ (^|,)(schg|schange|simmutable|uchg|uchange|uimmutable|sappnd|sappend|uappnd|uappend)(,|$) ]]; then
      chflags noschg,nosappnd,nouchg,nouappnd "$f" 2>/dev/null && info "cleared flags $fl on $f so it can be edited"
    fi
  fi
  _cp_backup_file_portable "$1"
}

# svc_snap FILE / svc_back FILE WHAT (FreeBSD): the enabled rc.d services that run now and the ports that are listened on;
# after a step that replaces programs or libraries, a service that ran before and does not now is started again and named,
# whether or not the README names it; a listener that went away is named.
svc_snap() {
  local s
  { for s in $(service -e 2>/dev/null); do "$s" status >/dev/null 2>&1 && echo "svc ${s##*/}"; done
    sockstat -46lq 2>/dev/null | awk '{ print "port " $5 " " $6 }'; } | sort -u >"$1"
}
svc_back() {
  local f=$1 what=$2 now u p; now=$(mktemp) || return 0
  svc_snap "$now"
  while read -r u; do
    if service "$u" start >/dev/null 2>&1 && service "$u" status >/dev/null 2>&1; then end_warn "$u stopped while $what; started again"
    else err "$u stopped while $what and does not start again - look at it: service $u status"; fi
  done < <(comm -23 <(sed -n 's/^svc //p' "$f") <(sed -n 's/^svc //p' "$now"))
  sleep 2; svc_snap "$now"
  while read -r p; do report "after $what nothing listens on $p any more (it did before)"; done < <(comm -23 <(sed -n 's/^port //p' "$f") <(sed -n 's/^port //p' "$now"))
  rm -f "$now"
}
# pkg_file_restore PACKAGE PATH: only PATH comes back as the package has it. The package is fetched into a folder of its
# own, that one file is taken out of it and checked against the checksum pkg recorded, then put in place in one move with
# the package's owner, mode and flags. No other file and no other package is touched: a reinstall of a base package
# pulls FreeBSD-clibs and FreeBSD-runtime along and replaces libc under every running program. 1 and REPLY when it fails.
pkg_file_restore() {
  local pk=$1 b=$2 t a want got dir tgt fl
  t=$(mktemp -d) || { REPLY="no temporary folder"; return 1; }
  if ! pkg fetch -q -y -o "$t" "$pk" >/dev/null 2>&1; then REPLY="pkg fetch $pk failed (repository?)"; rm -rf "$t"; return 1; fi
  a=$(find "$t" -type f \( -name "$pk-[0-9]*.pkg" -o -name "$pk-[0-9]*.txz" -o -name "$pk-[0-9]*.tzst" \) | head -n 1); mkdir -p "$t/x"
  [[ -n $a ]] && { tar -xpf "$a" -C "$t/x" "$b" 2>/dev/null || tar -xpf "$a" -C "$t/x" "${b#/}" 2>/dev/null; }
  if [[ ! -f $t/x$b ]]; then REPLY="the package $pk has no file $b"; rm -rf "$t"; return 1; fi
  want=$(pkg query '%Fp %Fs' "$pk" 2>/dev/null | awk -v f="$b" '$1 == f { print $2 }'); want=${want#*\$}
  got=$(sha256 -q "$t/x$b" 2>/dev/null)
  if [[ -z $want || $got != "$want" ]]; then REPLY="the copy in the fetched package does not match pkg's checksum"; rm -rf "$t"; return 1; fi
  dir=$(realpath "${b%/*}"); tgt=$dir/${b##*/}; fl=$(file_flags "$t/x$b")
  chflags 0 "$t/x$b" 2>/dev/null; chflags noschg,nouchg,nosappnd,nouappnd "$tgt" 2>/dev/null
  if ! cp -p "$t/x$b" "$dir/.cp-restore.$$" || ! mv -f "$dir/.cp-restore.$$" "$tgt"; then rm -f "$dir/.cp-restore.$$"; REPLY="the copy into $dir failed"; rm -rf "$t"; return 1; fi
  [[ -n $fl && $fl != - ]] && chflags "$fl" "$tgt" 2>/dev/null
  rm -rf "$t"; return 0
}
# pkg_reinstall_safe PACKAGE: pkg install -f of that one package, after a dry run shows what it would take along; 1 with
# REPLY when FreeBSD-clibs or FreeBSD-runtime are among them (libc under every running program), or when it fails.
pkg_reinstall_safe() {
  local core
  core=$(pkg install -n -f -y "$1" 2>/dev/null | awk '/to be (REINSTALLED|INSTALLED|UPGRADED)/ { on = 1; next } on && NF == 0 { on = 0 } on { print $1 }' | sed -E 's/-[0-9][^-]*$//' | grep -xE 'FreeBSD-(clibs|runtime)(-lib32)?' | sort -u | tr '\n' ' ')
  [[ -z $core ]] || { REPLY="it would replace ${core% } (libc) under every running program"; return 1; }
  env ASSUME_ALWAYS_YES=yes pkg install -f -y "$1"
}
# shellcheck source=pkgsums.sh
. "$CP_BSD/lib/pkgsums.sh"
