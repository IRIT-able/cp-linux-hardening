# shellcheck shell=bash
# freebsd/lib/services.sh - which rc.d scripts, inetd lines and packages a required service stands on, and rc variables read
# the way rc.subr reads them. Sourced after lib/common.sh by 50, 60, 90, 120, required-last.sh and full-audit.sh. No side effects when sourced.

[[ -n "${CP_BSD_SERVICES_LOADED:-}" ]] && return 0
CP_BSD_SERVICES_LOADED=1

# required_expand: REQUIRED_SERVICES with the names of the NFS server as the rc.d script (nfsd), and with the second daemon
# of a service that needs two rc.d scripts switched on (xrdp takes no log-in without xrdp-sesman). "ftp" alone means vsftpd in
# svc_key: with no vsftpd here it is the FTP daemon that is on (ftpd of the base system, proftpd, pure-ftpd).
required_expand() {
  local s c out=()
  for s in "${REQUIRED_SERVICES[@]}"; do
    case ${s,,} in nfs|nfs-server|nfs_server|nfs-kernel-server|nfsd.service|nfs-server.service) s=nfsd ;;
      ftp|ftp.service) svc_exists vsftpd || for c in proftpd pure-ftpd ftpd; do
          svc_exists "$c" && { svc_running "$c" || svc_enabled "$c"; } && { s=$c; break; }; done ;;
      ntp|ntp.service) for c in chronyd openntpd; do svc_exists "$c" && svc_enabled "$c" && { s=$c; break; }; done ;;   # not a second one beside it
    esac
    out+=("$s")
    [[ $(svc_key "$s") == xrdp ]] && ! in_list xrdp-sesman "${REQUIRED_SERVICES[@]}" && svc_exists xrdp-sesman && out+=(xrdp-sesman)
  done
  REQUIRED_SERVICES=("${out[@]}")
}
# svc_needed_by NAME: the required service that does not work without the daemon NAME (rc.d/nfsd force-depends on rpcbind
# and mountd; with nfsv4_server_only it needs no rpcbind, statd or lockd).
svc_needed_by() {
  local s v3=1 list
  yes_value "$(rc_get nfsv4_server_only 2>/dev/null)" && v3=0
  case $1 in
    rpcbind) list="mountd ypserv ypbind yppasswdd ypxfrd"; (( v3 )) && list+=" nfsd" ;;
    statd|lockd) list=""; (( v3 )) && list="nfsd" ;;
    mountd|nfsuserd|gssd) list="nfsd" ;;
    xrdp-sesman) list="xrdp" ;;
    *) return 1 ;;
  esac
  for s in $list; do is_protected_service "$s" && { echo "$s"; return 0; }; done
  return 1
}
# svc_maybe_required SCRIPT: the entry of REQUIRED_SERVICES that has no script here and may mean this one: the script, its
# package's name or its one-line description has the word ("imap" and dovecot, "proxy" and squid).
svc_maybe_required() {
  local e f p; f=$(svc_script "$1") || return 1
  for e in "${REQUIRED_SERVICES[@]}"; do
    e=${e%.service}; [[ ${#e} -ge 3 ]] || continue
    svc_exists "$(svc_key "$e")" || svc_exists "$e" || [[ -n $(inetd_lines_for "$e" /etc/inetd.conf) ]] && continue
    if [[ -z ${p:-} ]]; then p="$1 "; [[ $f == /usr/local/* ]] && p+=$(pkg_owner "$f" | while read -r x; do echo "$x $(pkg_comment "$x")"; done); fi
    grep -qiF -- "$e" <<<"$p" && { echo "$e"; return 0; }
  done
  return 1
}
start_required() { # name rcvar. "sshd" is the server that is in use; an rc.conf.d/<name> file that sets the switch wins over rc.conf
  local s; s=$(_svc_rc "$1")
  rc_set_for "$s" "$2" YES || return 1
  svc_running "$s" || service "$s" start
}
# lpd_spool_list FILE: the sd= folder of every entry of a printcap file (comments skipped, "\\" continues a line).
lpd_spool_list() {
  awk '/^[[:space:]]*#/ && e == "" { next }
    { l = $0; c = sub(/\\[[:space:]]*$/, "", l); e = e l; if (c) next
      n = split(e, f, ":"); for (i = 1; i <= n; i++) { x = f[i]; sub(/^[[:space:]]+/, "", x); if (x ~ /^sd=/) print substr(x, 4) }
      e = "" }' "$1" | sort -u
}
# lpd_spool_dirs NAME: for lpd only, and only in apply mode when it does not run. lpd (base system) does not start at all when a queue in /etc/printcap names a spool folder (sd=)
# that is missing. "chkprintcap -d" makes the missing ones (owner and mode as lpd wants them); what it made is reported.
lpd_spool_dirs() {
  [[ $1 == lpd ]] && is_apply && ! svc_running lpd || return 0
  [[ -f /etc/printcap ]] && command -v chkprintcap >/dev/null 2>&1 || return 0
  local d miss=()
  while IFS= read -r d; do [[ -n $d && ! -d $d ]] && miss+=("$d"); done < <(lpd_spool_list /etc/printcap)
  (( ${#miss[@]} )) || return 0
  chkprintcap -d >/dev/null 2>&1
  for d in "${miss[@]}"; do
    if [[ -d $d ]]; then report "lpd: made the missing spool folder $d of a queue in /etc/printcap (chkprintcap -d): check that this queue is one the README wants"
    else report "lpd: the spool folder $d of a queue in /etc/printcap is missing, and chkprintcap -d did not make it: lpd will not start until it exists"; fi
  done
  return 0
}
# svc_blind NAME: a script without a status command (rc.subr adds it only when it knows the program) cannot say whether its
# service runs. When it is switched on already, a second start could run a second copy.
svc_blind() { [[ $(service "$(_svc_rc "$1")" onestatus 2>&1) == *"unknown directive"* ]]; }
# inetd_first: inetd leads REQUIRED_SERVICES when a required service runs from it, so that it is up before the loop asks
# whether that service has to be started on its own.
inetd_first() {
  [[ -f /etc/inetd.conf && -n $(inetd_required /etc/inetd.conf) ]] && ! in_list inetd "${REQUIRED_SERVICES[@]}" && REQUIRED_SERVICES=(inetd "${REQUIRED_SERVICES[@]}")
  return 0
}

# inetd_lines_for NAME FILE: the service names of the active inetd.conf lines that provide NAME: tftpd, tftp and
# in.tftpd all mean the tftp line. NAME is compared with the service and with the program's own name.
inetd_lines_for() {
  [[ -f $2 ]] || return 0
  awk -v r="$1" '
    function core(s) { s = tolower(s); sub(/\.service$/, "", s); sub(/^.*\//, "", s); sub(/^in\./, "", s); sub(/d$/, "", s); return s }
    /^[ \t]*#/ || NF < 6 { next }
    { n = $1; sub(/\/.*/, "", n); if (core(n) == core(r) || ($6 != "internal" && core($6) == core(r))) print n }' "$2" | sort -u
}
# inetd_required FILE: the services of inetd.conf a required service runs from. One whose own rc.d daemon runs is not
# counted (sshd with an extra ssh line).
inetd_required() {
  local s
  for s in "${REQUIRED_SERVICES[@]}"; do
    [[ $(svc_key "$s") == inetd ]] && continue
    svc_running "$(svc_key "$s")" && continue
    inetd_lines_for "$s" "$1"
  done | sort -u
}
# from_inetd NAME: a running inetd serves NAME, and its own rc.d daemon neither runs nor is switched on (rc.d/ftpd is always
# there): starting that one as well would only fail on the port inetd holds.
from_inetd() {
  local k; k=$(svc_key "$1")
  [[ -f /etc/inetd.conf && $k != inetd ]] && svc_running inetd && ! svc_running "$k" && ! svc_enabled "$k" &&
    [[ -n $(inetd_lines_for "$1" /etc/inetd.conf) ]]
}

# required_service_pkgs: installed packages a required service comes from when the package has another name: the owner of
# its rc.d script and of its inetd.conf program (INETD_KEEP services too), and the names below for packages without one.
required_service_pkgs() {
  local s k f p names
  for s in "${REQUIRED_SERVICES[@]}"; do
    k=$(svc_key "$s"); names=""
    f=$(svc_script "$k" || svc_script "$s") && [[ $f == /usr/local/* ]] && pkg_owner "$f"
    case ${k,,} in
      telnetd) names="freebsd-telnetd" ;;
      ftpd) names="freebsd-ftpd" ;;
      vnc|vncserver|tigervnc|tigervncserver|tightvnc|tightvncserver|xvnc) names="tigervnc-server tightvnc" ;;
      transmission|transmission-daemon) names="transmission-daemon transmission-cli transmission-web transmission-utils" ;;
      qbittorrent|qbittorrent-nox) names="qbittorrent-nox*" ;;
      deluge|deluged|deluge-web) names="deluge-cli deluge" ;;
      amule|amuled) names="amule*" ;;
      xrdp|xrdp-sesman) names="xrdp xrdp-* xorgxrdp*" ;;
    esac
    local -a pats; read -ra pats <<<"$names"
    (( ${#pats[@]} )) && pkgs_matching "${pats[@]}"
  done
  if [[ -f /etc/inetd.conf ]]; then
    for s in "${REQUIRED_SERVICES[@]}" "${INETD_KEEP[@]}"; do inetd_lines_for "$s" /etc/inetd.conf; done | sort -u | while read -r s; do
      awk -v n="$s" '/^[ \t]*#/ || NF < 6 { next } { x = $1; sub(/\/.*/, "", x) } x == n && $6 ~ /^\// { print $6 }' /etc/inetd.conf
    done | sort -u | while read -r p; do pkg_owner "$p"; done
  fi
  return 0
}
# keep_service_pkgs: those packages join REQUIRED_PACKAGES, so that nothing in the module removes them.
keep_service_pkgs() {
  local p
  while read -r p; do [[ -n $p ]] && ! is_protected_pkg "$p" && REQUIRED_PACKAGES+=("$p"); done < <(required_service_pkgs | sort -u)
  return 0
}

# rc_get_for SCRIPT KEY / rc_set_for SCRIPT KEY VALUE: a variable as the rc.d script SCRIPT sees it. rc.subr reads
# rc.conf.d/SCRIPT whatever keys are in it (rc.conf.d/mountd may set weak_mountd_authentication); that file wins.
rc_script_files() { # script
  local d g
  for d in /etc/rc.conf.d /usr/local/etc/rc.conf.d; do
    if [[ -d $d/$1 ]]; then for g in "$d/$1"/*; do [[ -f $g ]] && echo "$g"; done; elif [[ -f $d/$1 ]]; then echo "$d/$1"; fi
  done
}
rc_get_for() {
  local v x rc f
  v=$(rc_get "$2" 2>/dev/null); rc=$?
  while IFS= read -r f; do x=$(sh_get "$f" "$2") && { v=$x; rc=0; }; done < <(rc_script_files "$1")
  printf '%s\n' "$v"; return $rc
}
rc_set_for() {
  local f v
  rc_set "$2" "$3" || return 1
  while IFS= read -r f; do
    v=$(sh_get "$f" "$2") || continue
    [[ $v == "$3" ]] || { backup_file "$f"; sysrc -f "$f" "$2=$3" || return 1; }
  done < <(rc_script_files "$1")
  return 0
}

# syslog_pipe_cmd FILE LINENO: the whole command of a "selector |command" line.
syslog_pipe_cmd() { awk -v n="$2" 'NR == n { sub(/^[^|]*[|][ \t]*/, ""); sub(/^exec[ \t]+/, ""); print }' "$1"; }
# syslog_pipe_why COMMAND: why a pipe that starts with a packaged program is still no logger: it sends the messages to
# another machine, opens a listener or a shell, or an interpreter runs a script from no package. Nothing otherwise.
syslog_pipe_why() {
  local c=$1 p w=${1%%[[:space:]]*} script
  if grep -Eq "$LISTEN_RE" <<<"$c"; then echo "it opens a listener or a shell"; return 0; fi
  # where a command starts, not the word "telnet" in the pattern of a grep
  if grep -Eq "(^|[;|&(\`{\"']|[[:space:]](do|then|exec|env|nohup|-c))[[:space:]]*(/[^[:space:]]*/)?(nc|ncat|netcat|socat|telnet|curl|wget|fetch)([[:space:]]|\$)" <<<"$c" &&
     ! grep -Eq '(^|[[:space:]/@:[])(localhost|127\.[0-9.]+|::1)([]"[:space:]:/]|$)|[[:space:]]-[a-zA-Z]*U[[:space:]]|(unix|UNIX)[A-Za-z-]*:' <<<"$c"; then
    echo "it sends the messages to another machine"; return 0; fi
  case ${w##*/} in
    sh|bash|csh|tcsh|ksh*|zsh|dash|python*|perl*|ruby*|php*|lua*|tclsh*|env)
      # the script it runs, and every program in its text; a file the output goes to (">>/var/log/x") is neither
      script=$(sed -nE 's|^[^[:space:]]+([[:space:]]+-[^[:space:]c]+)*[[:space:]]+(/[A-Za-z0-9._/-]+).*|\2|p' <<<"$c")
      while read -r p; do
        [[ -n $p && $p != "$w" && ( $p == "$script" || ( -f $p && -x $p ) ) ]] || continue
        is_protected_path "$p" && continue
        [[ $(prog_origin "$p") == alien ]] && { echo "it runs $p, which no package installed"; return 0; }
      done < <(sed -E 's/>+[[:space:]]*[^[:space:]]+//g' <<<"$c" | grep -oE '(^|[[:space:]"'"'"'=;|&(<])/[A-Za-z0-9._/-]+' | sed -E 's|^[^/]*||' | sort -u) ;;
  esac
  return 0
}
