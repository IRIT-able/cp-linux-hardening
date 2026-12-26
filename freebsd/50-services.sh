#!/usr/bin/env bash
# freebsd/50-services.sh - rc.conf services. Required services are enabled and running, requested packages are
# installed, syslogd stops listening on the network, sendmail and inetd go off unless required, and other network
# daemons are offered for disabling (sysrc <rcvar>=NO; service <name> onestop). Which daemons are unneeded is a README
# decision: only DISABLE_SERVICES are switched off without asking.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/services.sh"
. "$CP_BSD/lib/inetd.sh"
cp_init "SERVICES" "$@"
on() { [[ ${!1,,} != no ]]; }

# Never offered for disabling: the desktop, the scoring engine and base daemons the system needs.
BASE_KEEP=(devd syslogd cron dbus lightdm hald moused powerd ntpd ntpdate local_unbound bluefire_engine sshd
           newsyslog cleanvar devmatch pf pflog ipfw zfs dmesg savecore virecover motd utx accounting ldconfig
           netif routing hostname kldxref vmware_guestd vmware_guest_vmblock vmware_guest_vmhgfs vmware_guest_vmmemctl
           vboxguest vboxservice qemu_guest_agent seatd webcamd sndiod avahi_daemon)
is_base_keep() { in_list "$1" "${BASE_KEEP[@]}"; }

disable_svc() { # name
  local rv; rv=$(svc_rcvar "$1")
  rc_set_for "$1" "$rv" NO || return 1
  svc_running "$1" && service "$1" onestop
  return 0
}

# ---------- software the README asks for ----------
# Before the required services: a package brings the rc.d script, and FreeBSD does not start a service on installation.
section "Packages to install (config: ${INSTALL_PACKAGES[*]:-none})"
(( ${#INSTALL_PACKAGES[@]} )) && fix_os_sources
for p in "${INSTALL_PACKAGES[@]}"; do
  if pkg_installed "$p"; then ok "$p is installed"; continue; fi
  fix "install $p (pkg install -y)" pkg_install "$p"
done

# ---------- required services ----------
required_expand   # nfs -> nfsd, xrdp also needs xrdp-sesman
section "Required services (config: ${REQUIRED_SERVICES[*]:-none listed})"
(( ${#REQUIRED_SERVICES[@]} )) || report "REQUIRED_SERVICES is empty - if the README lists critical services, add them before applying"
for s in "${REQUIRED_SERVICES[@]}"; do
  n=$(svc_key "$s")
  svc_exists "$n" || { svc_exists "$s" && n=$s; }
  if from_inetd "$s" || { ! svc_exists "$n" && [[ -n $(inetd_lines_for "$s" /etc/inetd.conf) ]]; }; then info "$s runs from inetd (/etc/inetd.conf) - see the inetd section"; continue; fi
  if ! svc_exists "$n" && ! is_apply && (( ${#INSTALL_PACKAGES[@]} )); then info "required service '$s' has no rc.d script yet ($n) - it is looked for again after the packages above are installed"; continue; fi
  if ! svc_exists "$n"; then end_warn "required service '$s' has no rc.d script ($n) - install its package (INSTALL_PACKAGES) or check the name"; continue; fi
  rv=$(svc_rcvar "$n")
  en=no; svc_enabled "$n" && en=yes
  run=no; svc_running "$n" && run=yes
  if [[ $en == yes && $run == yes ]]; then ok "$n is enabled ($rv) and running"
  elif [[ $en == yes ]] && svc_blind "$n"; then report "$n is enabled ($rv); its script has no status command, so look yourself whether it runs - if not: service $n start"
  elif on REQUIRED_SERVICES_START; then
    # Not running: its last lines in /var/log/messages go into the output, so the reason is kept with the run log.
    [[ $run == yes ]] || { m=$(grep -E "[[:space:]]$n(\[[0-9]+\])?:" /var/log/messages 2>/dev/null | tail -15)
      [[ -n $m ]] && { info "$n: its last lines in /var/log/messages:"; sed 's/^/      | /' <<<"$m" | tee -a "${CP_LOG:-/dev/null}"; }; }
    lpd_spool_dirs "$n"
    fix "enable and start required service $n ($rv=YES; was enabled=$en running=$run)" start_required "$n" "$rv"
  else report "required service $n: enabled=$en running=$run"; fi
done

# ---------- syslogd ----------
# Log times are only worth something when the clock is right: ntpd (base system) unless another time service runs.
section "Clock (LOG_FIX)"
tdm=""; for s in chronyd openntpd ntpd; do svc_enabled "$s" && tdm=$s; done
if [[ -n $tdm ]]; then ok "$tdm keeps the clock"
elif ! svc_exists ntpd; then info "ntpd is not on this system"
elif on LOG_FIX; then fix "enable and start ntpd (no time service was on)" start_required ntpd "$(svc_rcvar ntpd)"
else report "no time service is on (LOG_FIX=no)"; fi

section "syslogd (switched on, no network socket: -ss)"
# syslogd_enable=NO keeps every log from being written (rc.conf(5) default YES).
# checkyesno (rc.subr) takes only yes, true, on or 1 as on: "FALSE", "0" and an empty value are off as well.
# With syslog-ng or rsyslog switched on it is off on purpose: both would open /var/run/log.
alt=""; for s in syslog-ng rsyslogd; do svc_exists "$s" && svc_enabled "$s" && alt=$s; done
cur=$(rc_get syslogd_enable 2>/dev/null); set_rc=$?
if (( set_rc == 0 )) && ! yes_value "$cur"; then
  if [[ -n $alt ]]; then ok "syslogd is off and $alt keeps the logs"
  else fix "syslogd_enable=YES (was \"$cur\": no system log at all)" rc_set syslogd_enable YES && is_apply && fix "start syslogd" service syslogd start; fi
else ok "syslogd_enable is on"; fi
cur=$(rc_get syslogd_flags 2>/dev/null)
if [[ " $cur " == *" -ss "* ]]; then ok "syslogd_flags=\"$cur\""
elif on SYSLOGD_NO_NETWORK; then
  new=$(sed -E 's/(^|[[:space:]])-s([[:space:]]|$)/ /g; s/^[[:space:]]+|[[:space:]]+$//g' <<<"$cur"); new="-ss${new:+ $new}"
  fix "syslogd_flags=\"$new\" (was \"$cur\"): syslogd no longer opens a network socket" rc_set syslogd_flags "$new" &&
    is_apply && [[ -z $alt ]] && fix "restart syslogd" service syslogd restart
else report "syslogd_flags is \"$cur\" - syslogd listens on the network"; fi
grep -Eq '^[^#]*@' /etc/syslog.conf 2>/dev/null && report "/etc/syslog.conf forwards logs to another host: $(grep -E '^[^#]*@' /etc/syslog.conf | tr '\n' ' ')"
for f in /etc/syslog.d/*.conf /usr/local/etc/syslog.d/*.conf; do [[ -f $f ]] && grep -Eq '^[^#]*@' "$f" && report "$f forwards logs to another host"; done
# A "|program" action feeds every matching message (passwords typed as user names included) to that program. A
# program no package installed is commented out of the file (practice images planted one). Option SYSLOG_PIPE_FIX.
pkg_files_ready   # here, so that the subshells below have the list
for f in /etc/syslog.conf /etc/syslog.d/*.conf /usr/local/etc/syslog.d/*.conf; do
  [[ -f $f ]] || continue
  bad=()
  while IFS=$'\t' read -r n prog; do
    is_protected_path "$prog" && { info "$f:$n pipes messages to $prog (README-protected)"; continue; }
    # The first word alone says little: "|/bin/sh /var/tmp/x" and "|exec /usr/bin/nc host port" start with a base program.
    cmd=$(syslog_pipe_cmd "$f" "$n"); why=$(syslog_pipe_why "$cmd")
    if [[ -n $why ]]; then bad+=("$n"); report "$f:$n pipes every matching message to \"$cmd\": $why"; continue; fi
    case $(prog_origin "$prog") in
      alien) bad+=("$n"); report "$f:$n pipes every matching message to $prog, which no package installed" ;;
      unknown) report "$f:$n pipes messages to $prog, whose origin cannot be told - read it" ;;
      *) report "$f:$n pipes messages to \"$cmd\" (a program of the system or a package) - is that wanted?" ;;
    esac
  done < <(syslog_pipes "$f")
  (( ${#bad[@]} )) || continue
  syslog_pipe_set() { local t; t=$(mktemp) || return 1; backup_file "$f"; syslog_pipe_comment "$f" "${bad[@]}" >"$t" && put_back "$t" "$f" || { rm -f "$t"; false; }; service syslogd restart >/dev/null 2>&1; return 0; }
  if [[ ${SYSLOG_PIPE_FIX:-yes} == [Nn][Oo] ]]; then report "$f: ${#bad[@]} pipe line(s) left (SYSLOG_PIPE_FIX=no)"
  else fix "$f: comment out ${#bad[@]} pipe line(s) to unknown programs and restart syslogd" syslog_pipe_set; fi
done

# ---------- sendmail ----------
section "sendmail"
if is_protected_service sendmail; then ok "sendmail is a required service - left alone"
else
  for kv in sendmail_enable=NONE sendmail_submit_enable=NO sendmail_outbound_enable=NO sendmail_msp_queue_enable=NO; do
    k=${kv%%=*}; v=${kv#*=}; cur=$(rc_get "$k" 2>/dev/null)
    if [[ ${cur^^} == "$v" ]]; then ok "$k=\"$cur\""; continue; fi
    if on SENDMAIL_DISABLE; then fix "$k=\"$v\" (was \"${cur:-unset}\"; sendmail is not required)" rc_set "$k" "$v"
    else report "$k is \"$cur\""; fi
  done
  if pgrep -x sendmail >/dev/null 2>&1; then
    if on SENDMAIL_DISABLE; then fix "stop the running sendmail" service sendmail onestop; else report "sendmail is running"; fi
  fi
fi

# ---------- inetd ----------
section "inetd (telnetd, ftpd, tftpd, ... run from /etc/inetd.conf)"
if [[ -f /etc/inetd.conf ]]; then
  while IFS= read -r l; do report "/etc/inetd.conf runs: $l"; done < <(grep -Ev '^[[:space:]]*(#|$)' /etc/inetd.conf)
fi
inetd_needed=0
# A required service (tftpd, or ftp without an rc.d daemon) or an INETD_KEEP service that inetd.conf serves needs inetd.
INETD_REQ=(); [[ -f /etc/inetd.conf ]] && mapfile -t INETD_REQ < <(inetd_required /etc/inetd.conf)
(( ${#INETD_REQ[@]} || ${#INETD_KEEP[@]} )) && inetd_needed=1
if (( ${#INETD_KEEP[@]} )); then for s in "${INETD_REQ[@]}"; do in_list "$s" "${INETD_KEEP[@]}" || INETD_KEEP+=("$s"); done; fi
{ is_protected_service inetd || is_protected_service telnetd; } && inetd_needed=1
is_protected_service ftpd && grep -Ev '^[[:space:]]*(#|$)' /etc/inetd.conf 2>/dev/null | grep -Eq '^ftp[[:space:]]' && inetd_needed=1
if (( inetd_needed )); then
  info "inetd is needed by a required service or INETD_KEEP (${INETD_KEEP[*]:-${INETD_REQ[*]:-inetd}}) - not turned off"
  # INETD_KEEP (the README's inetd services, e.g. (tftp)): every other active line of inetd.conf is commented out.
  # A line that runs a program from no package goes whatever its name: inetd starts it as the user the line names,
  # usually root, for anyone who connects (inetd.conf(5)). A kept tftp line loses -w/-W (clients create no files), gets -l
  # (log every request) and -s with INETD_TFTP_DIR when it is not locked into a folder below / and that folder exists.
  # inetd.conf and that folder lose others-write.
  inetd_bad=" "
  if [[ -f /etc/inetd.conf ]]; then
    inetd_bad=$(inetd_unowned /etc/inetd.conf)
    for p in $(inetd_unsure /etc/inetd.conf); do report "/etc/inetd.conf runs $p, and it cannot be told whether that is a base or package file (newer than the base system, or the package list cannot be read): $(ls -l "$p")"; done
  fi
  inetd_stream() { inetd_rewrite /etc/inetd.conf "$inetd_bad"; }
  inetd_fix() {
    undo_save /etc/inetd.conf && edit_file_with /etc/inetd.conf inetd_stream || return 1
    if svc_running inetd; then
      service inetd restart >/dev/null 2>&1; sleep 1
      if ! svc_running inetd; then echo "inetd did not come back; restoring /etc/inetd.conf"; undo_back /etc/inetd.conf; service inetd start; return 1; fi
    fi
    undo_drop; return 0
  }
  if [[ -f /etc/inetd.conf ]]; then
    (( ${#INETD_KEEP[@]} )) || report "INETD_KEEP is empty: no inetd service is turned off by name - list the README's inetd services there (e.g. (tftp))"
    for s in "${INETD_KEEP[@]}"; do [[ -n $(inetd_lines_for "$s" /etc/inetd.conf) ]] || report "INETD_KEEP names $s, but no active line of /etc/inetd.conf serves it - take the # off its line by hand"; done
    inetd_new=$(inetd_stream); inetd_rc=$?
    ch=$(diff <(printf '%s\n' "$inetd_new") /etc/inetd.conf | grep -c '^<')
    if (( inetd_rc )) || [[ -z $inetd_new && -s /etc/inetd.conf ]]; then err "/etc/inetd.conf could not be checked (awk failed) - read it by hand"
    elif (( ch == 0 )); then ok "inetd.conf: only ${INETD_KEEP[*]:-the existing} services, no program from no package"
    else
      diff <(inetd_stream) /etc/inetd.conf | grep '^[<>]' | sed 's/^/      /' | tee -a "$CP_LOG"
      fix "inetd.conf: $ch line(s) (keep: ${INETD_KEEP[*]:-all}; programs from no package off; tftp -l -s, no -w/-W)" inetd_fix
    fi
    m=$(file_mode /etc/inetd.conf); (( 8#$m & 8#022 )) && fix "chmod go-w /etc/inetd.conf (was $m)" chmod go-w /etc/inetd.conf
    while read -r td; do
      if [[ $td == - || -z ${td//\//} ]]; then
        [[ -d ${INETD_TFTP_DIR:-/tftpboot} ]] && continue   # the line is locked in above
        report "the tftp line of /etc/inetd.conf is not locked into a folder, and INETD_TFTP_DIR (${INETD_TFTP_DIR:-/tftpboot}) does not exist: name the README's TFTP folder there"
      elif [[ ! -d $td ]]; then report "the tftp line of /etc/inetd.conf serves $td, which does not exist: tftpd ends on every request"
      elif [[ ${TFTP_UPLOADS:-no} != [Yy][Ee][Ss] ]]; then
        m=$(file_mode "$td"); (( 8#$m & 8#022 )) && fix "chmod go-w $td (was $m; TFTP folder)" chmod go-w "$td"
      fi
    done < <(inetd_tftp_dirs /etc/inetd.conf)
    if (( ${#INETD_REQ[@]} )) && ! { svc_enabled inetd && svc_running inetd; }; then
      if on REQUIRED_SERVICES_START; then fix "enable and start inetd (it serves the required ${INETD_REQ[*]})" start_required inetd "$(svc_rcvar inetd)"
      else report "inetd is not enabled and running, and it serves the required ${INETD_REQ[*]}"; fi
    elif (( ${#INETD_KEEP[@]} )) && ! { svc_enabled inetd && svc_running inetd; }; then
      report "INETD_KEEP names ${INETD_KEEP[*]}, but inetd is not enabled and running, so nobody is served - if the README needs it: sysrc inetd_enable=YES; service inetd start"
    fi
  fi
elif yes_value "$(rc_get inetd_enable 2>/dev/null)" || svc_running inetd; then
  if on INETD_DISABLE; then fix "disable and stop inetd (inetd_enable=NO; it is not required)" disable_svc inetd
  else report "inetd is enabled - telnet/ftp-style services are reachable"; fi
else ok "inetd is off"; fi

# ---------- other network daemons ----------
section "Accounts that may not use FTP (/etc/ftpusers)"
# ftpd refuses the accounts named here. The stock file starts with root and the system accounts.
if svc_enabled ftpd || svc_running ftpd || grep -Eqs '^[^#]*ftpd' /etc/inetd.conf || [[ -f /etc/ftpusers ]]; then
  fu=(); for u in root toor daemon operator bin; do user_exists "$u" && ! grep -Eqs "^$u([[:space:]]|\$)" /etc/ftpusers && fu+=("$u"); done
  ftpusers_add() { backup_file /etc/ftpusers; nl_end /etc/ftpusers; printf '%s\n' "${fu[@]}" >>/etc/ftpusers && chmod 644 /etc/ftpusers; }
  if (( ${#fu[@]} )); then fix "/etc/ftpusers: ${fu[*]} may not log in over FTP" ftpusers_add; else ok "/etc/ftpusers refuses root and the system accounts"; fi
else ok "no FTP server of the base system in use"; fi
section "NFS server (/etc/exports, mountd and nfsd options; NFS_FIX)"
# exports(5), mountd(8), nfsd(8): mountd answers mount requests only from reserved ports (weak_mountd_authentication
# off, no -n in mountd_flags) and nfsd only serves requests from reserved ports (nfs_reserved_port_only), so an
# ordinary user on a client cannot forge them; export lines that map a client's user to root go, and with
# NFS_EXPORTS only the README's folders stay exported. mountd re-reads /etc/exports on a HUP.
# With zfs_enable mountd also reads /etc/zfs/exports, which "zfs set sharenfs" writes: those shares are only reported.
ZFS_EXPORTS=/etc/zfs/exports
if grep -Eqs '^[[:space:]]*["\\]?/' /etc/exports "$ZFS_EXPORTS" || { [[ -f /etc/exports ]] && yes_value "$(rc_get_for nfsd nfs_server_enable)"; }; then
  if [[ ${NFS_FIX:-yes} == [Nn][Oo] ]]; then report "NFS settings left (NFS_FIX=no)"
  else
    [[ -f $ZFS_EXPORTS && ${NFS_MAPROOT_KEEP:-no} != [Yy][Ee][Ss] ]] && while IFS= read -r l; do
      report "$ZFS_EXPORTS maps a client's user to root: $l - by hand: zfs get sharenfs; zfs set sharenfs='<the same options without maproot/mapall=root>' DATASET"
    done < <(exports_root_lines "$ZFS_EXPORTS")
    if [[ ! -f /etc/exports ]]; then :
    elif [[ -n $(diff <(exports_stream /etc/exports) /etc/exports) ]]; then
      diff <(exports_stream /etc/exports) /etc/exports | grep '^>' | sed 's/^> /      /' | tee -a "$CP_LOG"
      if forensics_gate "edit /etc/exports"; then
        fix "/etc/exports: the export line(s) above (a client's user mapped to root, or a folder the README does not export)" \
          edit_file_with /etc/exports exports_stream /etc/exports && { service mountd reload >/dev/null 2>&1 || pkill -HUP -x mountd; }
      fi
    else ok "/etc/exports keeps no client root as root$( (( ${#NFS_EXPORTS[@]} )) && echo " and exports only ${NFS_EXPORTS[*]}")"; fi
    [[ -f /etc/exports ]] && awk '!/^[ \t]*#/ && /^[ \t]*\// && !/-network|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[A-Za-z][A-Za-z0-9-]*\.[A-Za-z]/' /etc/exports |
      while IFS= read -r l; do report "/etc/exports exports to every host (no -network or host list): $l"; done
    yes_value "$(rc_get_for mountd weak_mountd_authentication)" && fix "rc.conf: weak_mountd_authentication=NO (mount requests only from reserved ports)" rc_set_for mountd weak_mountd_authentication NO
    mf=$(rc_get mountd_flags); [[ " $mf " == *" -n "* ]] && fix "rc.conf: mountd_flags without -n (was '$mf')" rc_set mountd_flags "$(sed -E 's/(^| )-n( |$)/ /g; s/^ +| +$//g' <<<"$mf")"
    yes_value "$(rc_get_for nfsd nfs_reserved_port_only)" || fix "rc.conf: nfs_reserved_port_only=YES (nfsd serves only reserved ports)" rc_set_for nfsd nfs_reserved_port_only YES
    [[ $(sysctl -n vfs.nfsd.nfs_privport 2>/dev/null) == 0 ]] && fix "sysctl vfs.nfsd.nfs_privport=1 now (rc.conf applies it at boot)" sysctl vfs.nfsd.nfs_privport=1
  fi
fi

section "ftpd chroot list (/etc/ftpchroot)"
if [[ -f /etc/ftpchroot ]]; then
  if [[ -n $(diff <(ftpchroot_stream /etc/ftpchroot) /etc/ftpchroot) ]]; then
    fix "/etc/ftpchroot: drop the / folder after a name (it locks nobody in; the name alone means their home folders)" \
      edit_file_with /etc/ftpchroot ftpchroot_stream /etc/ftpchroot
  else ok "/etc/ftpchroot names no / folder"; fi
  m=$(file_mode /etc/ftpchroot); (( 8#$m & 8#022 )) && fix "chmod go-w /etc/ftpchroot (was $m)" chmod go-w /etc/ftpchroot
fi

section "Pure-FTPd settings (PUREFTPD_FIX)"
# pureftpd_conf_stream in lib/common.sh. PUREFTPD_ANONYMOUS="yes" when the README keeps anonymous FTP. The file goes
# to root and no more than 644; pure-ftpd is restarted only when it runs. As on Linux (lib/apps/files-sync.sh), FTP_MODE="anonymous-only"
# keeps anonymous FTP too, and anonymous users only read unless PUREFTPD_ANON_UPLOAD="yes".
PF_CONF=/usr/local/etc/pure-ftpd.conf; pf_anon=${PUREFTPD_ANONYMOUS:-no}; pf_anon=${pf_anon,,}; pf_up=${PUREFTPD_ANON_UPLOAD:-no}; pf_up=${pf_up,,}
[[ ${FTP_MODE:-} == [Aa][Nn][Oo][Nn][Yy][Mm][Oo][Uu][Ss]-[Oo][Nn][Ll][Yy] ]] && pf_anon=yes
if [[ ! -f $PF_CONF ]]; then ok "no $PF_CONF"
else
  [[ $pf_anon == yes ]] && grep -qiE '^[[:space:]]*NoAnonymous[[:space:]]+yes' "$PF_CONF" && report "Pure-FTPd: the config keeps anonymous FTP, but NoAnonymous in $PF_CONF forbids it - set it to no when the README wants anonymous FTP"
  pf_mode=$(file_mode "$PF_CONF"); pf_new=$(pureftpd_conf_stream "$PF_CONF" "$pf_anon" "$pf_up")
  if [[ $pf_new == "$(cat "$PF_CONF")" ]] && (( (8#${pf_mode:-644} & 8#133) == 0 )); then ok "Pure-FTPd: no anonymous, chroot, no FXP, MinUID 1000, safe umask, $PF_CONF ${pf_mode}"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$PF_CONF") <(grep -Ev '^[[:space:]]*(#|$)' <<<"$pf_new") | grep -E '^[<>]' | while IFS= read -r l; do report "Pure-FTPd: $l"; done
    pf_fix() {
      backup_file "$PF_CONF"; pureftpd_conf_stream "$PF_CONF" "$pf_anon" "$pf_up" >"$PF_CONF.cp-new" && put_back "$PF_CONF.cp-new" "$PF_CONF" || { rm -f "$PF_CONF.cp-new"; return 1; }
      chown root "$PF_CONF"; chmod go-w,a-x "$PF_CONF"
      service pure-ftpd status >/dev/null 2>&1 && service pure-ftpd restart >/dev/null 2>&1; return 0
    }
    if [[ ${PUREFTPD_FIX:-yes} == [Nn][Oo] ]]; then report "Pure-FTPd settings left (PUREFTPD_FIX=no)"
    else fix "Pure-FTPd: $PF_CONF hardened (no anonymous unless PUREFTPD_ANONYMOUS, chroot, no FXP, MinUID 1000, umask 133:022, mode no more than 644)" pf_fix; fi
  fi
fi

section "memcached settings (MEMCACHED_FIX)"
# As on Linux (memcached_args_fix in lib/common.sh): memcached_flags in rc.conf only on 127.0.0.1 unless
# MEMCACHED_REMOTE=yes, no UDP port, no -A shutdown command, not as root, no -vv, and the README's limits
# (MEMCACHED_MAX_MEMORY and the others). Restarted when it runs.
if [[ -x /usr/local/bin/memcached ]]; then
  mcf_cur=$(rc_get memcached_flags); mcf_new=$(memcached_args_fix "$mcf_cur" "${MEMCACHED_REMOTE:-no}")
  if [[ $(echo $mcf_cur) != "$mcf_new" ]]; then
    bsd_mc_fix() { rc_set memcached_flags "$mcf_new" || return 1; svc_running memcached && { service memcached restart >/dev/null 2>&1 || return 1; }; return 0; }
    if [[ ${MEMCACHED_FIX:-yes} == [Nn][Oo] ]]; then report "memcached_flags left (MEMCACHED_FIX=no): $mcf_cur"
    else fix "memcached_flags=\"$mcf_new\" (was \"$mcf_cur\": loopback only, no UDP, no shutdown command, not as root, the README's limits)" bsd_mc_fix; fi
  else ok "memcached_flags: loopback only, no UDP, no shutdown command, not as root, within the README's limits"; fi
fi

section "tinc VPN settings (TINC_FIX, TINC_NODES)"
# As on Linux (tinc_harden in lib/common.sh), for /usr/local/etc/tinc and each network folder in it. tincd is
# restarted when it runs, and the files put back if it does not come back.
# Whether it runs is asked before the edit: after a failed start it does not, and must still be started again.
tinc_restart_b() { (( tinc_on )) || return 0; service tincd restart >/dev/null 2>&1; sleep 2; service tincd status >/dev/null 2>&1; }
tinc_on=0; service tincd status >/dev/null 2>&1 && tinc_on=1
if [[ -d /usr/local/etc/tinc && ${TINC_FIX:-yes} != [Nn][Oo] ]]; then
  for td in /usr/local/etc/tinc /usr/local/etc/tinc/*/; do td=${td%/}; [[ -f $td/tinc.conf ]] && tinc_harden "$td" tinc_restart_b; done
fi

# tac_plus (net/tac_plus4): as on Linux (tacplus_harden in lib/common.sh) for /usr/local/etc/tac_plus.conf, and
# tac_plus_flags without debug output (-d writes passwords to its log).
tacplus_restart_b() { (( tac_on )) || return 0; service tac_plus restart >/dev/null 2>&1; sleep 2; service tac_plus status >/dev/null 2>&1; }
tac_on=0; service tac_plus status >/dev/null 2>&1 && tac_on=1
if [[ -f /usr/local/etc/tac_plus.conf && ${TACPLUS_FIX:-yes} != [Nn][Oo] ]]; then
  tacplus_harden /usr/local/etc/tac_plus.conf tacplus_restart_b
  tpf=$(rc_get tac_plus_flags)
  if [[ $tpf =~ (^|[[:space:]])-d[[:space:]]*[0-9]* ]]; then
    tpn=$(sed -E 's/(^|[[:space:]])-d[[:space:]]*[0-9]*//g; s/^[[:space:]]+|[[:space:]]+$//g' <<<"$tpf")
    tacplus_flags_fix() { rc_set tac_plus_flags "$tpn" && tacplus_restart_b; }
    fix "rc.conf: tac_plus_flags \"$tpf\" -> \"$tpn\" (no debug output, which logs passwords)" tacplus_flags_fix
  else ok "rc.conf: tac_plus_flags has no debug option"; fi
fi

section "Network services that are not in REQUIRED_SERVICES"
KNOWN=(ftpd vsftpd proftpd pure-ftpd tftpd rpcbind nfsd mountd statd lockd nfsuserd gssd ypserv ypbind yppasswdd
       ypxfrd ypupdated bootparamd rwho rtadvd rarpd snmpd bsnmpd apache24 nginx lighttpd samba_server mysql-server
       postgresql named dnsmasq dovecot postfix exim redis memcached mongod slapd rsyncd cupsd xrdp xrdp-sesman tor
       minidlna transmission qbittorrent znc inspircd ircd_hybrid squid hostapd ftp-proxy ppp sdpd hcsecd bthidd
       iscsictl ctld hastd jail bhyve vboxwebsrv x11vnc vncserver
       avahi-daemon tinyproxy privoxy haproxy varnishd ngircd webmin cockpit distccd syncthing deluged qbittorrent-nox
       isc-dhcpd kea lpd rfcomm_pppd_server bthost uftpd bftpd mosquitto influxd grafana couchdb3 rabbitmq elasticsearch
       nsd pdns_recursor dnscrypt-proxy conserver prosody mumble_server murmur bitlbee uhub musicpd motion netatalk saned
       aria2 i2pd 3proxy sniproxy)
seen=" "
for s in "${DISABLE_SERVICES[@]}" "${KNOWN[@]}"; do
  s=$(svc_key "$s")
  [[ $seen == *" $s "* ]] && continue; seen+="$s "
  svc_exists "$s" || continue
  en=no; svc_enabled "$s" && en=yes
  run=no; svc_running "$s" && run=yes
  [[ $en == yes || $run == yes ]] || continue
  if is_protected_service "$s" || is_base_keep "$s"; then
    in_list "$s" "${DISABLE_SERVICES[@]}" && err "$s is in DISABLE_SERVICES but is required or a base essential - left running"
    continue
  fi
  if nb=$(svc_needed_by "$s"); then
    if in_list "$s" "${DISABLE_SERVICES[@]}"; then err "$s is in DISABLE_SERVICES but the required $nb needs it - left running"; else info "$s is needed by the required $nb - left running"; fi
    continue
  fi
  if in_list "$s" "${DISABLE_SERVICES[@]}"; then
    fix "disable and stop $s (listed in DISABLE_SERVICES)" disable_svc "$s"
  elif [[ $run == yes && $s == @(pdns_recursor|dnscrypt-proxy) ]] && awk '$1 == "nameserver" { n++; if ($2 != "127.0.0.1" && $2 != "::1") o = 1 } END { exit !(n && !o) }' /etc/resolv.conf 2>/dev/null; then
    end_warn "$s is left on: this machine looks up its own names through it (/etc/resolv.conf). Give resolv.conf another name server first, then put $s in DISABLE_SERVICES"
  elif nb=$(svc_maybe_required "$s"); then
    end_warn "$s is left on: REQUIRED_SERVICES has '$nb', which is no rc.d script here and may mean $s. Write $s there, or put it in DISABLE_SERVICES"
  elif ! is_apply; then
    report "$s is enabled=$en running=$run and not required. If the README does not need it, add it to DISABLE_SERVICES (or answer yes in --apply)"
  elif confirm "Disable and stop $s? (README does not list it as required)"; then
    fix "disable and stop $s" disable_svc "$s"
  fi
done

# CUPS printer sharing (Browsing in cupsd.conf). READMEs go both ways: one needs printers shared with another PC,
# another says CUPS must not advertise printers. Option CUPS_BROWSING: "no" or "yes" from the README; "" leaves it.
section "CUPS printer sharing"
CUPSD=/usr/local/etc/cups/cupsd.conf
cups_browsing_set() { # yes|no
  local v t; v=$([[ $1 == yes ]] && echo Yes || echo No)
  t=$(mktemp) || return 1; backup_file "$CUPSD"
  cups_browsing_stream "$CUPSD" "$v" >"$t" && put_back "$t" "$CUPSD" || { rm -f "$t"; false; }
  [[ $1 == no ]] && command -v cupsctl >/dev/null && cupsctl --no-share-printers >/dev/null 2>&1
  service cupsd status >/dev/null 2>&1 && service cupsd restart >/dev/null 2>&1
  return 0
}
if [[ -f $CUPSD ]]; then
  cur=$(awk 'tolower($1)=="browsing"{v=$2} END{print v}' "$CUPSD")
  case ${CUPS_BROWSING:-} in
    [Nn][Oo]|[Yy][Ee][Ss])
      want=$(tr '[:upper:]' '[:lower:]' <<<"$CUPS_BROWSING"); c=$(tr '[:upper:]' '[:lower:]' <<<"$cur")
      if [[ $c == "$want" || ( $want == yes && $c == on ) || ( $want == no && $c == off ) ]]; then ok "CUPS Browsing is $cur (README: $want)"
      elif ! is_apply; then would "set Browsing $want in $CUPSD (was ${cur:-unset})"
      else fix "set Browsing $want in $CUPSD (was ${cur:-unset})" cups_browsing_set "$want"; fi ;;
    *) info "CUPS Browsing is ${cur:-unset}; set CUPS_BROWSING to \"no\" or \"yes\" if the README says whether printers are shared" ;;
  esac
fi

section "CUPS settings (CUPS_HARDEN, CUPS_WEB_INTERFACE)"
# The same rules as on Linux (cups_want in lib/common.sh): ServerTokens ProductOnly, LogLevel warn or more,
# DefaultEncryption not Never, AccessLogLevel not none, and in cups-files.conf FileDevice No, Sandboxing strict, LogFilePerm
# and ConfigFilePerm closed to others, SystemGroup only wheel (a group holding one of the README's administrators stays).
# cupsd -t must take the new files; cupsd is restarted when it ran and must come back, or every file is put back.
CUPSF=/usr/local/etc/cups/cups-files.conf
if [[ ${CUPS_HARDEN,,} != no && -f $CUPSD ]]; then
  CUPS_SYSGROUP_DEFAULT=wheel; cups_todo=()
  for kv in "$CUPSD ServerTokens" "$CUPSD LogLevel" "$CUPSD DefaultEncryption" "$CUPSD AccessLogLevel" \
            "$CUPSF FileDevice" "$CUPSF SystemGroup" "$CUPSF Sandboxing" "$CUPSF LogFilePerm" "$CUPSF ConfigFilePerm"; do
    f=${kv% *}; k=${kv##* }; [[ -f $f ]] || continue
    cur=$(cups_kv_get "$f" "$k"); want=$(cups_want "$k" "$cur")
    [[ $k == SystemGroup ]] && for g in $cur; do a=$(cups_group_admins "$g" | paste -sd' ' -)
      [[ -n $a && ! $g =~ ^(lpadmin|root|sys|wheel)$ ]] && report "CUPS SystemGroup keeps $g: it holds the README's administrator(s) $a"; done
    if [[ -z $want ]]; then ok "CUPS $k is ${cur:-unset (default)} in $f"
    else report "CUPS: $k ${cur:-unset} -> $want in $f"; cups_todo+=("$f|$k|$want"); fi
  done
  case ${CUPS_WEB_INTERFACE,,} in
    no|yes) want=$([[ ${CUPS_WEB_INTERFACE,,} == no ]] && echo No || echo Yes); cur=$(cups_kv_get "$CUPSD" WebInterface)
            [[ ${cur,,} == "${want,,}" ]] || cups_todo+=("$CUPSD|WebInterface|$want") ;;
  esac
  [[ -n $(diff <(cups_alias_stream "$CUPSD" "${CUPS_SERVER_ALIAS:-}") "$CUPSD") ]] && cups_todo+=("$CUPSD|ServerAlias|")
  cups_bsd_apply() {
    local b t f k v; b=$(mktemp -d) || return 1
    files_save "$b" "$CUPSD" "$CUPSF" || { rm -rf "$b"; echo "no copy of the CUPS files could be made - nothing changed"; return 1; }
    for t in "${cups_todo[@]}"; do IFS='|' read -r f k v <<<"$t"
      if [[ $k == ServerAlias ]]; then edit_file_with "$f" cups_alias_stream "$f" "${CUPS_SERVER_ALIAS:-}"
      else edit_file_with "$f" cups_kv_stream "$f" "$k" "$v"; fi || { files_back "$b" "$CUPSD" "$CUPSF"; rm -rf "$b"; return 1; }
    done
    if command -v cupsd >/dev/null && ! cupsd -t >/dev/null 2>&1; then
      files_back "$b" "$CUPSD" "$CUPSF"; rm -rf "$b"; echo "cupsd -t refuses the new settings - the CUPS files were put back"; return 1; fi
    if svc_running cupsd; then
      service cupsd restart >/dev/null 2>&1; sleep 2
      if ! svc_running cupsd; then files_back "$b" "$CUPSD" "$CUPSF"; service cupsd start >/dev/null 2>&1
        rm -rf "$b"; echo "cupsd did not come back with the new settings - the old files were put back"; return 1; fi
    fi
    rm -rf "$b"; return 0
  }
  if (( ${#cups_todo[@]} )); then
    if ! is_apply; then would "CUPS settings: ${cups_todo[*]}"
    else fix "CUPS: ${#cups_todo[@]} setting(s) in cupsd.conf and cups-files.conf (cupsd -t checked; restarted when it ran)" cups_bsd_apply; fi
  fi
fi

section "Every enabled rc.d service (read this list)"
service -e 2>/dev/null | while read -r p; do
  n=$(basename "$p")
  is_base_keep "$n" && continue
  case $p in /etc/rc.d/*) ;; *) is_protected_service "$n" || is_pkg_file "$p" || report "enabled rc.d script from no package: $p" ;; esac
  info "enabled: $p"
done
while IFS= read -r f; do   # rc.subr also reads the files of a folder rc.conf.d/<service>/
  report "$f sets rc variables outside rc.conf: $(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' ')"
done < <(find -L /etc/rc.conf.d /usr/local/etc/rc.conf.d -type f 2>/dev/null | sort)

section "Everything listening on the network (sockstat -46l)"
sockstat -46l 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
info "for each line ask: does the README need this? nc/socat/shell listeners are handled by 100-persistence.sh"
cp_done
