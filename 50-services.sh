#!/usr/bin/env bash
# 50-services.sh - required services stay up, requested software gets installed, unneeded services are offered for disabling.
# Catalog: "Services & daemons". Which services are unneeded is a README decision: nothing is disabled
# unless it is in DISABLE_SERVICES or you answer yes for it.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "SERVICES" "$@"

# Lists an older config.conf does not have must not stop a section (set -u).
SPAMD_ALLOWED_IPS=("${SPAMD_ALLOWED_IPS[@]}"); NBD_READONLY_EXPORTS=("${NBD_READONLY_EXPORTS[@]}")

# ---------- editing a server's settings with a way back ----------
# conf_begin "UNIT..." FILE...: before the edit, a copy of each file's text, owner and mode (read through symlinks),
# and which of the units run now. conf_back [MESSAGE]: all of it put back; returns 1. conf_end SECONDS: the units that
# ran are restarted; when one does not come back, or the CHECK command fails, the files are put back and it is started again. A unit that was
# stopped (by the admin, or in DISABLE_SERVICES) keeps the new file and stays stopped. conf_keep PATH...: other files
# or folders whose owner or mode the edit changes; conf_back puts those back too.
CF_DIR=""; CF_FILES=(); CF_RAN=(); CF_OWN=()
conf_begin() {
  local u; CF_RAN=(); CF_OWN=(); CF_FILES=("${@:2}"); CF_DIR=$(mktemp -d) || return 1
  for u in $1; do systemctl is-active --quiet "$u" 2>/dev/null && CF_RAN+=("$u"); done
  files_save "$CF_DIR" "${CF_FILES[@]}" || { rm -rf "$CF_DIR"; echo "no copy of the old settings could be made - nothing changed"; return 1; }
}
conf_keep() { local p; for p; do [[ " ${CF_OWN[*]} " == *" $p "* ]] || CF_OWN+=("$(stat -Lc '%u:%g %a' "$p") $p"); done; }   # the first state counts
conf_back() {
  local f c; files_back "$CF_DIR" "${CF_FILES[@]}"
  for f in "${CF_FILES[@]}"; do c=$CF_DIR/$(tr / _ <<<"$f"); [[ -f $c && -e $f ]] && { chown --reference="$c" "$f"; chmod --reference="$c" "$f"; }; done
  local o m p; for f in "${CF_OWN[@]}"; do read -r o m p <<<"$f"; chown "$o" "$p"; chmod "$m" "$p"; done
  rm -rf "$CF_DIR"; [[ -n ${1:-} ]] && echo "$1"; return 1
}
conf_end() { # SECONDS [CHECK...]
  local u down="" units=0; [[ " ${CF_FILES[*]}" == *" /etc/systemd/"* ]] && units=1
  if (( ${#CF_RAN[@]} )); then
    (( units )) && systemctl daemon-reload 2>/dev/null
    systemctl restart "${CF_RAN[@]}" 2>/dev/null; sleep "$1"; shift
    for u in "${CF_RAN[@]}"; do systemctl is-active --quiet "$u" || down+=" $u"; done
    [[ -z $down && -n ${1:-} ]] && ! "$@" && down=" ${CF_RAN[*]} (it runs, but does not answer as before)"
    if [[ -n $down ]]; then
      conf_back; (( units )) && systemctl daemon-reload 2>/dev/null
      systemctl reset-failed "${CF_RAN[@]}" 2>/dev/null   # after a few failed starts in a row systemd refuses the next one
      systemctl restart "${CF_RAN[@]}" 2>/dev/null
      echo "did not start with the new settings:$down - old settings put back"; return 1
    fi
  fi
  rm -rf "$CF_DIR"
}

# give_read ACCOUNT PATH: ACCOUNT may read PATH and get to it, through its group (or an ACL when another group has the
# file); nothing is taken from anyone. 1 when it still cannot.
give_read() {
  local u=$1 p=$2 d g x; command -v runuser >/dev/null || return 0
  runuser -u "$u" -- test -r "$p" && return 0
  g=$(id -gn "$u") || return 1; x=$(readlink -f "$p") || return 1
  local -a up=("$x"); d=$(dirname "$x"); while [[ $d != / ]]; do up=("$d" "${up[@]}"); d=$(dirname "$d"); done
  for d in "${up[@]}"; do
    if [[ -d $d ]]; then runuser -u "$u" -- test -x "$d" && continue; else runuser -u "$u" -- test -r "$d" && continue; fi
    case $d in /etc|/usr|/var|/var/lib|/srv|/home|/root|/opt|/tmp) return 1 ;; esac   # a system folder is never opened up
    conf_keep "$d"
    if [[ $(stat -c %G "$d") == root || $(stat -c %G "$d") == "$g" ]]; then chgrp "$g" "$d"; chmod g+rX "$d"
    else command -v setfacl >/dev/null && setfacl -m "u:$u:rX" "$d"; fi
  done
  runuser -u "$u" -- test -r "$p"
}

# ---------- required services ----------
# Which unit a name means, and whether the README needs it.
UNIT_DIRS=(/etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system)
unit_real() { # NAME -> the unit's own name when NAME is an alias (nfs-kernel-server, redis, bind9), else NAME
  local n=${1%.service} id d t
  id=$(systemctl show -p Id --value "$n.service" 2>/dev/null); id=${id%.service}
  if [[ -z $id || $id == "$n" ]]; then
    id=$n
    for d in "${UNIT_DIRS[@]}"; do
      [[ -e $d/$n.service || -L $d/$n.service ]] || continue
      t=$(readlink -f "$d/$n.service"); [[ $t == */systemd/system/*.service ]] && { t=${t##*/}; id=${t%.service}; }
      break
    done
  fi
  echo "$id"
}
is_unit_name() { [[ $1 =~ \.(service|socket|timer|path|target|mount)$ ]]; }   # not every dot is a suffix: php8.1-fpm
unit_pkg() { # NAME -> the package that installed its unit file (an instance NAME@X: of NAME@.service), or nothing
  local n=$1 d; is_unit_name "$n" || n+=.service
  for d in /usr/lib/systemd/system /lib/systemd/system; do [[ -f $d/$n ]] && { pkg_owner "$d/$n"; return; }; done
  [[ $n == *@?*.* ]] && unit_pkg "${n%%@*}@.${n##*.}"
}
unit_wanted_by() { # NAME -> why it is kept without being in REQUIRED_SERVICES itself, or nothing
  local n=$1 e r pk q next lvl
  for r in $REQ_UNITS; do
    case $r:$n in nfs-server:rpcbind|smbd:nmbd|smbd:winbind|samba-ad-dc:*mbd|nmbd:smbd|*inetd:*inetd) echo "it belongs to the required service $r"; return ;; esac
  done
  pk=$(unit_pkg "$n")
  if [[ -n $pk ]] && is_protected_pkg "$pk"; then echo "the README asks for its package $pk"; return; fi
  for e in "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do
    [[ $(svc_key "$e") == "$(svc_key "$n")" ]] && { echo "the README asks for the package $e"; return; }
    [[ -n $pk ]] || continue
    # A package like postgresql or mariadb-server only pulls in the one that has the unit.
    q=$e
    for lvl in 1 2 3; do
      # shellcheck disable=SC2086
      next=$(dpkg-query -W -f='${Depends}\n' $q 2>/dev/null | tr ',|' '\n\n' | awk -v s="${pk%%-*}" '{ sub(/:.*/, "", $1) } index($1, s) == 1 || $1 ~ /^(mysql|mariadb)-server/ { print $1 }' | sort -u)
      [[ -n $next ]] || break
      grep -qx -- "$pk" <<<"$next" && { echo "the README asks for the package $e"; return; }
      q=$next
    done
  done
}
section "Required services (config: ${REQUIRED_SERVICES[*]:-none listed})"
(( ${#REQUIRED_SERVICES[@]} )) || report "REQUIRED_SERVICES is empty - if the README lists critical services, add them before applying"
svc_wanted() { local n; for n; do is_protected_service "$n" || is_protected_pkg "$n" || [[ " $REQ_UNITS" == *" $n "* ]] && return 0; done; return 1; }
REQ_UNITS=""
for s in "${REQUIRED_SERVICES[@]}"; do
  u=$(resolve_unit "$s"); [[ $u == *.socket || $u == *.timer ]] && REQ_UNITS+="${u%.*} "
  if [[ -z $u ]]; then report "required service '$s' has no systemd unit - install its package (INSTALL_PACKAGES) or check the name"; continue; fi
  [[ $u == *.socket || $u == *.timer ]] || u=$(unit_real "$u")
  REQ_UNITS+="$u "
  act=$(systemctl is-active "$u" 2>/dev/null); en=$(systemctl is-enabled "$u" 2>/dev/null)
  if [[ $u == ssh ]] && systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    if req_ssh_ok; then
      ok "ssh is socket-activated (ssh.socket enabled) - this is the Ubuntu 24.04 default"
    else fix "start required ssh (ssh.socket is enabled, but nothing answers: ssh.service $act/$en)" req_ssh_on; fi
    continue
  fi
  if [[ $act == active && ( $en == enabled || $en == alias || $en == static ) ]]; then
    if [[ $u == tor ]] && req_tor_down; then fix "start tor@default (tor is active, but the Tor program is not running)" svc_start tor@default
    else ok "$u is active and enabled"; fi
  else
    [[ $act == active ]] || unit_journal "$u" "it was $act before this step"
    fix "enable and start required service $u (was: $act/$en)" svc_up "$u"
    is_apply && ! systemctl is-active --quiet "$u" 2>/dev/null && unit_journal "$u" "still not running after the start"
  fi
  [[ $u == postgresql ]] && req_pg
done

# ---------- software the README asks for ----------
section "Packages to install (config: ${INSTALL_PACKAGES[*]:-none})"
APT_UPDATED=0
need_install=0
for p in "${INSTALL_PACKAGES[@]}"; do pkg_installed "$p" || need_install=1; done
(( need_install )) && fix_os_sources   # a package cannot be installed while the sources are switched off
for p in "${INSTALL_PACKAGES[@]}"; do
  if pkg_installed "$p"; then ok "$p is installed"; continue; fi
  if is_apply && (( ! APT_UPDATED )); then apt-get update >>"$CP_LOG" 2>&1 || report "apt-get update had errors (see log) - sources may need repair"; APT_UPDATED=1; fi
  if is_apply && ! apt_safe install "$p"; then continue; fi
  fix "install $p" env DEBIAN_FRONTEND=noninteractive apt-get install -y "$p"
done

# ---------- services that are usually unneeded ----------
section "Network services that are not in REQUIRED_SERVICES"
KNOWN=(nginx apache2 lighttpd tomcat9 vsftpd proftpd pure-ftpd tftpd-hpa atftpd squid smbd nmbd snmpd rpcbind
       nfs-server nfs-kernel-server named bind9 dnsmasq dovecot postfix exim4 sendmail mysql mariadb postgresql
       redis-server mongod memcached slapd inetd xinetd openbsd-inetd telnet nis ypbind rsync x11vnc xrdp
       tightvncserver vncserver tor minidlna transmission-daemon ircd-hybrid inspircd znc pptpd ssh)
KNOWN+=(avahi-daemon autofs isc-dhcp-server kea-dhcp4-server ngircd tinyproxy privoxy haproxy varnish cockpit webmin rwhod distcc
        uftpd bftpd deluged qbittorrent-nox syncthing teamviewerd anydesk rustdesk radvd ser2net danted ntopng rsh rlogin talk finger)
KNOWN+=(uhub aria2 i2pd 3proxy sniproxy mumble-server prosody radicale snapserver motion netdata bitlbee nbd-server mpd netatalk nsd
        icecast2 inetutils-inetd saned.socket asterisk minetest-server openarena-server rinetd)
# Other services often stand on these (a web app, the mail server, name look-ups, monitoring): reported, never asked.
REPORT_ONLY=(uwsgi gitea rabbitmq-server freeradius unbound spamd munin-node nagios-nrpe-server bacula-fd winbind samba-ad-dc docker openvpn
             influxdb pdns-recursor apt-cacher-ng mosquitto)
disable_unit() {
  systemctl disable --now "$1" || return 1
  if unit_exists "$1.socket"; then
    systemctl disable --now "$1.socket"
    # Stopping the service while its socket was still listening started it again (avahi-daemon): stop it once more.
    systemctl stop "$1" 2>/dev/null
  fi
  # A unit that a socket or D-Bus can start on demand comes back after "disable --now" (avahi-daemon ran again minutes
  # later on a practice image): masked, so nothing can start it. Also masked when it is still running now.
  if unit_exists "$1.socket" || [[ -n $(systemctl show -p BusName --value "$1" 2>/dev/null) ]] || systemctl is-active --quiet "$1"; then
    systemctl mask --now "$1"
    unit_exists "$1.socket" && systemctl mask --now "$1.socket"
  fi
  return 0
}
disable_plain() { systemctl disable --now "$1"; ! systemctl is-active --quiet "$1"; }   # a socket or timer named by itself
# DISABLE_SERVICES may name a unit by an alias (bind9), with .service, or be a socket or timer: the real names are added.
for s in "${DISABLE_SERVICES[@]}"; do
  case $s in
    *.socket|*.timer|*.path|*.target|*.mount) unit_exists "$s" || report "DISABLE_SERVICES: there is no unit $s - check the name"; continue ;;
  esac
  u=$(resolve_unit "$s")
  if [[ -n $u ]]; then DISABLE_SERVICES+=("$(unit_real "$u")"); [[ ${s%.service} == samba ]] && DISABLE_SERVICES+=(nmbd)
  elif unit_exists "${s%.service}.socket"; then DISABLE_SERVICES+=("${s%.service}.socket")
  else report "DISABLE_SERVICES: there is no unit $s - not installed, or check the name"; fi
done
pkg_cache_load   # unit_wanted_by asks for the package of each unit
seen=" "
for s in "${DISABLE_SERVICES[@]}" "${KNOWN[@]}" "${REPORT_ONLY[@]}"; do
  s=${s%.service}
  [[ $seen == *" $s "* ]] && continue; seen+="$s "
  base=$s; off=disable_unit
  if is_unit_name "$s"; then
    unit_exists "$s" || continue
    base=${s%.*}; off=disable_plain
  else
    unit_exists "$s.service" || continue
    u=$(unit_real "$s"); if [[ $u != "$s" ]]; then [[ $seen == *" $u "* ]] && continue; s=$u; base=$u; seen+="$s "; fi
  fi
  act=$(systemctl is-active "$s" 2>/dev/null); en=$(systemctl is-enabled "$s" 2>/dev/null)
  sock=""; ! is_unit_name "$s" && unit_exists "$s.socket" && sock=$(systemctl is-active "$s.socket" 2>/dev/null)
  [[ $act == active || $en == enabled || $sock == active ]] || continue
  if is_protected_service "$base" || [[ " $REQ_UNITS" == *" $base "* ]]; then
    in_list "$s" "${DISABLE_SERVICES[@]}" && err "$s is in both REQUIRED_SERVICES and DISABLE_SERVICES - left running"
    continue
  fi
  if in_list "$s" "${DISABLE_SERVICES[@]}"; then
    fix "disable and stop $s (listed in DISABLE_SERVICES)" "$off" "$s"; continue
  fi
  why=$(unit_wanted_by "$base")
  if [[ -n $why ]]; then info "$s is $act/$en and stays: $why (to turn it off, name it in DISABLE_SERVICES)"
  elif in_list "$s" "${REPORT_ONLY[@]}"; then report "$s is $act/$en and not required. If nothing the README needs uses it, add it to DISABLE_SERVICES"
  elif ! is_apply; then
    report "$s is $act/$en and not required. If the README does not need it, add it to DISABLE_SERVICES (or answer yes in --apply)"
  elif confirm "Disable and stop $s? (README does not list it as required)"; then
    fix "disable and stop $s" "$off" "$s"
  fi
done

# rsyslog actions that feed messages to a program (rsyslog_programs in lib/common.sh: "^/path", omprog in any layout). A
# program no package installed is taken out (FreeBSD practice images planted the syslog.conf equivalent). rsyslogd -N1
# checks the result; the files are put back if it fails. Option SYSLOG_PIPE_FIX.
section "rsyslog actions that run a program"
rs_bad=(); rs_cmds=""
for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
  [[ -f $f ]] || continue
  bad=0
  while IFS=$'\t' read -r n l; do
    prog=$(cmd_program "$l")
    if [[ $prog != /* ]]; then report "$f:$n feeds log messages to: $l - look at it"; continue; fi
    if is_pkg_file "$prog" || is_protected_path "$l"; then info "$f:$n runs $prog for log messages (packaged or protected)"; continue; fi
    bad=1; rs_cmds+="$l"$'\n'; report "$f:$n feeds log messages to $prog, which no package installed"
  done < <(rsyslog_programs "$f")
  (( bad )) && rs_bad+=("$f")
done
if (( ${#rs_bad[@]} )); then
  rs_fix() {
    local f; conf_begin rsyslog "${rs_bad[@]}" || return 1
    for f in "${rs_bad[@]}"; do edit_file_with "$f" rsyslog_programs_off "$f" "$rs_cmds" || { conf_back; return 1; }; done
    if command -v rsyslogd >/dev/null && ! rsyslogd -N1 >/dev/null 2>&1; then conf_back "rsyslogd -N1 failed after the edit - files restored"; return 1; fi
    conf_end 1
  }
  if [[ ${SYSLOG_PIPE_FIX:-yes} == [Nn][Oo] ]]; then report "rsyslog program action(s) in ${rs_bad[*]} left (SYSLOG_PIPE_FIX=no)"
  else fix "take out the rsyslog action(s) that feed logs to unknown programs in ${rs_bad[*]} (rsyslogd -N1 checked)" rs_fix; fi
else ok "no rsyslog action feeds messages to a program outside the packages"; fi

# Logging: a switched-off log hides what an attacker does. Option LOG_FIX; AUDITD_INSTALL for the audit daemon.
section "Logging and auditing (LOG_FIX, AUDITD_INSTALL)"
svc_off_state() { local s; s=$(systemctl is-enabled "$1" 2>/dev/null | head -1); case $s in disabled|masked|masked-runtime) echo "$s" ;; esac; }
svc_on() { systemctl unmask "$1"; systemctl enable --now "$1"; }
svc_wanted_on() { # unit why
  in_list "$1" "${DISABLE_SERVICES[@]}" && return 0
  local s; s=$(svc_off_state "$1")
  if [[ -z $s ]]; then
    systemctl is-active --quiet "$1" && ok "$1 is running" || info "$1 is not running (enabled: $(systemctl is-enabled "$1" 2>/dev/null | head -1))"
  elif [[ ${LOG_FIX,,} == no ]]; then report "$1 is $s: $2 (LOG_FIX=no)"
  else fix "enable and start $1 (was $s: $2)" svc_on "$1"; fi
}
if pkg_installed rsyslog; then svc_wanted_on rsyslog "nothing is written to /var/log/syslog and auth.log"
elif [[ $OS_ID != debian ]]; then report "rsyslog is not installed - Ubuntu and Mint ship it for /var/log/syslog and auth.log (apt install rsyslog)"; fi
# Log-ins (auth, authpriv) must reach a file: the stock line put back when it is commented out, and rules that throw
# them away before it (stop, ~, /dev/null for sshd, sudo and the like) commented out.
if [[ -f /etc/rsyslog.conf ]] && command -v rsyslogd >/dev/null; then
  rl_drop=(); rl_ok=0
  while IFS=$'\t' read -r k f n; do if [[ $k == WRITTEN ]]; then rl_ok=1; else rl_drop+=("$f:$n"); report "$f:$n throws log-in messages away: $(sed -n "${n}p" "$f")"; fi; done < <(rsyslog_lines /etc/rsyslog.conf | rsyslog_logins)
  if (( rl_ok && ${#rl_drop[@]} == 0 )); then ok "rsyslog writes log-ins (auth, authpriv)"
  elif [[ ${LOG_FIX,,} == no ]]; then report "rsyslog does not write every log-in to a file (LOG_FIX=no)"
  else
    rl_stock=""; for f in /etc/rsyslog.d/*.conf /etc/rsyslog.conf; do [[ -f $f ]] && grep -Eq '^#+[[:space:]]*auth,authpriv\.\*[[:space:]]+-?/var/log/[A-Za-z0-9._-]+[[:space:]]*$' "$f" && { rl_stock=$f; break; }; done
    rl_new=/etc/rsyslog.d/50-cp-logins.conf; rsyslog_lines /etc/rsyslog.conf | awk -F'\t' '{ print $1 }' | grep -q '^/etc/rsyslog.d/' || grep -Eiq '^[[:space:]]*(\$IncludeConfig|include\().*/etc/rsyslog\.d/' /etc/rsyslog.conf || rl_new=/etc/rsyslog.conf
    rl_fix() {
      local e f made=0; local -a fs=(); for e in "${rl_drop[@]}"; do fs+=("${e%:*}"); done; (( rl_ok )) || fs+=("${rl_stock:-$rl_new}")
      [[ ! -e $rl_new && -z $rl_stock ]] && (( ! rl_ok )) && made=1
      conf_begin rsyslog "${fs[@]}" || return 1
      for e in "${rl_drop[@]}"; do f=${e%:*}; edit_file_with "$f" lines_comment_stream "$f" "${e##*:}" || { conf_back; return 1; }; done
      if (( rl_ok )); then :
      elif [[ -n $rl_stock ]]; then edit_file_with "$rl_stock" sed -E 's/^#+[[:space:]]*(auth,authpriv\.\*[[:space:]]+-?\/var\/log\/[A-Za-z0-9._-]+[[:space:]]*)$/\1/' "$rl_stock" || { conf_back; return 1; }
      else backup_file "$rl_new"; [[ -f $rl_new ]] && nl_end "$rl_new"; echo 'auth,authpriv.*  /var/log/auth.log' >>"$rl_new"; chmod 644 "$rl_new"; fi
      if ! rsyslogd -N1 >/dev/null 2>&1; then (( made )) && rm -f "$rl_new"; conf_back "rsyslogd -N1 failed after the edit - files restored"; return 1; fi
      conf_end 1 || { (( made )) && rm -f "$rl_new"; return 1; }
      rsyslog_lines /etc/rsyslog.conf | rsyslog_logins | grep -qx WRITTEN
    }
    forensics_gate "edit rsyslog's rules" && fix "rsyslog writes log-ins to a file again${rl_drop[*]:+; rules that threw them away off: ${rl_drop[*]}} (rsyslogd -N1 checked)" rl_fix
  fi
fi
# auditd records who changed accounts, sudo rules, log-in settings and start-up files (CIS, DISA STIG).
if in_list auditd "${DISABLE_SERVICES[@]}"; then info "auditd left alone (DISABLE_SERVICES)"
else
  if ! pkg_installed auditd; then
    if [[ ${AUDITD_INSTALL,,} == no ]]; then report "auditd is not installed (AUDITD_INSTALL=no)"
    elif ! is_apply; then would "install auditd (records changes to accounts, sudo rules and log-in settings)"
    else
      (( APT_UPDATED )) || { fix_os_sources; apt-get update >>"$CP_LOG" 2>&1; APT_UPDATED=1; }
      apt_safe install auditd && fix "install auditd (records changes to accounts, sudo rules and log-in settings)" apt-get install -y auditd
    fi
  fi
  if pkg_installed auditd; then
    svc_wanted_on auditd "nothing is audited"
    # Lines that switch auditing off, in any rules file ("-e 0"; "-a never,task" skips every process).
    aud_off='^[[:space:]]*(-e[[:space:]]+0|-a[[:space:]]+(never,task|task,never))[[:space:]]*$'
    aud_files=(); for f in /etc/audit/audit.rules /etc/audit/rules.d/*.rules; do [[ -f $f ]] && grep -Eq "$aud_off" "$f" && aud_files+=("$f"); done
    AR=/etc/audit/rules.d/60-cp.rules
    audit_rules() {
      echo '# cp-linux-hardening: changes to accounts, sudo rules, log-in settings, start-up files, the clock and the kernel.'
      local e p; for e in identity:/etc/passwd identity:/etc/shadow identity:/etc/group identity:/etc/gshadow identity:/etc/security/opasswd \
        scope:/etc/sudoers scope:/etc/sudoers.d login:/etc/ssh/sshd_config login:/etc/pam.d login:/etc/login.defs login:/etc/security \
        startup:/etc/crontab startup:/etc/cron.d startup:/var/spool/cron startup:/etc/systemd/system startup:/etc/ld.so.preload \
        session:/var/run/utmp session:/var/log/wtmp session:/var/log/btmp network:/etc/hosts network:/etc/network apt:/etc/apt; do
        p=${e#*:}; [[ -e $p || $p == /etc/ld.so.preload || $p == /etc/security/opasswd ]] && echo "-w $p -p wa -k ${e%%:*}"
      done
      echo '-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time'
      echo '-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules'
      for p in /usr/bin/sudo /usr/bin/su /usr/bin/passwd /usr/bin/pkexec; do [[ -x $p ]] && echo "-a always,exit -F path=$p -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged"; done
    }
    audit_rules_write() {
      local f; for f in "${aud_files[@]}"; do backup_file "$f"; sed -E -i "s/($aud_off)/# disabled by cp scripts: \\1/" "$f"; done
      audit_rules >"$AR" && chmod 640 "$AR"
      augenrules --load || systemctl restart auditd || echo "the rules load at the next start"
      return 0
    }
    # auditd.conf (auditd_conf_stream in lib/common.sh) and plugins.d: an active plugin whose program is from no package
    # gets every record (active = no). auditd reads both again on SIGHUP (its unit refuses a manual stop), but
    # local_events only when it starts: then it gets SIGTERM and is started again.
    AC2=/etc/audit/auditd.conf; aud_plug=()
    for f in /etc/audit/plugins.d/*.conf; do
      [[ -f $f ]] || continue
      grep -Eiq '^[[:space:]]*active[[:space:]]*=[[:space:]]*yes' "$f" || continue
      p=$(awk -F= 'tolower($1) ~ /^[ \t]*path[ \t]*$/ { v = $2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v; exit }' "$f" </dev/null)
      [[ $p == /* ]] && ! is_protected_path "$p" && ! is_protected_path "$f" || continue
      if [[ ! -e $p ]] || ! is_pkg_file "$p"; then aud_plug+=("$f"); report "audit plugin $f hands every record to $p (from no package)"; fi
    done
    if [[ ${AUDITD_CONF_FIX,,} != no && -f $AC2 ]] && { ! cmp -s <(auditd_conf_stream "$AC2") "$AC2" || (( ${#aud_plug[@]} )); }; then
      diff <(auditd_conf_stream "$AC2") "$AC2" | grep '^>' | while IFS= read -r l; do report "auditd: $AC2: ${l#> }"; done
      auditd_conf_fix() {
        local f again=0; grep -Eiq '^[[:space:]]*local_events[[:space:]]*=[[:space:]]*no' "$AC2" && pgrep -x auditd >/dev/null && again=1
        edit_file_with "$AC2" auditd_conf_stream "$AC2" || return 1
        for f in "${aud_plug[@]}"; do backup_file "$f"; sed -E -i 's/^([[:space:]]*active[[:space:]]*=[[:space:]]*)[Yy][Ee][Ss]/\1no/' "$f"; done
        if (( again )); then
          pkill -TERM -x auditd; sleep 2; systemctl start auditd; sleep 1
          pgrep -x auditd >/dev/null || { echo "auditd does not run again with the new settings"; return 1; }
        else auditctl --signal reload 2>/dev/null || pkill -HUP -x auditd 2>/dev/null || true; fi
        return 0
      }
      if forensics_gate "edit auditd's settings"; then fix "auditd.conf keeps every record${aud_plug[*]:+; plugins from no package off: ${aud_plug[*]}} (reloaded)" auditd_conf_fix; fi
    elif [[ -f $AC2 ]]; then ok "auditd.conf keeps every record; no audit plugin from no package"; fi
    if [[ -f $AR ]] && (( ${#aud_files[@]} == 0 )); then ok "audit rules are in $AR"
    elif [[ ${LOG_FIX,,} == no ]]; then report "no audit rules for accounts, sudo and log-in settings${aud_files[*]:+; auditing switched off in ${aud_files[*]}} (LOG_FIX=no)"
    else fix "audit rules for accounts, sudo, log-in settings, start-up files in $AR${aud_files[*]:+; auditing was switched off in ${aud_files[*]}}" audit_rules_write; fi
  fi
fi

section "Services that protect the system (LOG_FIX)"
pkg_installed apparmor && svc_wanted_on apparmor "no program is confined"
ts=""; for u in chrony chronyd ntp ntpsec openntpd systemd-timesyncd; do systemctl is-active --quiet "$u" 2>/dev/null && ts=$u; done
if [[ -n $ts ]]; then ok "$ts keeps the clock right"
else
  tu=""; for u in chrony ntpsec ntp systemd-timesyncd; do unit_exists "$u.service" && [[ -n $(svc_off_state "$u") ]] && { tu=$u; break; }; done
  if [[ -n $tu ]]; then svc_wanted_on "$tu" "the clock drifts, so logs, certificates and log-ins go wrong"
  else info "no running time service found (chrony, ntp, systemd-timesyncd)"; fi
fi
# debug-shell.service opens a root shell without a password on console 9.
if [[ $(systemctl is-enabled debug-shell.service 2>/dev/null) == enabled ]] || systemctl is-active --quiet debug-shell.service 2>/dev/null; then
  dbg_off() { systemctl disable --now debug-shell.service; systemctl mask debug-shell.service; }
  fix "disable and mask debug-shell.service (a root shell without a password on console 9)" dbg_off
fi
# Ctrl-Alt-Del at the console restarts the machine without a log-in (DISA STIG). Option CTRL_ALT_DEL_OFF.
if [[ ${CTRL_ALT_DEL_OFF,,} == no ]]; then info "Ctrl-Alt-Del at the console left alone (CTRL_ALT_DEL_OFF=no)"
elif ! unit_exists ctrl-alt-del.target; then :
elif [[ $(systemctl is-enabled ctrl-alt-del.target 2>/dev/null) == masked ]]; then ok "Ctrl-Alt-Del at the console does nothing"
else fix "mask ctrl-alt-del.target (anyone at the console could restart the machine without logging in) [STIG]" systemctl mask ctrl-alt-del.target; fi
section "tinyproxy settings (TINYPROXY_FIX)"
# tinyproxy_stream in lib/common.sh has the rules. The new file is tried first: tinyproxy runs in the foreground for two
# seconds from a copy on a spare port; only a file it starts with replaces the old one, then the service is restarted.
tpf=/etc/tinyproxy/tinyproxy.conf; [[ -f $tpf ]] || tpf=/etc/tinyproxy.conf
if [[ -f $tpf ]] && command -v tinyproxy >/dev/null; then
  tp_lan=no; svc_wanted tinyproxy && tp_lan=yes
  tp_new=$(mktemp); tinyproxy_stream "$tpf" "$tp_lan" >"$tp_new"
  tp_wide=0; (( ${#TINYPROXY_ALLOW[@]} == 0 )) && { grep -Eiq '^[[:space:]]*Allow[[:space:]]+[^[:space:]]+/0+[[:space:]]*$' "$tpf" || ! grep -Eiq '^[[:space:]]*(Allow|Deny)[[:space:]]' "$tpf"; } && tp_wide=1
  tp_try() { # file: 0 when tinyproxy starts with it
    local d c rc; d=$(mktemp -d); c=$d/t.conf
    sed -E -e "s|^[[:space:]]*Port[[:space:]].*|Port $((20000 + RANDOM % 20000))|" -e '/^[[:space:]]*(PidFile|LogFile|Syslog|Listen|Bind)[[:space:]]/d' "$1" >"$c"
    printf 'PidFile "%s/t.pid"\nLogFile "%s/t.log"\n' "$d" "$d" >>"$c"; chmod 755 "$d"; chmod 644 "$c"; touch "$d/t.log"; chmod 666 "$d/t.log"
    timeout 2 tinyproxy -d -c "$c" >/dev/null 2>&1; rc=$?; rm -rf "$d"; (( rc == 124 ))
  }
  while IFS= read -r l; do report "tinyproxy hands requests on: $l - stays; take it out unless the README's network has that proxy"; done < <(tinyproxy_upstreams "$tpf")
  if cmp -s "$tp_new" "$tpf"; then ok "tinyproxy: no outside upstream proxy, not open to every address, CONNECT to 443/563 only, no XTinyproxy or Via header, not root"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$tpf") <(grep -Ev '^[[:space:]]*(#|$)' "$tp_new") | grep -E '^[<>]' | while IFS= read -r l; do report "tinyproxy: $l"; done
    grep -Eiq '^# disabled by cp scripts: [[:space:]]*Upstream' "$tp_new" && report "tinyproxy: an outside Upstream proxy is taken out - if the README names it, set TINYPROXY_UPSTREAM_KEEP=\"yes\""
    if (( tp_wide )); then
      if [[ $tp_lan == yes ]]; then end_warn "tinyproxy let every address in; now this machine and the private networks (10/8, 172.16/12, 192.168/16) - set TINYPROXY_ALLOW to the README's networks"
      else report "tinyproxy let every address in; now only this machine - set TINYPROXY_ALLOW if the README names the networks it serves"; fi
    elif (( ${#TINYPROXY_ALLOW[@]} == 0 )); then info "TINYPROXY_ALLOW is not set - if the README names the networks the proxy serves, set it (Allow lines)"; fi
    tp_fix() {
      tp_try "$tp_new" || { echo "tinyproxy does not start with the new settings - file left"; return 1; }
      conf_begin tinyproxy "$tpf" || return 1
      edit_file_with "$tpf" cat "$tp_new" || { conf_back; return 1; }
      # tinyproxy opens its log with its own account: a log root's tinyproxy made must be handed over
      local lf lu; lf=$(awk 'tolower($1) == "logfile" { gsub(/"/, "", $2); print $2 }' "$tpf" | tail -1); lu=$(awk 'tolower($1) == "user" { print $2; exit }' "$tpf")
      if [[ -f $lf && $lu == tinyproxy ]] && id tinyproxy >/dev/null 2>&1 && [[ $(stat -Lc %U "$lf") == root ]]; then
        conf_keep "$lf"; chown tinyproxy "$lf"
        lf=$(dirname "$lf"); [[ $lf != /var/log && $lf != /tmp && $(stat -Lc %U "$lf") == root ]] && { conf_keep "$lf"; chown tinyproxy "$lf"; }
      fi
      conf_end 2
    }
    if [[ ${TINYPROXY_FIX:-yes} == [Nn][Oo] ]]; then report "tinyproxy settings left (TINYPROXY_FIX=no)"
    elif forensics_gate "edit $tpf"; then fix "tinyproxy settings in $tpf (tried on a spare port first; restarted)" tp_fix; fi
  fi
  rm -f "$tp_new"
  m=$(stat -Lc %a "$tpf"); (( 8#$m & 8#022 )) && fix "chmod go-w $tpf (was $m)" chmod go-w "$tpf"
  tinyproxy_logmode "$tpf"
fi

section "Radicale settings (RADICALE_FIX)"
# radicale_stream in lib/common.sh has the rules. The password file stays readable by root and the radicale group only,
# the data folder closed to other users.
# Radicale is restarted; if it does not come back, the old config is put back.
rcf=/etc/radicale/config
if [[ -f $rcf ]]; then
  rusers=$(radicale_get "$rcf" auth htpasswd_filename); [[ -n $rusers ]] && rusers=$(awk -F'[=:]' 'tolower($1) ~ /^[ \t]*htpasswd_filename[ \t]*$/ {v=$0; sub(/^[^=:]*[=:][ \t]*/, "", v); gsub(/[ \t]+$/, "", v); print v; exit}' "$rcf")
  [[ -z $rusers && -f /etc/radicale/users ]] && rusers=/etc/radicale/users
  [[ -n $rusers && ! -s $rusers ]] && rusers=""
  rkind=""; [[ -n $rusers ]] && rkind=$(radicale_users_kind "$rusers")
  # Rights "authenticated" (everyone who logs in shares everything) stays when there are calendars that are nobody's own.
  rshare=""; rdir=$(awk -F'[=:]' 'tolower($1) ~ /^[ \t]*filesystem_folder[ \t]*$/ {v=$0; sub(/^[^=:]*[=:][ \t]*/, "", v); gsub(/[ \t]+$/, "", v); print v; exit}' "$rcf"); rdir=${rdir:-/var/lib/radicale/collections}
  if [[ $(radicale_get "$rcf" rights type) == authenticated && -n $rusers ]]; then
    for d in "$rdir"/collection-root/*/; do [[ -d $d ]] || continue; d=${d%/}; cut -d: -f1 "$rusers" | grep -qxF -- "${d##*/}" || { rshare=yes; break; }; done
  fi
  rad_stream() { radicale_stream "$rcf" "$rusers" "${RADICALE_RIGHTS:-}" "$rkind" "$rshare"; }
  # An auth type Radicale believes without a password check: none (its default before 3.5), or a header anyone can send.
  rad_open() { # CONFIG -> why anyone can read the calendars, or nothing
    local t h; t=$(radicale_get "$1" auth type); h=$(radicale_get "$1" server hosts); h=${h:-localhost:5232}
    if [[ -z $t ]]; then t=none; [[ $(radicale --version 2>/dev/null) =~ ^3\.([5-9]|[1-9][0-9]) || $(radicale --version 2>/dev/null) =~ ^([4-9]|[1-9][0-9])\. ]] && t=denyall; fi
    case $t in none) echo "no password is asked (auth type none)" ;;
      remote_user|http_x_remote_user) tr ',' '\n' <<<"$h" | grep -qvE '^[[:space:]]*(127\.|localhost:|\[::1\])' && echo "auth type $t believes any sender, and it listens on $h - bind it to 127.0.0.1 behind the web server that checks the passwords" ;; esac; }
  [[ -n $rshare ]] && report "radicale: rights type authenticated stays, there are shared calendars in $rdir - if the README wants private ones only, set type = owner_only by hand (RADICALE_RIGHTS)"
  if cmp -s <(rad_stream) "$rcf"; then
    why=$(rad_open "$rcf")
    if [[ -n $why ]]; then report "radicale: $why"; else ok "radicale: passwords asked, no hook, passwords masked, no cross-site header"; fi
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$rcf") <(rad_stream | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | while IFS= read -r l; do report "radicale: ${l#< }"; done
    # A wrong login must be refused, not end in an error (a users file Radicale cannot read answers every request with 500).
    rad_answers() {
      python3 -I - "$(radicale_get "$rcf" server hosts)" "$(radicale_get "$rcf" server ssl)" <<'PY'
import ssl, sys, urllib.request, urllib.error
h = (sys.argv[1] or "localhost:5232").split(",")[0].strip().replace("0.0.0.0", "127.0.0.1").replace("[::]", "[::1]")
s = sys.argv[2] in ("true", "yes", "1", "on")
r = urllib.request.Request(("https://" if s else "http://") + h + "/cp-check/", method="PROPFIND", headers={"Authorization": "Basic Y3AtY2hlY2s6Y3AtY2hlY2s="})
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
try: urllib.request.urlopen(r, timeout=8, context=c if s else None)
except urllib.error.HTTPError as e: sys.exit(1 if e.code >= 500 else 0)
except Exception: pass
PY
    }
    rad_fix() {
      conf_begin radicale "$rcf" || return 1
      edit_file_with "$rcf" rad_stream || { conf_back; return 1; }
      if [[ -n $rusers ]]; then give_read radicale "$rusers" || true; fi
      conf_end 2 rad_answers
    }
    rad_new=$(mktemp); rad_stream >"$rad_new"; why=$(rad_open "$rad_new"); rm -f "$rad_new"; [[ -n $why ]] && report "radicale: $why"
    if [[ ${RADICALE_FIX:-yes} == [Nn][Oo] ]]; then report "radicale settings left (RADICALE_FIX=no)"
    elif forensics_gate "edit $rcf"; then fix "radicale settings in $rcf (restarted; put back if it does not start or answer)" rad_fix; fi
  fi
  if [[ -n $rusers ]]; then
    m=$(stat -Lc %a "$rusers")
    if (( 8#$m & 8#037 )); then
      grp=root; getent group radicale >/dev/null && grp=radicale
      rad_users_mode() { chown "root:$2" "$1" && chmod 640 "$1"; }
      fix "chmod 640 $rusers, group $grp (was $m: passwords readable by others)" rad_users_mode "$rusers" "$grp"
    fi
  fi
  # The calendars and address books: others may not read them, only Radicale's own account and group change them.
  if [[ -d $rdir ]] && m=$(stat -Lc %a "$rdir") && (( 8#$m & 8#027 )); then
    if [[ ${RADICALE_FIX:-yes} == [Nn][Oo] ]]; then report "radicale: $rdir is mode $m (others may read the calendars)"
    else rad_dir_mode() { chmod g-w,o-rwx "$1"; }; fix "chmod g-w,o-rwx $rdir (was $m: other users could read the calendars)" rad_dir_mode "$rdir"; fi
  fi
fi

# A key shared through the ssl-cert group (Debian's snakeoil key and others) stays root:ssl-cert 640: PostgreSQL, Exim,
# Dovecot and the rest read it through that group. Any other key becomes root:prosody 640.
pr_key_mode() {
  if [[ ${2:-} == ssl-cert ]]; then chown root:ssl-cert "$1"; else chown root:prosody "$1" 2>/dev/null || chown root:root "$1"; fi
  chmod 640 "$1"
}
section "MiniDLNA settings (MINIDLNA_FIX)"
# minidlna_stream in lib/common.sh has the rules: no wide_links, never root, only the README's media folders
# (MINIDLNA_MEDIA_DIRS). The service is restarted; if it does not come back, the old file is put back.
mdf=/etc/minidlna.conf
if [[ -f $mdf ]]; then
  [[ ${#MINIDLNA_MEDIA_DIRS[@]} -eq 0 ]] && grep -Eq '^[[:space:]]*media_dir[[:space:]]*=' "$mdf" &&
    info "MINIDLNA_MEDIA_DIRS is not set - if the README names the folders MiniDLNA may serve, set it: $(grep -E '^[[:space:]]*media_dir' "$mdf" | tr '\n' ' ')"
  if (( ${#MINIDLNA_MEDIA_DIRS[@]} )) && grep -Eq '^[[:space:]]*media_dir[[:space:]]*=' "$mdf" &&
     ! grep -E '^[[:space:]]*media_dir[[:space:]]*=' "$mdf" | sed -E 's/^[^=]*=[[:space:]]*([AVPavp]+,)?//; s,/+[[:space:]]*$,,' | while IFS= read -r d; do
       for k in "${MINIDLNA_MEDIA_DIRS[@]}"; do k=${k%/}; [[ $d == "$k" || $d == "$k"/* ]] && echo y; done; done | grep -q y; then
    md_none=1; end_warn "minidlna: no media_dir in $mdf is one of MINIDLNA_MEDIA_DIRS (${MINIDLNA_MEDIA_DIRS[*]}), so all were left - check both: $(grep -E '^[[:space:]]*media_dir' "$mdf" | tr '\n' ' ')"
  else md_none=0; fi
  if cmp -s <(minidlna_stream "$mdf") "$mdf"; then (( md_none )) || ok "minidlna: no wide_links, not root, media folders as the README says"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$mdf") <(minidlna_stream "$mdf" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | while IFS= read -r l; do report "minidlna: ${l#< }"; done
    md_fix() {
      conf_begin minidlna "$mdf" || return 1
      edit_file_with "$mdf" minidlna_stream "$mdf" || { conf_back; return 1; }
      conf_end 2
    }
    if [[ ${MINIDLNA_FIX:-yes} == [Nn][Oo] ]]; then report "minidlna settings left (MINIDLNA_FIX=no)"
    elif forensics_gate "edit $mdf"; then fix "minidlna settings in $mdf (restarted; put back if it does not start)" md_fix; fi
  fi
  m=$(stat -Lc %a "$mdf"); (( 8#$m & 8#022 )) && fix "chmod go-w $mdf (was $m)" chmod go-w "$mdf"
  [[ -f /etc/default/minidlna ]] && grep -Eq '^[[:space:]]*USER="?root"?[[:space:]]*$' /etc/default/minidlna &&
    fix "/etc/default/minidlna: USER=minidlna (was root)" sed -E -i 's/^([[:space:]]*USER=)"?root"?[[:space:]]*$/\1"minidlna"/' /etc/default/minidlna
fi

section "Tor settings (TOR_FIX)"
# torrc_stream in lib/common.sh. tor --verify-config must accept the result; tor is restarted and the old file put
# back if it does not come back. TOR_SOCKS_ALLOW: the networks the README lets use the SocksPort.
tf=/etc/tor/torrc
if [[ -f $tf ]]; then
  # a %include line that reads a file or folder from no package the README does not name (lib/common.sh)
  [[ ${TOR_FIX,,} == no ]] || include_lines tor "tor" "$tf" tor "$(command -v tor >/dev/null && echo "tor --verify-config -f $tf")" "$TOR_WEAK_RE"
  if cmp -s <(torrc_stream "$tf") "$tf"; then ok "tor: safe logging, padding, no debugger, SafeSocks, no tunnel/open control port/foreign bridge"
  else
    diff <(torrc_stream "$tf") "$tf" | grep -E '^[<>]' | while IFS= read -r l; do report "tor: $l"; done
    tor_fix() {
      local t; t=$(mktemp) || return 1; torrc_stream "$tf" >"$t"
      if command -v tor >/dev/null && ! tor --verify-config -f "$t" >/dev/null 2>&1; then
        rm -f "$t"; echo "tor --verify-config refused the new settings - left as it was"; return 1; fi
      # tor.service only groups the real units: it is "active" with Tor down
      rm -f "$t"; conf_begin "$(unit_exists tor@default.service && echo tor@default || echo tor)" "$tf" || return 1
      edit_file_with "$tf" torrc_stream "$tf" || { conf_back; return 1; }
      conf_end 2
    }
    if [[ ${TOR_FIX,,} == no ]]; then report "tor settings left (TOR_FIX=no)"
    elif forensics_gate "edit $tf"; then fix "tor settings in $tf (verified, restarted; put back if it does not start)" tor_fix; fi
  fi
  grep -Eq '^[[:space:]]*SocksPort[[:space:]]+([0-9]{1,3}\.){3}[0-9]{1,3}:' "$tf" && [[ ${#TOR_SOCKS_ALLOW[@]} -eq 0 ]] &&
    ! grep -Eq '^[[:space:]]*SocksPolicy[[:space:]].*reject[[:space:]]+\*' "$tf" &&
    info "tor: the SocksPort listens on the network and no SocksPolicy rejects the rest - set TOR_SOCKS_ALLOW to the README's networks"
  m=$(stat -Lc %a "$tf"); (( 8#$m & 8#022 )) && fix "chmod go-w $tf (was $m)" chmod go-w "$tf"
fi

section "Snapcast server settings (SNAPSERVER_FIX)"
# snapserver_conf_stream in lib/common.sh. The service is restarted; if it does not come back, the old file is put back.
snf=/etc/snapserver.conf
if [[ -f $snf ]]; then
  if cmp -s <(snapserver_conf_stream "$snf") "$snf"; then ok "snapserver: control port local, own web files, no program or open tcp:// stream"
  else
    diff <(snapserver_conf_stream "$snf") "$snf" | grep -E '^>' | while IFS= read -r l; do report "snapserver: ${l#> }"; done
    sn_fix() {
      conf_begin snapserver "$snf" || return 1
      edit_file_with "$snf" snapserver_conf_stream "$snf" || { conf_back; return 1; }
      conf_end 2
    }
    if [[ ${SNAPSERVER_FIX,,} == no ]]; then report "snapserver settings left (SNAPSERVER_FIX=no)"
    elif forensics_gate "edit $snf"; then fix "snapserver settings in $snf (restarted; put back if it does not start)" sn_fix; fi
  fi
  awk '/^[ \t]*\[/ { s = tolower($0) } s ~ /^[ \t]*\[http\]/ && /^[ \t]*(enabled|bind_to_address)[ \t]*=/ { v = tolower($0); sub(/^[^=]*=[ \t]*/, "", v); if (v ~ /^(false|0|no|127\.|::1|localhost)/) off = 1 } END { exit off }' "$snf" && [[ ${SNAPSERVER_CONTROL_ANY,,} != yes ]] &&
    info "snapserver: its web player (port 1780) carries the same control interface for every address - set bind_to_address in [http] by hand if nobody uses the web player from other machines"
  m=$(stat -Lc %a "$snf"); (( 8#$m & 8#022 )) && fix "chmod go-w $snf (was $m)" chmod go-w "$snf"
fi

section "SANE scanner sharing settings (SANE_FIX)"
# saned shares this machine's scanners with the hosts in saned.conf; net.conf makes every scan program look for
# scanners on other hosts; dll.conf and dll.d list the backends (driver libraries) SANE loads. Streams in lib/common.sh.
if [[ -d /etc/sane.d ]]; then
  for pair in "/etc/sane.d/saned.conf:saned_conf_stream" "/etc/sane.d/net.conf:sane_net_stream"; do
    f=${pair%%:*} st=${pair#*:}
    [[ -f $f ]] || continue
    if cmp -s <("$st" "$f") "$f"; then ok "$f: no host the README does not name"; continue; fi
    diff <("$st" "$f") "$f" | grep -E '^>' | while IFS= read -r l; do report "$f: ${l#> }"; done
    if [[ ${SANE_FIX,,} == no ]]; then report "$f left (SANE_FIX=no)"
    elif forensics_gate "edit $f"; then fix "$f: comment out hosts the README does not name" edit_file_with "$f" "$st" "$f"; fi
  done
  # A backend file in dll.d that no package installed makes SANE load a library the system did not ship with.
  for f in /etc/sane.d/dll.d/*; do
    [[ -f $f ]] || continue
    is_pkg_file "$f" && continue
    is_protected_path "$f" && continue
    report "SANE backend list from no package: $f ($(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr '\n' ' '))"
    if [[ ${SANE_FIX,,} == no ]]; then continue
    elif ! is_apply; then would "remove $f (SANE backend list from no package)"
    elif forensics_gate "remove $f"; then backup_file "$f"; fix "remove $f (SANE backend list from no package; copy in the backup folder)" rm -f -- "$f"; fi
  done
  f=/etc/sane.d/saned.conf
  [[ -f $f ]] && { m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; }
fi

section "FreeRADIUS settings (RADIUS_FIX)"
# radiusd_conf_stream, radius_eap_stream, radius_users_stream (RADIUS_USERS) and radius_clients_stream (a client for every
# address, RADIUS_CLIENTS_KEEP) in lib/common.sh. clients.conf (the access points' shared secrets) goes to root:freerad
# 640. freeradius -XC must accept the result and a running server must come back after the restart, or every file is put back.
RD=; for d in /etc/freeradius/3.0 /etc/freeradius /etc/raddb; do [[ -f $d/radiusd.conf ]] && { RD=$d; break; }; done
if [[ -n $RD ]]; then
  rd_files=(); rd_fn=(); rd_perm=()
  cmp -s <(radiusd_conf_stream "$RD/radiusd.conf") "$RD/radiusd.conf" || { rd_files+=("$RD/radiusd.conf"); rd_fn+=(radiusd_conf_stream); }
  while IFS= read -r f; do
    cmp -s <(radius_eap_stream "$f") "$f" || { rd_files+=("$f"); rd_fn+=(radius_eap_stream); }
  done < <(for f in "$RD/mods-enabled/eap" "$RD/mods-available/eap"; do [[ -f $f ]] && readlink -f "$f"; done | sort -u)
  mapfile -t rd_users < <(for f in "$RD/users" "$RD/mods-config/files/authorize"; do [[ -f $f ]] && radius_users_files "$f"; done | sort -u)
  for f in "${rd_users[@]}"; do
    cmp -s <(radius_users_stream "$f") "$f" || { rd_files+=("$f"); rd_fn+=(radius_users_stream); }
  done
  while IFS= read -r l; do report "FreeRADIUS lets these in without a password: $l - it stays; check the condition against the README"; done < <(radius_users_open "${rd_users[@]}")
  if [[ -f $RD/clients.conf ]]; then
    cmp -s <(radius_clients_stream "$RD/clients.conf") "$RD/clients.conf" || { rd_files+=("$RD/clients.conf"); rd_fn+=(radius_clients_stream); }
    (( 8#$(stat -Lc %a "$RD/clients.conf") & 8#027 )) && rd_perm+=("$RD/clients.conf")
  fi
  (( ${#rd_users[@]} )) && grep -sHE '^[^#[:space:]][^[:space:]]*[[:space:]].*Cleartext-Password' "${rd_users[@]}" | sed -E 's/(Password[[:space:]]*:?=[[:space:]]*).*/\1(hidden)/' |
    while IFS= read -r l; do report "FreeRADIUS account with a password in the users list (check it against the README${RADIUS_USERS[*]:+; RADIUS_USERS keeps only its own}): $l"; done
  for i in "${!rd_files[@]}"; do f=${rd_files[i]}
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <(${rd_fn[i]} "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | sed -E 's/^< //; s/((secret|password)[^=]*=[[:space:]]*).*/\1(hidden)/I' |
      while IFS= read -r l; do report "FreeRADIUS $f: $l"; done
  done
  if (( ${#rd_files[@]} + ${#rd_perm[@]} == 0 )); then ok "FreeRADIUS: no passwords logged, attempts logged, reject delay, attribute limit, no core dumps, TLS 1.2, nobody let in by default, no client for every address, clients.conf 640"
  elif [[ ${RADIUS_FIX:-yes} == [Nn][Oo] ]]; then report "FreeRADIUS settings left (RADIUS_FIX=no)"
  else
    rd_fix() {
      local f i bin; conf_begin freeradius "${rd_files[@]}" "${rd_perm[@]}" || return 1
      for i in "${!rd_files[@]}"; do edit_file_with "${rd_files[i]}" "${rd_fn[i]}" "${rd_files[i]}" || { conf_back; return 1; }; done
      for f in "${rd_perm[@]}"; do chown root:freerad "$f" 2>/dev/null || true; chmod 640 "$f"; done
      bin=$(command -v freeradius || command -v radiusd)
      if [[ -n $bin ]] && ! "$bin" -XC >/dev/null 2>&1; then conf_back "freeradius -XC did not accept the new settings - old files put back"; return 1; fi
      conf_end 2
    }
    if forensics_gate "edit the FreeRADIUS settings"; then fix "FreeRADIUS: ${rd_files[*]}${rd_perm[*]:+ 640 ${rd_perm[*]}} (freeradius -XC must accept them; restarted, put back when it does not come up)" rd_fix; fi
  fi
fi

section "Cockpit settings (COCKPIT_FIX)"
# cockpit_conf_stream and cockpit_socket_stream in lib/common.sh: HTTPS only, no Origins for every site, no proxy
# headers trusted from anyone (unless COCKPIT_PROXY, or a web server here hands requests on to it), no LoginTo, an idle
# limit. Another port than COCKPIT_PORT (empty: 9090) is changed back, but with Cockpit required and COCKPIT_PORT empty
# only reported. The socket is restarted when it ran, and the files put back if it does not come back. A pam_exec line in
# /etc/pam.d/cockpit that runs a program from no package is handled in 100-persistence.sh with the other PAM files.
ck_files=(); ck_sock=(); ck_port=${COCKPIT_PORT:-9090}; ck_left=0
ck_ports=$(sed -nE 's/^[[:space:]]*ListenStream[[:space:]]*=[[:space:]]*(.*:)?([0-9]+)[[:space:]]*$/\2/p' /etc/systemd/system/cockpit.socket.d/*.conf 2>/dev/null | sort -u | paste -sd'|' -)
ck_near=no; grep -rhsqE "(127\\.0\\.0\\.1|localhost|\\[::1\\]):(9090${ck_ports:+|$ck_ports})([^0-9]|\$)" /etc/nginx /etc/apache2 /etc/haproxy /etc/caddy /etc/lighttpd && ck_near=yes
if [[ -f /etc/cockpit/cockpit.conf ]]; then
  cmp -s <(cockpit_conf_stream /etc/cockpit/cockpit.conf "$ck_near") /etc/cockpit/cockpit.conf || ck_files+=(/etc/cockpit/cockpit.conf)
  while IFS= read -r l; do ck_left=1; report "Cockpit accepts requests from these web addresses: $l - they stay; take out what the README does not name (COCKPIT_PROXY)"
  done < <(cockpit_conf_stream /etc/cockpit/cockpit.conf "$ck_near" | grep -Ei '^[[:space:]]*Origins[[:space:]]*=[[:space:]]*[^[:space:]]' | grep -vF '*')
fi
for f in /etc/systemd/system/cockpit.socket.d/*.conf; do
  [[ -f $f ]] && ! cmp -s <(cockpit_socket_stream "$f" "$ck_port") "$f" || continue
  if [[ -z ${COCKPIT_PORT:-} ]] && svc_wanted cockpit cockpit.socket; then
    ck_left=1; report "Cockpit answers on port ${ck_ports//|/, }, not 9090 ($f) - left, Cockpit is required; set COCKPIT_PORT to the port the README names"
  elif [[ "|$ck_ports|" != *"|$ck_port|"* ]] && ss -Hltn "sport = :$ck_port" 2>/dev/null | grep -q .; then
    ck_left=1; report "Cockpit answers on port ${ck_ports//|/, } ($f), and another program has port $ck_port - left; if Cockpit belongs there, free the port first"
  else ck_sock+=("$f"); fi
done
for f in "${ck_files[@]}" "${ck_sock[@]}"; do
  st=cockpit_conf_stream; a=$ck_near; [[ $f == */cockpit.socket.d/* ]] && { st=cockpit_socket_stream; a=$ck_port; }
  diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <($st "$f" "$a" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | sed -E 's/^< //' |
    while IFS= read -r l; do report "Cockpit $f: $l"; done
done
if (( ${#ck_files[@]} + ${#ck_sock[@]} == 0 )); then
  [[ -d /etc/cockpit ]] && (( ! ck_left )) && ok "Cockpit: HTTPS only, no extra origins or trusted headers, no LoginTo, idle limit, port $ck_port only"
elif [[ ${COCKPIT_FIX:-yes} == [Nn][Oo] ]]; then report "Cockpit settings left (COCKPIT_FIX=no)"
else
  ck_fix() {
    local f; conf_begin "cockpit.socket cockpit.service" "${ck_files[@]}" "${ck_sock[@]}" || return 1
    for f in "${ck_files[@]}"; do edit_file_with "$f" cockpit_conf_stream "$f" "$ck_near" || { conf_back; return 1; }; done
    for f in "${ck_sock[@]}"; do edit_file_with "$f" cockpit_socket_stream "$f" "$ck_port" || { conf_back; return 1; }; done
    # the socket cannot be restarted under the running service, and starts it again itself
    if (( ${#CF_RAN[@]} == 2 )); then systemctl stop cockpit.service 2>/dev/null; CF_RAN=(cockpit.socket); fi
    conf_end 1
  }
  if forensics_gate "edit the Cockpit settings"; then fix "Cockpit: ${ck_files[*]} ${ck_sock[*]} (restarted when it ran; put back if it does not come back)" ck_fix; fi
fi

section "nsd settings (NSD_FIX)"
# nsd_conf_stream in lib/common.sh: its own account, no version or identity given out, no ANY answers, no zone transfer
# or notify for every address without a key. A file holding a TSIG secret is root:nsd 640. hide-version, hide-identity
# and refuse-any are added to the server: section when no file sets them. nsd-checkconf must accept the result, or the
# old files are put back; nsd is restarted only when it runs, and must come back.
nd2_files=(); nd2_perm=(); nd2_add=(); nd2_all=(); nd2_srv=""; nd2_root=0
if [[ -f /etc/nsd/nsd.conf ]]; then
  mapfile -t nd2_all < <(nsd_conf_files /etc/nsd/nsd.conf)
  for f in "${nd2_all[@]}"; do
    cmp -s <(nsd_conf_stream "$f") "$f" || nd2_files+=("$f")
    grep -Eq '^[[:space:]]*secret[[:space:]]*:' "$f" && (( 8#$(stat -Lc %a "$f") & 8#037 )) && nd2_perm+=("$f")
    [[ -z $nd2_srv ]] && grep -Eq '^[[:space:]]*server[[:space:]]*:' "$f" && nd2_srv=$f
    nsd_lines "$f" | grep -Eq '^[[:space:]]*username[[:space:]]*:[[:space:]]*("?(root|toor|0)([.:"[:space:]].*)?|"".*|#.*)?$' && nd2_root=1
  done
  for k in hide-version hide-identity refuse-any; do
    for f in "${nd2_all[@]}"; do nsd_lines "$f"; done | grep -E "^[[:space:]]*${k}[[:space:]]*:" >/dev/null || nd2_add+=("$k")
  done
  if (( ${#nd2_add[@]} )) && [[ -z $nd2_srv ]]; then
    report "nsd: ${nd2_add[*]} not set, and no server: section to put them in - add one to /etc/nsd/nsd.conf"; nd2_add=(); fi
fi
for f in "${nd2_files[@]}"; do
  diff <(nsd_lines "$f" | grep -Ev '^[[:space:]]*(#|$)') <(nsd_conf_stream "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | sed -E 's/^< //' |
    while IFS= read -r l; do report "nsd $f: $l"; done
done
if [[ ! -f /etc/nsd/nsd.conf ]]; then :
elif (( ${#nd2_files[@]} + ${#nd2_perm[@]} + ${#nd2_add[@]} == 0 )); then
  [[ -n $nd2_srv ]] && ok "nsd: own account, version and identity hidden, ANY refused, no open zone transfer or notify, keys 640"
elif [[ ${NSD_FIX:-yes} == [Nn][Oo] ]]; then report "nsd settings left (NSD_FIX=no)"
else
  # nsd as root made its database and state files as root, and may be the only one who can read the zones: with its own
  # account it would not start, or answer SERVFAIL.
  nd2_account() {
    local v z zd; id nsd >/dev/null 2>&1 || return 1
    for v in database xfrdfile zonelistfile logfile; do
      v=$(nsd-checkconf -o "$v" /etc/nsd/nsd.conf 2>/dev/null); [[ $v == /?* ]] || continue
      [[ $(dirname "$v") == /var/lib/nsd ]] && { conf_keep /var/lib/nsd; chown nsd:nsd /var/lib/nsd; }
      [[ -f $v ]] && { conf_keep "$v"; chown nsd:nsd "$v"; }
    done
    zd=$(nsd-checkconf -o zonesdir /etc/nsd/nsd.conf 2>/dev/null)
    while IFS= read -r z; do
      [[ $z == /* ]] || z=$zd/$z
      if [[ -f $z ]]; then give_read nsd "$z" || { echo "the account nsd cannot read the zone file $z"; return 1; }; fi
    done < <(nsd_zone_files "${nd2_all[@]}")
  }
  nd2_fix() {
    local f; conf_begin nsd "${nd2_all[@]}" || return 1
    for f in "${nd2_files[@]}"; do edit_file_with "$f" nsd_conf_stream "$f" || { conf_back; return 1; }; done
    if (( ${#nd2_add[@]} )); then edit_file_with "$nd2_srv" nsd_add_stream "$nd2_srv" "${nd2_add[@]}" || { conf_back; return 1; }; fi
    for f in "${nd2_perm[@]}"; do chown root:nsd "$f" 2>/dev/null || true; chmod 640 "$f"; done
    if command -v nsd-checkconf >/dev/null && ! nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; then
      conf_back "nsd-checkconf did not accept the new settings - old files put back"; return 1
    fi
    if (( nd2_root )) && ! nd2_account; then conf_back "nsd would lose its zones with its own account - old files put back"; return 1; fi
    conf_end 2
  }
  if forensics_gate "edit the nsd settings"; then
    fix "nsd: ${nd2_files[*]:-}${nd2_add[*]:+ add ${nd2_add[*]}}${nd2_perm[*]:+ 640 ${nd2_perm[*]}} (nsd-checkconf must accept them; restarted when it ran)" nd2_fix
  fi
fi

section "munin-node settings (MUNIN_FIX)"
# munin_node_conf_stream and munin_plugin_conf_stream in lib/common.sh: no allow line for every address (MUNIN_ALLOW: the
# README's munin server; empty: the private networks when nobody else was named), no [*] user root,
# no "command" from no package, timeouts, log level and df limits no higher than the package's (or the README's).
# A plugin in /etc/munin/plugins that came with no package (not a link to munin's own plugins) runs as munin-node's
# user whenever the server asks: removed (a copy stays in the backup folder). plugin-conf.d may hold database
# passwords: root:munin 640. Restarted; if munin-node does not come back, the old files are put back.
mn_files=(); mn_fn=(); mn_plug=(); mn_perm=()
if [[ -d /etc/munin ]]; then
  munin_allow_valid munin-node
  f=/etc/munin/munin-node.conf
  [[ -f $f ]] && ! cmp -s <(munin_node_conf_stream "$f") "$f" && { mn_files+=("$f"); mn_fn+=(munin_node_conf_stream); }
  for f in /etc/munin/plugin-conf.d/*; do
    [[ -f $f ]] || continue
    cmp -s <(munin_plugin_conf_stream "$f") "$f" || { mn_files+=("$f"); mn_fn+=(munin_plugin_conf_stream); }
    (( 8#$(stat -Lc %a "$f") & 8#037 )) && mn_perm+=("$f")
  done
  for f in /etc/munin/plugins/*; do
    [[ -e $f || -L $f ]] || continue
    t=$(readlink -f "$f" 2>/dev/null)
    [[ -n $t && -e $t ]] && is_pkg_file "$t" && continue
    mn_plug+=("$f")
  done
fi
for i in "${!mn_files[@]}"; do
  diff <(grep -Ev '^[[:space:]]*(#|$)' "${mn_files[i]}") <(${mn_fn[i]} "${mn_files[i]}" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' |
    sed -E 's/^< //' | while IFS= read -r l; do report "munin ${mn_files[i]}: $l"; done
done
if [[ -f /etc/munin/munin-node.conf ]] && diff /etc/munin/munin-node.conf <(munin_node_conf_stream /etc/munin/munin-node.conf) | grep -q '^> cidr_allow 10\.0\.0\.0/8'; then
  end_warn "munin-node: it answered every address; now this machine and the private networks - set MUNIN_ALLOW to the README's munin server"; fi
for f in "${mn_plug[@]}"; do report "munin plugin from no package: $f$( [[ -L $f ]] && echo " -> $(readlink "$f")")"; done
if [[ ! -d /etc/munin ]]; then :
elif (( ${#mn_files[@]} + ${#mn_plug[@]} + ${#mn_perm[@]} == 0 )); then ok "munin-node: no allow for every address, no [*] user root, only packaged plugins, plugin settings 640"
elif [[ ${MUNIN_FIX:-yes} == [Nn][Oo] ]]; then report "munin-node settings left (MUNIN_FIX=no)"
else
  mn_fix() {
    local i f b; b=$(mktemp -d) || return 1
    conf_begin munin-node "${mn_files[@]}" "${mn_perm[@]}" || { rm -rf "$b"; return 1; }
    for i in "${!mn_files[@]}"; do edit_file_with "${mn_files[i]}" "${mn_fn[i]}" "${mn_files[i]}" || { rm -rf "$b"; conf_back; return 1; }; done
    for f in "${mn_plug[@]}"; do backup_file "$f"; cp -a "$f" "$b/plug-${f##*/}"; rm -f -- "$f"; done
    for f in "${mn_perm[@]}"; do chown root:munin "$f" 2>/dev/null || true; chmod 640 "$f"; done
    if ! conf_end 2; then
      for f in "${mn_plug[@]}"; do cp -a "$b/plug-${f##*/}" "$f"; done
      systemctl restart "${CF_RAN[@]}" 2>/dev/null; rm -rf "$b"; return 1
    fi
    rm -rf "$b"
  }
  if forensics_gate "edit the munin-node settings"; then
    fix "munin-node: ${mn_files[*]:-}${mn_plug[*]:+ remove ${mn_plug[*]}}${mn_perm[*]:+ 640 ${mn_perm[*]}} (restarted; put back if it does not start)" mn_fix
  fi
fi

section "Exim settings (EXIM_FIX)"
# exim_update_conf_stream and exim_macros_stream in lib/common.sh have the rules: no relaying for every address or to
# every domain, CFILEMODE 644, no passwords over unencrypted connections, normal logging, no system filter from no
# package; passwd.client (the outgoing provider's passwords) root:Debian-exim 640. update-exim4.conf writes the new
# configuration and exim4 -bV must read it, or every file is put back; exim4 is restarted only if it was running.
# exim_conf_stream does the ACL, authenticator, router and transport files of the configuration in use (relay by sender domain,
# authenticators that let every password in, mail spools others can read; unseen copies to outside addresses are reported).
ex_files=(); ex_fn=()
[[ -f /etc/exim4/update-exim4.conf.conf ]] && ! cmp -s <(exim_update_conf_stream /etc/exim4/update-exim4.conf.conf) /etc/exim4/update-exim4.conf.conf &&
  { ex_files+=(/etc/exim4/update-exim4.conf.conf); ex_fn+=(exim_update_conf_stream); }
for f in /etc/exim4/exim4.conf.localmacros /etc/exim4/conf.d/main/*; do
  [[ -f $f ]] || continue
  cmp -s <(exim_macros_stream "$f") "$f" || { ex_files+=("$f"); ex_fn+=(exim_macros_stream); }
done
# The ACL, authenticator, router and transport settings exim really uses: conf.d with the split configuration, else the template.
ex_split=$(sed -n "s/^dc_use_split_config=//p" /etc/exim4/update-exim4.conf.conf 2>/dev/null | tr -d "'\"")
if [[ $ex_split == true ]]; then ex_c=(/etc/exim4/conf.d/acl/* /etc/exim4/conf.d/auth/* /etc/exim4/conf.d/router/* /etc/exim4/conf.d/transport/*); else ex_c=(/etc/exim4/exim4.conf.template); fi
for f in "${ex_c[@]}"; do
  [[ -f $f ]] || continue
  cmp -s <(exim_conf_stream "$f") "$f" || { ex_files+=("$f"); ex_fn+=(exim_conf_stream); }
  while IFS= read -r l; do [[ -n $l ]] && end_warn "exim: $l"; done < <(exim_conf_stream "$f" scan)
done
# A "|command" in a list that /etc/aliases reads with :include: runs that command for every message to the alias.
if [[ -f /etc/aliases ]]; then
  for x in $(grep -vE '^[[:space:]]*#' /etc/aliases | grep -oE ':include:[^[:space:],]+' | sed 's/^:include://' | sort -u); do
    [[ -f $x ]] || continue
    while IFS= read -r l; do end_warn "exim: $x (an :include: list of /etc/aliases) pipes mail into a command: $l - comment it out unless the README names it"; done < <(grep -vE '^[[:space:]]*#' "$x" | grep -E '(^|[[:space:],"])\|')
  done
fi
for f in /etc/exim4/exim4.conf.localmacros /etc/exim4/conf.d/main/*; do
  [[ -f $f ]] && grep -Eq '^[[:space:]]*SYSTEM_ALIASES_PIPE_TRANSPORT[[:space:]]*=' <(exim_macros_stream "$f") &&
    report "exim $f: SYSTEM_ALIASES_PIPE_TRANSPORT lets /etc/aliases run commands; an alias pipes into a packaged program, so it stays - check it against the README"
done
for i in "${!ex_files[@]}"; do
  diff <(grep -Ev '^[[:space:]]*(#|$)' "${ex_files[i]}") <(${ex_fn[i]} "${ex_files[i]}" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' |
    sed -E 's/^< //' | while IFS= read -r l; do report "exim ${ex_files[i]}: $l"; done
done
ex_own=0; [[ -f /etc/exim4/exim4.conf ]] && { ex_own=1; report "Exim reads /etc/exim4/exim4.conf and nothing else in /etc/exim4 - check its relay rules by hand (hostlist relay_from_hosts, domainlist relay_to_domains)"; }
ex_pw=/etc/exim4/passwd.client; ex_pw_bad=0
[[ -f $ex_pw ]] && (( 8#$(stat -Lc %a "$ex_pw") & 8#037 )) && ex_pw_bad=1
if [[ ! -d /etc/exim4 ]]; then :
elif (( ${#ex_files[@]} == 0 && ! ex_pw_bad )); then (( ex_own )) || ok "Exim: no open relay, CFILEMODE 644, no plain-text passwords, normal logging, no unknown system filter, passwd.client 640"
elif [[ ${EXIM_FIX:-yes} == [Nn][Oo] ]]; then report "Exim settings left (EXIM_FIX=no)"
else
  ex_fix() {
    local i; conf_begin exim4 "${ex_files[@]}" || return 1
    for i in "${!ex_files[@]}"; do edit_file_with "${ex_files[i]}" "${ex_fn[i]}" "${ex_files[i]}" || { conf_back; return 1; }; done
    if (( ex_pw_bad )); then chown root:Debian-exim "$ex_pw" 2>/dev/null || chown root:root "$ex_pw"; chmod 640 "$ex_pw"; fi
    if command -v update-exim4.conf >/dev/null && ! { update-exim4.conf && exim4 -bV >/dev/null 2>&1; }; then
      conf_back "exim did not accept the new settings - old files put back"; update-exim4.conf 2>/dev/null; return 1
    fi
    conf_end 2 || { command -v update-exim4.conf >/dev/null && update-exim4.conf 2>/dev/null; systemctl restart "${CF_RAN[@]}" 2>/dev/null; return 1; }
  }
  ex_what="${ex_files[*]:-}"; (( ex_pw_bad )) && ex_what+=" $ex_pw (640)"
  if forensics_gate "edit the Exim settings"; then fix "Exim settings:${ex_what} (exim4 -bV must accept them)" ex_fix; fi
fi

section "netdata settings (NETDATA_FIX)"
# netdata_conf_stream, netdata_stream_stream and netdata_notify_stream in lib/common.sh have the rules: its own account,
# the dashboard for this machine and the private networks (NETDATA_ALLOW), management and its settings page for this
# machine only, only the plugins that came with it, no metrics streamed in with an API key, no alert program from no
# package. Restarted; if netdata does not come back, the old files are put back.
nd_files=(); nd_fn=()
for pair in "netdata.conf netdata_conf_stream" "stream.conf netdata_stream_stream" "health_alarm_notify.conf netdata_notify_stream" "health.d/*.conf netdata_health_stream"; do
  read -r nf fn <<<"$pair"; for f in /etc/netdata/$nf; do
    [[ -f $f ]] || continue
    cmp -s <($fn "$f") "$f" && continue
    nd_files+=("$f"); nd_fn+=("$fn")
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <($fn "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' |
      sed -E 's/^< //' | while IFS= read -r l; do report "netdata $f: $l"; done
  done
done
if [[ ! -d /etc/netdata ]]; then :
elif (( ${#nd_files[@]} == 0 )); then ok "netdata: own account, dashboard not open to every address, management local, stock plugins, no streamed-in metrics, no unknown alert program"
else
  nd_fix() {
    local i; conf_begin netdata "${nd_files[@]}" || return 1
    for i in "${!nd_files[@]}"; do edit_file_with "${nd_files[i]}" "${nd_fn[i]}" "${nd_files[i]}" || { conf_back; return 1; }; done
    conf_end 3
  }
  if [[ ${NETDATA_FIX:-yes} == [Nn][Oo] ]]; then report "netdata settings left (NETDATA_FIX=no)"
  elif forensics_gate "edit the netdata settings"; then fix "netdata settings in ${nd_files[*]} (restarted; put back if it does not start)" nd_fix; fi
fi

section "motion (camera recorder) settings (MOTION_FIX)"
# motion_stream in lib/common.sh has the rules: the web control page only on this machine with no settings to change
# and no cross-site header, digest login for the stream, no event command and no camera file nobody installed.
# motion.conf and its camera files (camera lines, conf.d) hold the stream login, so they are root:motion 640.
# Restarted; if motion does not come back, the old files are put back.
mof=/etc/motion/motion.conf
if [[ -f $mof ]]; then
  mofs=("$mof"); while IFS= read -r c; do [[ -f $c ]] && mofs+=("$c"); done < <(awk 'tolower($1)=="camera"{print $2}' "$mof")
  for f in /etc/motion/conf.d/*.conf; do [[ -f $f ]] && mofs+=("$f"); done
  mo_bad=()
  for f in "${mofs[@]}"; do cmp -s <(motion_stream "$f") "$f" || mo_bad+=("$f"); done
  if (( ${#mo_bad[@]} == 0 )); then ok "motion: web control local only with no settings, digest stream login, no unknown event program or hidden camera"
  else
    for f in "${mo_bad[@]}"; do
      diff <(grep -Ev '^[[:space:]]*([#;]|$)' "$f") <(motion_stream "$f" | grep -Ev '^[[:space:]]*([#;]|$)') | grep -E '^<' |
        sed -E 's/^< //; s/^(stream_authentication[[:space:]]+[^:]*:).*/\1(hidden)/' | while IFS= read -r l; do report "motion $f: $l"; done
    done
    mo_fix() {
      local f; conf_begin motion "${mo_bad[@]}" || return 1
      for f in "${mo_bad[@]}"; do edit_file_with "$f" motion_stream "$f" || { conf_back; return 1; }; done
      conf_end 2
    }
    if [[ ${MOTION_FIX:-yes} == [Nn][Oo] ]]; then report "motion settings left (MOTION_FIX=no)"
    elif forensics_gate "edit the motion settings"; then fix "motion settings in ${mo_bad[*]} (restarted; put back if it does not start)" mo_fix; fi
  fi
  for f in "${mofs[@]}"; do
    m=$(stat -Lc %a "$f"); (( 8#$m & 8#037 )) || continue
    if getent group motion >/dev/null; then fix "$f: root:motion 640 (was $m; it holds the stream login)" eval 'chown root:motion "$f" && chmod 640 "$f"'
    else fix "chmod 640 $f (was $m)" chmod 640 "$f"; fi
  done
fi

section "Murmur (Mumble server) settings (MURMUR_FIX)"
# murmur_stream in lib/common.sh has the rules: no ping answers, user and message limits, the control interface on
# loopback with a write secret, no public server list, the ban on repeated failures on. The file holds the server
# password, so it is root:mumble-server 640. Restarted; if Murmur does not come back, the old file is put back.
mmf=/etc/mumble-server.ini
if [[ -f $mmf ]]; then
  mmsec=$(grep -Ei '^[[:space:]]*icesecretwrite[[:space:]]*=[[:space:]]*[^[:space:]]' "$mmf" | head -1 | sed -E 's/^[^=]*=[[:space:]]*//')
  [[ -n $mmsec ]] || mmsec=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
  if cmp -s <(murmur_stream "$mmf" "$mmsec") "$mmf"; then ok "murmur: no ping answers, limits, Ice on loopback with a secret, not on the public list, autoban on"
  else
    diff <(grep -Ev '^[[:space:]]*([#;]|$)' "$mmf") <(murmur_stream "$mmf" "$mmsec" | grep -Ev '^[[:space:]]*([#;]|$)') | grep -E '^<' |
      sed -E 's/^< //; s/^(icesecret[a-z]*=).*/\1(hidden)/I' | while IFS= read -r l; do report "murmur: $l"; done
    mm_fix() {
      conf_begin mumble-server "$mmf" || return 1
      edit_file_with "$mmf" murmur_stream "$mmf" "$mmsec" || { conf_back; return 1; }
      conf_end 2
    }
    if [[ ${MURMUR_FIX:-yes} == [Nn][Oo] ]]; then report "murmur settings left (MURMUR_FIX=no)"
    elif forensics_gate "edit $mmf"; then fix "murmur settings in $mmf (restarted; put back if it does not start)" mm_fix; fi
  fi
  m=$(stat -Lc %a "$mmf")
  if (( 8#$m & 8#037 )); then
    if getent group mumble-server >/dev/null; then fix "$mmf: root:mumble-server 640 (was $m; it holds the server password)" eval 'chown root:mumble-server "$mmf" && chmod 640 "$mmf"'
    else fix "chmod 640 $mmf (was $m)" chmod 640 "$mmf"; fi
  fi
fi

section "Prosody chat server settings (PROSODY_FIX)"
# prosody_stream in lib/common.sh has the rules: no registration from a client, encrypted client and server links,
# no password over an unencrypted link. The private keys it names (and those in /etc/prosody/certs) become
# root:prosody 640. prosodyctl must accept the result and the service must come back, or the old files are put back.
# A host (or the global part) with authentication = "anonymous" lets anybody in without an account: that line is commented
# out (the host then takes the global setting) unless the README names the host or anonymous chat logins (readme_says),
# keeps the file (readme_kept), or Jitsi Meet is set up here (it lets its guests in this way on purpose).
if [[ -f /etc/prosody/prosody.cfg.lua ]]; then
  pr_files=(/etc/prosody/prosody.cfg.lua); for f in /etc/prosody/conf.d/*.lua /etc/prosody/conf.avail/*.lua; do [[ -f $f ]] && pr_files+=("$f"); done
  pr_chg=(); pr_cert=yes; pr_anon_off=""; declare -gA pr_anon=()
  pr_stream() { prosody_anon_stream "$1" "${pr_anon[$1]:-}" | prosody_stream /dev/stdin "$2" "$3"; }
  if prosody_active "${pr_files[@]}" | grep -qiE 'jitsi|jicofo|"focus[.@]'; then
    prosody_active "${pr_files[@]}" | grep -qE '^[[:space:]]*authentication[[:space:]]*=[[:space:]]*"anonymous"' &&
      report "prosody: guests need no account (authentication = \"anonymous\"), kept because Jitsi Meet is set up here - check the README"
  elif readme_says 'anonymous|without (an? )?(account|password)' 'chat|xmpp|jabber|prosody|messag|conference|guest'; then
    prosody_active "${pr_files[@]}" | grep -qE '^[[:space:]]*authentication[[:space:]]*=[[:space:]]*"anonymous"' &&
      info "prosody: guests without an account (authentication = \"anonymous\") stay - the README names anonymous logins"
  else
    for f in "${pr_files[@]}"; do
      while IFS=$'\t' read -r n h; do
        if readme_kept "$f"; then info "prosody $f: authentication = \"anonymous\" stays, $REPLY names the file"; continue; fi
        if [[ -n $h ]] && readme_says "(^|[^a-z0-9.-])${h//./[.]}([^a-z0-9-]|\$)"; then info "prosody: guests without an account on $h stay - the README names that host"; continue; fi
        pr_anon[$f]+=" $n"; pr_anon_off+="${pr_anon_off:+, }${h:-the global part} ($f)"
        report "prosody $f: ${h:-the global part} lets anybody in without an account (authentication = \"anonymous\") and the README names neither the host nor anonymous logins"
      done < <(prosody_anon "$f")
    done
  fi
  if ! prosody_cert "${pr_files[@]}"; then pr_cert=no
    for f in "${pr_files[@]}"; do m=""; [[ $f == /etc/prosody/prosody.cfg.lua ]] && m=main; cmp -s <(prosody_stream "$f" "$m") <(prosody_stream "$f" "$m" no) || {
      report "prosody: links may stay unencrypted (c2s_require_encryption, s2s_require_encryption), because there is no certificate yet and nobody could log in - get one ('prosodyctl cert generate NAME' makes one), then run this again"; break; }; done; fi
  for f in "${pr_files[@]}"; do
    m=""; [[ $f == /etc/prosody/prosody.cfg.lua ]] && m=main
    cmp -s <(pr_stream "$f" "$m" $pr_cert) "$f" || { pr_chg+=("$f"); diff "$f" <(pr_stream "$f" "$m" $pr_cert) | grep -E '^>' | while IFS= read -r l; do report "prosody $f: ${l#> }"; done; }
  done
  if (( ${#pr_chg[@]} == 0 )); then ok "prosody: no client registration, encrypted links, no plain-text passwords, no guests the README does not name"
  else
    pr_fix() {
      local f m; conf_begin prosody "${pr_chg[@]}" || return 1
      for f in "${pr_chg[@]}"; do m=""; [[ $f == /etc/prosody/prosody.cfg.lua ]] && m=main; edit_file_with "$f" pr_stream "$f" "$m" $pr_cert || { conf_back; return 1; }; done
      if command -v prosodyctl >/dev/null && prosodyctl check config 2>&1 | grep -qi "couldn't load\|syntax error\|unexpected symbol\|error loading"; then
        conf_back "prosodyctl did not accept the new settings - old files put back"; return 1
      fi
      conf_end 2
    }
    if [[ ${PROSODY_FIX:-yes} == [Nn][Oo] ]]; then report "prosody settings left (PROSODY_FIX=no)"
    elif forensics_gate "edit prosody config"; then fix "prosody settings in ${pr_chg[*]}${pr_anon_off:+; guests without an account (authentication = \"anonymous\") off for: $pr_anon_off} (checked with prosodyctl, restarted; put back if it does not start)" pr_fix; fi
  fi
  # Private keys: only root and the prosody group may read them.
  pr_keys() {
    { grep -hoE '^[[:space:]]*key[[:space:]]*=[[:space:]]*"[^"]+"' "${pr_files[@]}" 2>/dev/null | sed -E 's/.*"([^"]+)".*/\1/'
      ls /etc/prosody/certs/*.key 2>/dev/null; } | while IFS= read -r k; do readlink -f -- "$k"; done | sort -u
  }
  while IFS= read -r k; do
    [[ -f $k ]] || continue
    m=$(stat -Lc %a "$k"); g=$(stat -Lc %G "$k")
    if (( 8#$m & 8#137 )) || [[ $g != prosody && $g != root && $g != ssl-cert ]]; then
      if [[ $g == ssl-cert ]]; then fix "prosody key $k: root:ssl-cert 640, the group other services read it through (was $m)" pr_key_mode "$k" ssl-cert
      else fix "prosody key $k: root:prosody 640 (was $m, group $g)" pr_key_mode "$k"; fi
    fi
  done < <(pr_keys)
fi

section "apt-cacher-ng settings (ACNG_FIX)"
# acng_stream / acng_backends_stream in lib/common.sh have the rules (no tunnels, only its own documentation published,
# only Debian mirrors upstream). security.conf holds the admin password, so only apt-cacher-ng and root may read it.
# The service is restarted after the edit; if it does not come back, the old files are put back.
if [[ -d /etc/apt-cacher-ng ]] && { command -v apt-cacher-ng >/dev/null 2>&1 || [[ -x /usr/sbin/apt-cacher-ng ]]; }; then
  ac_chg=()
  for f in /etc/apt-cacher-ng/*.conf; do
    [[ -f $f && $f != */security.conf ]] || continue
    cmp -s <(acng_stream "$f") "$f" || { ac_chg+=("$f"); diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <(acng_stream "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | while IFS= read -r l; do report "apt-cacher-ng $f: ${l#< }"; done; }
  done
  acb=/etc/apt-cacher-ng/backends_debian
  [[ -f $acb ]] && ! cmp -s <(acng_backends_stream "$acb") "$acb" && { ac_chg+=("$acb"); report "apt-cacher-ng: $acb names a mirror outside debian.org (ACNG_MIRRORS_KEEP)"; }
  ac_fix() {
    local f; conf_begin apt-cacher-ng "${ac_chg[@]}" || return 1
    for f in "${ac_chg[@]}"; do
      if [[ $f == "$acb" ]]; then edit_file_with "$f" acng_backends_stream "$f" || { conf_back; return 1; }
      else edit_file_with "$f" acng_stream "$f" || { conf_back; return 1; }; fi
    done
    conf_end 2
  }
  if (( ${#ac_chg[@]} == 0 )); then ok "apt-cacher-ng: no tunnels, only its own documentation published, Debian mirrors only"
  elif [[ ${ACNG_FIX:-yes} == [Nn][Oo] ]]; then report "apt-cacher-ng settings left (ACNG_FIX=no)"
  elif forensics_gate "edit apt-cacher-ng settings"; then fix "apt-cacher-ng settings in ${ac_chg[*]} (restarted; put back if it does not start)" ac_fix; fi
  acs=/etc/apt-cacher-ng/security.conf
  if [[ -f $acs ]]; then
    m=$(stat -Lc %a "$acs"); o=$(stat -Lc %U "$acs")
    if (( 8#$m & 8#077 )) || [[ $o != apt-cacher-ng && $o != root ]]; then
      fix "security.conf readable only by apt-cacher-ng and root (was $o, mode $m)" sh -c "chown apt-cacher-ng:apt-cacher-ng '$acs' 2>/dev/null || chown root:root '$acs'; chmod 600 '$acs'"
    else ok "security.conf mode $m owner $o"; fi
  fi
  for f in /etc/apt-cacher-ng/*.conf; do [[ -f $f ]] || continue; m=$(stat -Lc %a "$f"); (( 8#$m & 8#002 )) && fix "chmod o-w $f (was $m)" chmod o-w "$f"; done
fi

section "journald keeps its logs (Storage=none)"
# journald.conf or a drop-in with Storage=none throws every log away (nothing on disk, nothing forwarded): it goes to
# persistent (CIS 6.2.1.x keeps the journal on disk). Other Storage values and settings stay; JOURNALD_FIX=no reports only.
# MaxLevelStore / MaxLevelSyslog set to err or stricter drops every log-in and sudo message: back to the default (debug).
jd_bad=()
for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
  [[ -f $f ]] && grep -Eiq '^[[:space:]]*(Storage[[:space:]]*=[[:space:]]*none|MaxLevel(Store|Syslog)[[:space:]]*=[[:space:]]*(emerg|alert|crit|err|[0-3]))[[:space:]]*$' "$f" && jd_bad+=("$f")
done
if (( ${#jd_bad[@]} == 0 )); then ok "journald keeps its logs (no Storage=none)"
elif [[ ${JOURNALD_FIX:-yes} == [Nn][Oo] ]]; then report "journald throws logs away (Storage=none or MaxLevel) in ${jd_bad[*]} (JOURNALD_FIX=no)"
else
  jd_fix() {
    local f; for f in "${jd_bad[@]}"; do safe_sed "$f" true 's/^[[:space:]]*[Ss]torage[[:space:]]*=[[:space:]]*[Nn][Oo][Nn][Ee][[:space:]]*$/Storage=persistent/; s/^([[:space:]]*MaxLevel(Store|Syslog)[[:space:]]*=[[:space:]]*(emerg|alert|crit|err|[0-3])[[:space:]]*)$/# disabled by cp scripts: \1/' || return 1; done
    mkdir -p /var/log/journal; systemctl restart systemd-journald 2>/dev/null || true
  }
  fix "journald keeps its logs again in ${jd_bad[*]} (Storage=none or a MaxLevel filter threw them away)" jd_fix
fi

section "rsyslog settings (RSYSLOG_FIX)"
rsf=(); for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do [[ -f $f ]] && rsf+=("$f"); done
if (( ${#rsf[@]} )) && command -v rsyslogd >/dev/null; then
  rs_chg=()
  for f in "${rsf[@]}"; do
    d=$(diff <(rsyslog_stream "$f") "$f" | grep -c '^>'); (( d )) && { rs_chg+=("$f"); report "$f: $d rsyslog setting(s) to change (file/dir create modes, control characters, AllowedSender)"; }
  done
  if [[ -z $RSYSLOG_ALLOWED_SENDERS ]] && grep -qiE '^[[:space:]]*(\$(InputTCPServerRun|UDPServerRun)|input\(type="im(tcp|udp)")' "${rsf[@]}" 2>/dev/null &&
     ! grep -qiE '^[[:space:]]*\$AllowedSender' "${rsf[@]}" 2>/dev/null; then
    report "rsyslog receives logs from the network and no \$AllowedSender limits who may send - set RSYSLOG_ALLOWED_SENDERS from the README"
  fi
  rsc_fix() {
    local f; conf_begin rsyslog "${rs_chg[@]}" || return 1
    for f in "${rs_chg[@]}"; do edit_file_with "$f" rsyslog_stream "$f" || { conf_back; return 1; }; done
    if ! rsyslogd -N1 >/dev/null 2>&1; then conf_back "rsyslogd -N1 failed after the edit - files restored"; return 1; fi
    conf_end 1
  }
  if (( ${#rs_chg[@]} )); then
    if [[ ${RSYSLOG_FIX:-yes} == [Nn][Oo] ]]; then report "rsyslog settings left (RSYSLOG_FIX=no)"
    elif forensics_gate "edit rsyslog settings"; then fix "rsyslog settings in ${rs_chg[*]} (rsyslogd -N1 checked)" rsc_fix; fi
  else ok "rsyslog: create modes, control characters and AllowedSender as they should be"; fi
  for f in "${rsf[@]}"; do m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
fi

section "xrdp settings (XRDP_FIX)"
# xrdp.ini(5) and sesman.ini(5): connections encrypted with TLS (security_layer rdp -> tls), high encryption, TLS 1.2
# and 1.3 only; the session manager only on the loopback address, no root logins, at most 3 password tries, a
# disconnected session closed within an hour; with XRDP_GROUP (the README's group) only its members get a session
# (TerminalServerUsers, AlwaysGroupCheck=true). xrdp is restarted, and the files come back if it does not start.
if [[ -f /etc/xrdp/xrdp.ini || -f /etc/xrdp/sesman.ini ]]; then
  xi=/etc/xrdp/xrdp.ini; si=/etc/xrdp/sesman.ini; xs=(); ss=()
  # xrdp reads section and key names in any case, and true, yes, on or a number but 0 as yes.
  iget() { ini_get_ci "$1" "$2" "$3"; }
  xon() { [[ ${1,,} =~ ^(true|yes|on|0*[1-9][0-9]*)$ ]]; }
  if [[ -f $xi ]]; then
    if [[ $(iget $xi Globals security_layer | tr 'A-Z' 'a-z') == rdp ]]; then
      # tls only works when xrdp can read its certificate's key (key_file, default /etc/xrdp/key.pem, often a link to
      # the snakeoil key that the ssl-cert group reads): otherwise every connection would be refused.
      xk=$(iget $xi Globals key_file); xk=${xk:-/etc/xrdp/key.pem}; xk=$(readlink -f "$xk" 2>/dev/null || echo "$xk")
      xu=root; id xrdp >/dev/null 2>&1 && xu=xrdp
      if [[ -f $xk ]] && { [[ $xu == root ]] || ! command -v runuser >/dev/null || runuser -u "$xu" -- test -r "$xk"; }; then
        xs+=("Globals|security_layer|tls")
      else
        xs+=("Globals|security_layer|negotiate")
        report "xrdp: account $xu cannot read the TLS key $xk, so security_layer becomes negotiate (TLS when the client offers it), not tls"
      fi
    fi
    case $(iget $xi Globals crypt_level | tr 'A-Z' 'a-z') in none|low|medium|client) xs+=("Globals|crypt_level|high") ;; esac
    sp=$(iget $xi Globals ssl_protocols); [[ -n $sp && $sp =~ (SSLv[23]|TLSv1(,|$|[[:space:]]|\.1)) ]] && xs+=("Globals|ssl_protocols|TLSv1.2, TLSv1.3")
  fi
  if [[ -f $si ]]; then
    # the session manager's own port (ListenPort, 3350): it stays where it is when the config opens that port (listen_stays)
    la=$(iget $si Globals ListenAddress); lp=$(iget $si Globals ListenPort); [[ $lp =~ ^[0-9]+$ ]] || lp=3350
    [[ -n $la && ! $la =~ ^(127\.0\.0\.1|::1|localhost)$ ]] && ! listen_stays "xrdp-sesman" "$lp" ListenAddress "$si" && ss+=("Globals|ListenAddress|127.0.0.1")
    xon "$(iget $si Security AllowRootLogin)" && ss+=("Security|AllowRootLogin|false")
    mr=$(iget $si Security MaxLoginRetry); [[ $mr =~ ^[0-9]+$ ]] && (( mr == 0 || mr > 3 )) && ss+=("Security|MaxLoginRetry|3")
    if [[ -n $XRDP_GROUP ]]; then
      [[ $(iget $si Security TerminalServerUsers) == "$XRDP_GROUP" ]] || ss+=("Security|TerminalServerUsers|$XRDP_GROUP")
      xon "$(iget $si Security AlwaysGroupCheck)" || ss+=("Security|AlwaysGroupCheck|true")
      getent group "$XRDP_GROUP" >/dev/null || report "XRDP_GROUP $XRDP_GROUP does not exist yet (GROUPS_CREATE makes it in 10-users.sh)"
    fi
    dt=$(iget $si Sessions DisconnectedTimeLimit); [[ $dt =~ ^[0-9]+$ ]] && (( dt == 0 || dt > 3600 )) && ss+=("Sessions|DisconnectedTimeLimit|3600")
  fi
  env_ci() { local CP_INI_CI=1; "$@"; }
  xr_fix() {
    conf_begin "xrdp-sesman xrdp" "$xi" "$si" || return 1
    (( ${#xs[@]} )) && { edit_file_with "$xi" env_ci ini_set_stream "$xi" "${xs[@]}" || { conf_back; return 1; }; }
    (( ${#ss[@]} )) && { edit_file_with "$si" env_ci ini_set_stream "$si" "${ss[@]}" || { conf_back; return 1; }; }
    conf_end 1
  }
  if (( ${#xs[@]} + ${#ss[@]} )); then
    if [[ ${XRDP_FIX:-yes} == [Nn][Oo] ]]; then report "xrdp settings left (XRDP_FIX=no): ${xs[*]} ${ss[*]}"
    else fix "xrdp: ${xs[*]} ${ss[*]} (xrdp restarted)" xr_fix; fi
  else ok "xrdp: TLS, high encryption, TLS 1.2+, sesman on loopback, no root, at most 3 tries"; fi
  for f in "$xi" "$si"; do [[ -f $f ]] || continue; m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  [[ -z $XRDP_GROUP ]] && info "XRDP_GROUP is not set - if the README names who may start remote desktop sessions, set it (TerminalServerUsers)"
fi

section "OpenDKIM settings (OPENDKIM_FIX)"
# opendkim.conf(5): runs as its own account, files it makes not usable by others (UMask 007), signs with rsa-sha256,
# refuses keys under 1024 bits and key files others can read, no version header in signed mail, and InternalHosts
# for every address replaced by the README's networks (OPENDKIM_INTERNAL). The config is checked with opendkim -n,
# opendkim restarted, and the file comes back if it does not start. Key folders and key files: owner only.
if [[ -f /etc/opendkim.conf ]] && command -v opendkim >/dev/null; then
  od=/etc/opendkim.conf; od_svc=""; id opendkim >/dev/null 2>&1 && od_svc=opendkim
  awk '!/^[ \t]*#/ && tolower($1)=="internalhosts" && $2 ~ /^(0\.0\.0\.0\/0|::\/0|0\/0|any)$/' "$od" | grep -q . && [[ -z ${OPENDKIM_INTERNAL:-} ]] &&
    report "$od: InternalHosts lets every address have its mail signed - set OPENDKIM_INTERNAL to the README's network"
  # Postfix may come in by everybody's rights on the socket file: with UMask 007 mail would no longer be signed.
  od_keep=0; if [[ -n $od_svc ]] && milter_by_others "$od_svc" /etc && ! cmp -s <(opendkim_stream "$od" "$od_svc" "") <(opendkim_stream "$od" "$od_svc" "" 1); then
    od_keep=1; report "$od: every local account can use the filter's socket (UMask); Postfix comes in that way too, so it stays - usermod -aG $(id -gn "$od_svc") postfix, restart postfix, then run this again"; fi
  od_fix() {
    conf_begin opendkim "$od" || return 1
    edit_file_with "$od" opendkim_stream "$od" "$od_svc" "${OPENDKIM_INTERNAL:-}" $od_keep || { conf_back; return 1; }
    if ! opendkim -n -x "$od" >/dev/null 2>&1; then conf_back "opendkim -n refused the new settings - file restored"; return 1; fi
    conf_end 1
  }
  if ! diff -q <(opendkim_stream "$od" "$od_svc" "${OPENDKIM_INTERNAL:-}" $od_keep) "$od" >/dev/null; then
    if [[ ${OPENDKIM_FIX:-yes} == [Nn][Oo] ]]; then report "OpenDKIM settings left (OPENDKIM_FIX=no)"
    else fix "OpenDKIM: account, UMask, rsa-sha256, key size, safe keys, version header, InternalHosts in $od (checked, restarted)" od_fix; fi
  else ok "OpenDKIM: own account, UMask, rsa-sha256, 1024-bit keys, safe keys, no version header"; fi
  m=$(stat -Lc %a "$od"); (( 8#$m & 8#022 )) && fix "chmod go-w $od (was $m)" chmod go-w "$od"
  od_keys=(); while read -r k; do [[ -f $k ]] && od_keys+=("$k"); done < <(
    awk '!/^[ \t]*#/ && tolower($1)=="keyfile" { print $2 }' "$od"
    kt=$(awk '!/^[ \t]*#/ && tolower($1)=="keytable" { v=$2; sub(/^(refile|file):/, "", v); print v }' "$od")
    [[ -n $kt && -f $kt ]] && awk '!/^[ \t]*#/ { n = split($2, a, ":"); if (n >= 3) print a[3] }' "$kt")
  for d in /etc/dkimkeys /etc/opendkim/keys; do [[ -d $d ]] && for k in "$d"/*; do [[ -f $k ]] && od_keys+=("$k"); done; done
  # The daemon must still read its keys: its account (UserID, after the edit above) and that account's group.
  od_u=$(awk '!/^[ \t]*#/ && tolower($1)=="userid" { split($2, a, ":"); print a[1]; exit }' "$od"); od_u=${od_u:-$od_svc}
  od_g=""; [[ -n $od_u ]] && od_g=$(id -gn "$od_u" 2>/dev/null)
  od_reads() { [[ -z $od_u || $od_u == root ]] && return 0; command -v runuser >/dev/null || return 0
    if [[ -d $1 ]]; then runuser -u "$od_u" -- test -r "$1" -a -x "$1"; else runuser -u "$od_u" -- test -r "$1"; fi; }
  # od_perm PATH DIR|KEY: owner only, or owner + group read when the group is the daemon's own (root:opendkim 640/750);
  # a key the daemon reads neither as owner nor through its group (UserID changed from root, or a 644 key) is given to
  # the daemon's account first; a change that
  # takes the key from the daemon is put back.
  od_perm() {
    local f=$1 kind=$2 m g o gmask want before=0
    m=$(stat -Lc %a "$f"); g=$(stat -Lc %G "$f"); o=$(stat -Lc %U "$f")
    od_reads "$f" && before=1
    # The daemon reads it neither as owner nor through its group (only through "others", or not at all): make it the owner.
    if [[ -n $od_u && $od_u != root && $o != "$od_u" && $g != "$od_g" ]]; then chown "$od_u" "$f"; before=1; fi
    # Group read stays only when the daemon reads through its group: a file the daemon owns needs no group access.
    o=$(stat -Lc %U "$f"); gmask=0; [[ -n $od_g && $g == "$od_g" && $o != "$od_u" ]] && { [[ $kind == DIR ]] && gmask=5 || gmask=4; }
    want=$(printf '%o' $(( (8#$m & 8#700) | (8#$m & (gmask << 3)) )))
    [[ $want == "$m" ]] || chmod "$want" "$f"
    if (( before )) && ! od_reads "$f"; then chmod "$m" "$f"; chown "$o:$g" "$f"; echo "$od_u could no longer read $f - mode and owner put back"; return 1; fi
  }
  od_need() { # PATH DIR|KEY: is there anything for od_perm to do?
    local m g o gmask; m=$(stat -Lc %a "$1"); g=$(stat -Lc %G "$1"); o=$(stat -Lc %U "$1"); od_reads "$1" || return 0
    gmask=0; [[ -n $od_g && $g == "$od_g" && $o != "$od_u" ]] && { [[ $2 == DIR ]] && gmask=5 || gmask=4; }
    (( 8#$m & 8#077 & ~(gmask << 3) ))
  }
  for d in /etc/dkimkeys /etc/opendkim/keys; do [[ -d $d ]] || continue
    od_need "$d" DIR && fix "DKIM key folder $d: no access for others, group only the daemon's (was $(stat -Lc '%a %U:%G' "$d"))" od_perm "$d" DIR; done
  for k in $(printf '%s\n' "${od_keys[@]}" | sort -u); do
    [[ $k == *.txt ]] && continue   # the public half (DNS record) may be read
    od_need "$k" KEY && fix "DKIM private key $k: readable only by its owner and the daemon's group (was $(stat -Lc '%a %U:%G' "$k"))" od_perm "$k" KEY; done
fi

section "RabbitMQ settings (RABBITMQ_FIX)"
# rabbitmq.conf: the guest account only from this machine, the management page only on the loopback address unless
# RABBITMQ_MGMT_REMOTE=yes, no cross-site (CORS) origins for the management API, no definitions file from no package
# loaded at start, connections logged. rabbitmq-server is restarted, and the file comes back if it does not start.
# The files of conf.d and the old rabbitmq.config / advanced.config are read too.
rq_files=(); for f in /etc/rabbitmq/rabbitmq.conf /etc/rabbitmq/conf.d/*.conf /etc/rabbitmq/rabbitmq.config /etc/rabbitmq/advanced.config; do [[ -f $f ]] && rq_files+=("$f"); done
if (( ${#rq_files[@]} )); then
  rq_bad=""; rq_chg=(); rq_left=0
  while read -r p; do [[ -n $p ]] || continue; [[ -e $p ]] && is_pkg_file "$p" && continue; rq_bad+="$p"$'\n'
    report "RabbitMQ loads definitions (users, permissions) from $p at start - from no package; check it"; done < <(
    awk -F= '!/^[ \t]*#/ { k=$1; gsub(/[ \t]/, "", k); if (k == "load_definitions") { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v } }' "${rq_files[@]}" </dev/null)
  rq_stream() { if [[ $1 == *.config ]]; then rabbitmq_erl_stream "$1"; else rabbitmq_stream "$1" "${RABBITMQ_MGMT_REMOTE:-no}" "$rq_bad"; fi; }
  for f in "${rq_files[@]}"; do
    cmp -s <(rq_stream "$f") "$f" || { rq_chg+=("$f"); diff <(rq_stream "$f") "$f" | grep '^>' | while IFS= read -r l; do report "RabbitMQ: $f: ${l#> }"; done; }
    [[ $f == *.config ]] && tr -d ' \t\n' <"$f" | grep -q '{loopback_users,\[\]}' && cmp -s <(rq_stream "$f") "$f" && { rq_left=1; report "RabbitMQ: $f lets guest in from anywhere (loopback_users is empty) - put <<\"guest\">> in the list by hand"; }
  done
  rq_fix() {
    local f; conf_begin rabbitmq-server "${rq_chg[@]}" || return 1
    for f in "${rq_chg[@]}"; do edit_file_with "$f" rq_stream "$f" || { conf_back; return 1; }; done
    conf_end 3
  }
  if (( ${#rq_chg[@]} )); then
    if [[ ${RABBITMQ_FIX:-yes} == [Nn][Oo] ]]; then report "RabbitMQ settings left (RABBITMQ_FIX=no)"
    else fix "RabbitMQ: guest only from this machine, management on loopback, no CORS, unknown definitions, connection log in ${rq_chg[*]} (restarted)" rq_fix; fi
  elif (( ! rq_left )); then ok "RabbitMQ: guest only local, management not on every address, no CORS, connections logged"; fi
  for f in "${rq_files[@]}"; do m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
fi

section "BitlBee settings (BITLBEE_FIX)"
# bitlbee.conf(5): the gateway runs as its own account, no plain-text OperPassword, no Proxy unless BITLBEE_PROXY=yes,
# and AuthMode Open replaced by BITLBEE_AUTHMODE (the README's Registered or Closed; reported without it). The file
# is readable only by root and the bitlbee group, the saved accounts in /var/lib/bitlbee only by bitlbee. bitlbee is
# restarted, and the file comes back if it does not start.
bb=/etc/bitlbee/bitlbee.conf
if [[ -f $bb ]]; then
  bb_svc=""; id bitlbee >/dev/null 2>&1 && bb_svc=bitlbee
  awk '/^[ \t]*\[/ { c=tolower($0) } c ~ /settings/ && tolower($0) ~ /^[ \t]*authmode[ \t]*=[ \t]*open/' "$bb" | grep -q . && [[ -z ${BITLBEE_AUTHMODE:-} ]] &&
    report "$bb: AuthMode = Open lets anyone use the gateway - set BITLBEE_AUTHMODE (Registered or Closed) from the README"
  bb_fix() {
    conf_begin bitlbee "$bb" || return 1
    edit_file_with "$bb" bitlbee_stream "$bb" "$bb_svc" "${BITLBEE_AUTHMODE:-}" "${BITLBEE_PROXY:-no}" || { conf_back; return 1; }
    conf_end 1
  }
  if ! diff -q <(bitlbee_stream "$bb" "$bb_svc" "${BITLBEE_AUTHMODE:-}" "${BITLBEE_PROXY:-no}") "$bb" >/dev/null; then
    if [[ ${BITLBEE_FIX:-yes} == [Nn][Oo] ]]; then report "BitlBee settings left (BITLBEE_FIX=no)"
    else fix "BitlBee: own account, no plain OperPassword, no Proxy, AuthMode in $bb (restarted)" bb_fix; fi
  else ok "BitlBee: own account, no plain OperPassword, no Proxy"; fi
  m=$(stat -Lc %a "$bb"); (( 8#$m & 8#027 )) && fix "chmod 640 $bb (was $m; it holds passwords)" chmod 640 "$bb"
  if [[ -d /var/lib/bitlbee ]]; then
    m=$(stat -c %a /var/lib/bitlbee); (( 8#$m & 8#077 )) && fix "chmod 700 /var/lib/bitlbee (saved chat accounts, was $m)" chmod 700 /var/lib/bitlbee
    for f in /var/lib/bitlbee/*; do [[ -f $f ]] || continue; m=$(stat -Lc %a "$f"); (( 8#$m & 8#077 )) && fix "chmod 600 $f (was $m)" chmod 600 "$f"; done
  fi
fi

section "memcached settings (MEMCACHED_FIX)"
# memcached(1): only on 127.0.0.1 unless MEMCACHED_REMOTE=yes, no UDP port, no shutdown command. Restarted, and the
# file comes back if it does not start.
mcf=/etc/memcached.conf
if [[ -f $mcf ]]; then
  if ! diff -q <(memcached_conf_stream "$mcf" "${MEMCACHED_REMOTE:-no}") "$mcf" >/dev/null; then
    mc_fix() {
      conf_begin memcached "$mcf" || return 1
      edit_file_with "$mcf" memcached_conf_stream "$mcf" "${MEMCACHED_REMOTE:-no}" || { conf_back; return 1; }
      conf_end 1
    }
    if [[ ${MEMCACHED_FIX:-yes} == [Nn][Oo] ]]; then report "memcached settings left (MEMCACHED_FIX=no)"
    else fix "memcached: loopback only, no UDP, no shutdown command in $mcf (restarted)" mc_fix; fi
  else ok "memcached: loopback only, no UDP, no shutdown command"; fi
fi

section "nbd-server settings (NBD_FIX)"
# nbd-server(5): the server runs as its own account, does not hand every client the list of exports, runs no
# prerun/postrun program that no package installed, offers no system folder or file, and the README's read-only
# exports (NBD_READONLY_EXPORTS) are read-only; an authfile line for every address is commented out, and an image
# file anyone may write loses that. nbd-server is restarted, and the files come back if it does not start.
if [[ -f /etc/nbd-server/config ]]; then
  nb_main=/etc/nbd-server/config; nb_files=("$nb_main")
  nb_inc=$(awk -F= '/^[ \t]*includedir[ \t]*=/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "$nb_main")
  [[ -n $nb_inc && -d $nb_inc ]] && for f in "$nb_inc"/*; do [[ -f $f ]] && nb_files+=("$f"); done
  nb_svc=""; id nbd >/dev/null 2>&1 && nb_svc=nbd
  nb_acc=$nb_svc
  nb_bad=""
  while read -r l; do p=$(cmd_program "$l"); [[ $p == /* ]] || p=$(type -P -- "$p" || echo "$p")
    if [[ -e $p ]] && is_pkg_file "$p" && [[ -z $(prog_bad_why "" "$l") ]]; then [[ $l == /* ]] || info "nbd-server runs: $l (prerun/postrun, a packaged program) - check it"; continue; fi; nb_bad+="$l"$'\n'
    report "nbd-server runs: $l (prerun/postrun) - $p is from no package, or it opens a listener or downloads something"; done < <(awk '!/^[ \t]*[#;]/ && /^[ \t]*(pre|post)run[ \t]*=/ { v=$0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v); print v }' "${nb_files[@]}")
  # The exports that stay: with its own account the server must still reach them. A device belongs to a system group and
  # its mode is set at every start, so with one the account stays and is reported.
  nb_all=no
  nb_exports() { for f in "${nb_files[@]}"; do w=main; [[ $f == "$nb_main" ]] || w=part; nbd_stream "$f" "$w" "$nb_svc" "$nb_bad" "${NBD_READONLY_EXPORTS[*]}" $nb_all; done | nbd_exports /dev/stdin; }
  # The server ends at once when nothing is left to hand out.
  if [[ -n $(nbd_exports "${nb_files[@]}") && -z $(nb_exports) ]]; then
    nb_all=yes; report "nbd-server hands out nothing but folders of the system ($(nb_exports | cut -f2 | paste -sd' ' -)) - write the README's image into $nb_main, or switch the server off"; fi
  nb_root=0; grep -Eq '^[[:space:]]*user[[:space:]]*=[[:space:]]*root[[:space:]]*$' "$nb_main" && [[ -n $nb_svc ]] && nb_root=1
  if (( nb_root )) && l=$(nb_exports | cut -f2 | while IFS= read -r e; do [[ -b $e ]] && echo "$e"; done | paste -sd' ' -) && [[ -n $l ]]; then
    nb_svc=""; nb_root=0; report "nbd-server runs as root and stays so: it hands out the device(s) $l, which its own account cannot open - see user= in $nb_main"; fi
  nb_chg=(); for f in "${nb_files[@]}"; do
    w=main; [[ $f == "$nb_main" ]] || w=part
    diff -q <(nbd_stream "$f" "$w" "$nb_svc" "$nb_bad" "${NBD_READONLY_EXPORTS[*]}" $nb_all) "$f" >/dev/null || nb_chg+=("$f"); done
  # The lists of clients. One whose only entry is every address stays: without it nobody could connect.
  nb_auth=(); while IFS= read -r f; do
    if [[ ! -f $f ]]; then [[ $f == /etc/nbd-server/allow ]] || report "nbd-server: the authfile $f is not there, so every address may use its export"; continue; fi
    nb_auth+=("$f")
    if nbd_only_all "$f"; then report "nbd-server: $f lets every address in and names no other - write the README's machines there instead"
    elif ! cmp -s <(nbd_allow_stream "$f") "$f"; then nb_chg+=("$f"); fi
  done < <({ nb_exports | cut -f3 | grep '^/'; awk -F= '!/^[ \t]*[#;]/ && $1 ~ /^[ \t]*authfile[ \t]*$/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "$nb_main"; echo /etc/nbd-server/allow; } | sort -u)
  mapfile -t nb_keys < <(awk -F= '!/^[ \t]*[#;]/ && $1 ~ /^[ \t]*(keyfile|certfile|cacertfile)[ \t]*$/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "$nb_main")
  # When its own account cannot get at a file, only the account stays as it is; the other changes are still made.
  nb_fix() {
    nb_no=0; nb_try && return 0; (( nb_no )) || return 1
    echo "nbd-server stays root; the other settings are changed"; nb_svc=""; nb_root=0; nb_try
  }
  nb_try() {
    local f w e; conf_begin nbd-server "${nb_chg[@]}" || return 1
    for f in "${nb_chg[@]}"; do
      if in_list "$f" "${nb_auth[@]}"; then edit_file_with "$f" nbd_allow_stream "$f" || { conf_back; return 1; }
      else w=main; [[ $f == "$nb_main" ]] || w=part
        edit_file_with "$f" nbd_stream "$f" "$w" "$nb_svc" "$nb_bad" "${NBD_READONLY_EXPORTS[*]}" $nb_all || { conf_back; return 1; }; fi
    done
    if (( nb_root )); then
      # A list of clients the server cannot read lets everybody in, and it opens its key for each client.
      for e in "${nb_auth[@]}" "${nb_keys[@]}"; do [[ -f $e ]] || continue
        give_read "$nb_svc" "$e" || { nb_no=1; conf_back "the account $nb_svc cannot read $e - files restored"; return 1; }; done
      while IFS=$'\t' read -r w e _; do
        [[ -f $e ]] || continue
        give_read "$nb_svc" "$e" || { nb_no=1; conf_back "the account $nb_svc cannot read the export $e - files restored"; return 1; }
        [[ $w == ro ]] || ! command -v runuser >/dev/null || runuser -u "$nb_svc" -- test -w "$e" && continue
        conf_keep "$e"; [[ $(stat -Lc %G "$e") == root ]] && chgrp "$(id -gn "$nb_svc")" "$e"; chmod g+w "$e"
        runuser -u "$nb_svc" -- test -w "$e" || { nb_no=1; conf_back "the account $nb_svc cannot write the export $e - files restored"; return 1; }
      done < <(nb_exports)
    fi
    conf_end 1
  }
  if (( ${#nb_chg[@]} )); then
    if [[ ${NBD_FIX:-yes} == [Nn][Oo] ]]; then report "nbd-server settings left (NBD_FIX=no): ${nb_chg[*]}"
    else fix "nbd-server: root account, export list, unknown prerun/postrun, system exports, open authfile in ${nb_chg[*]} (restarted)" nb_fix; fi
  else ok "nbd-server: own account, no export list, no unknown prerun, no system export"; fi
  # Already its own account: a list of clients it cannot read lets everybody in.
  u=$(awk -F= '/^[ \t]*\[/ { g = tolower($0) ~ /generic/ } g && $1 ~ /^[ \t]*user[ \t]*$/ { v=$2; gsub(/[ \t]/, "", v); print v; exit }' "$nb_main")
  if [[ -n $u && $u != root && ${NBD_FIX:-yes} != [Nn][Oo] ]] && id "$u" >/dev/null 2>&1 && command -v runuser >/dev/null; then
    for f in "${nb_auth[@]}"; do runuser -u "$u" -- test -r "$f" || fix "$f: the account $u may read it (a list the server cannot read lets everybody in)" give_read "$u" "$f"; done; fi
  while read -r e; do [[ -f $e ]] || continue; m=$(stat -Lc %a "$e")
    # the server's own account may need the group's write access
    w=go; [[ -n $nb_acc && $(stat -Lc %G "$e") == "$(id -gn "$nb_acc")" ]] && w=o
    [[ $w == go ]] && (( 8#$m & 8#022 )) || (( 8#$m & 8#002 )) && fix "chmod $w-w $e (nbd export, was $m)" chmod "$w-w" "$e"
  done < <(awk -F= '!/^[ \t]*[#;]/ && $1 ~ /^[ \t]*exportname[ \t]*$/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "${nb_files[@]}")
  for f in "${nb_files[@]}"; do m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
fi

section "chrony settings (CHRONY_FIX)"
cr_files=(); for f in /etc/chrony/chrony.conf /etc/chrony.conf /etc/chrony/conf.d/*.conf /etc/chrony/sources.d/*.sources; do
  [[ -f $f && $f != *.dpkg-* ]] && cr_files+=("$f"); done
if (( ${#cr_files[@]} )) && command -v chronyd >/dev/null; then
  cr_user=""; id _chrony >/dev/null 2>&1 && cr_user=_chrony; [[ -z $cr_user ]] && id chrony >/dev/null 2>&1 && cr_user=chrony
  cr_changed=()
  for f in "${cr_files[@]}"; do
    d=$(diff <(chrony_stream "$f" "$cr_user") "$f" | grep -c '^>')
    (( d )) && { cr_changed+=("$f"); report "$f: $d chrony setting(s) to change (root user, outside chronyc access, local clock, allow all, unnamed server)"; }
    awk 'tolower($1) == "allow" { a = tolower($2) == "all" ? $3 : $2; if (a == "" || a ~ /^(0(\.0)*|::0?)\/0$/) print }' "$f" | grep -q . && (( ${#CHRONY_ALLOW[@]} == 0 )) &&
      report "$f answers NTP for every address (allow all) - set CHRONY_ALLOW to the README's networks"
    if (( ${#CHRONY_SERVERS[@]} == 0 )) && ! is_pkg_file "$f"; then
      awk 'tolower($1) ~ /^(server|pool|peer)$/ {print tolower($1), $2}' "$f" | while read -r k h; do
        report "$f (from no package): chrony $k $h - if the README does not name it, list the README's servers in CHRONY_SERVERS"; done
    fi
  done
  cr_fix() {
    local f; conf_begin "$(unit_exists chrony.service && echo chrony || echo chronyd)" "${cr_changed[@]}" || return 1
    for f in "${cr_changed[@]}"; do edit_file_with "$f" chrony_stream "$f" "$cr_user" || { conf_back; return 1; }; done
    for f in "${cr_miss[@]}"; do nl_end "${cr_files[0]}"; echo "$([[ $f == *pool.ntp.org ]] && echo pool || echo server) $f iburst" >>"${cr_files[0]}"; done
    if ! chronyd -p >/dev/null 2>&1; then conf_back "chronyd -p failed after the edit - files restored"; return 1; fi
    conf_end 1
  }
  # The README's own time servers that no file names yet: without them, commenting out the others would leave chrony no source.
  cr_miss=(); for h in "${CHRONY_SERVERS[@]}"; do
    awk -v h="$h" 'tolower($1) ~ /^(server|pool|peer)$/ && $2==h { f=1 } END { exit !f }' "${cr_files[@]}" || cr_miss+=("$h"); done
  if (( ${#cr_miss[@]} )); then report "chrony does not use the README's time server(s) ${cr_miss[*]}"; in_list "${cr_files[0]}" "${cr_changed[@]}" || cr_changed+=("${cr_files[0]}"); fi
  if (( ${#cr_changed[@]} )); then
    if [[ ${CHRONY_FIX:-yes} == [Nn][Oo] ]]; then report "chrony settings left (CHRONY_FIX=no)"
    elif forensics_gate "edit chrony settings"; then fix "fix chrony settings in ${cr_changed[*]} (chronyd -p checked)" cr_fix; fi
  else ok "chrony: own account, chronyc only from here, no local clock, no allow-all, no unnamed server"; fi
  for f in "${cr_files[@]}"; do m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  for k in /etc/chrony/chrony.keys /etc/chrony.keys; do
    [[ -f $k ]] || continue; m=$(stat -Lc %a "$k")
    (( 8#$m & 8#027 )) && fix "chmod u=rw,g=r,o= $k (was $m; chrony's keys are secret)" chmod 640 "$k"
  done
fi

section "dnsmasq settings (DNSMASQ_FIX)"
# a conf-file or conf-dir line of dnsmasq.conf that reads a file or folder from no package the README does not name (lib/common.sh)
[[ -f /etc/dnsmasq.conf && ${DNSMASQ_FIX:-yes} != [Nn][Oo] ]] && command -v dnsmasq >/dev/null &&
  include_lines dnsmasq "dnsmasq" /etc/dnsmasq.conf dnsmasq "dnsmasq --test -C /etc/dnsmasq.conf" "$DNSMASQ_WEAK_RE"
dm_files=(); for f in /etc/dnsmasq.conf /etc/dnsmasq.d/*; do [[ -f $f && $f != *.dpkg-* && $f != *~ ]] && dm_files+=("$f"); done
if (( ${#dm_files[@]} )) && command -v dnsmasq >/dev/null; then
  own=$(hostname -I 2>/dev/null); dm_changed=()
  for f in "${dm_files[@]}"; do
    bad=""; while IFS= read -r p; do [[ -n $p ]] || continue; is_pkg_file "${p//\"/}" || bad+="$p "; done < <(dnsmasq_progs "$f")
    if [[ -n $(diff <(dnsmasq_stream "$f" "$bad" "$own") "$f") ]]; then
      dm_changed+=("$f"); report "$f: $(diff <(dnsmasq_stream "$f" "$bad" "$own") "$f" | grep -c '^>') setting(s) to change (root user, log outside /var/log, unknown script, outside answer, TFTP root, upstream)"
    fi
    grep -qE '^[[:space:]]*tftp-root[[:space:]]*=[[:space:]]*/([[:space:]]*|,.*)$' "$f" && [[ -z ${DNSMASQ_TFTP_ROOT:-} ]] &&
      report "$f serves TFTP from / (the whole disk) - set DNSMASQ_TFTP_ROOT to the README's folder"
  done
  dm_fix() {
    local f bad; conf_begin dnsmasq "${dm_changed[@]}" || return 1
    for f in "${dm_changed[@]}"; do
      bad=""; while IFS= read -r p; do [[ -n $p ]] || continue; is_pkg_file "${p//\"/}" || bad+="$p "; done < <(dnsmasq_progs "$f")
      edit_file_with "$f" dnsmasq_stream "$f" "$bad" "$own" || { conf_back; return 1; }
    done
    if ! dnsmasq --test >/dev/null 2>&1; then conf_back "dnsmasq --test failed after the edit - files restored"; return 1; fi
    conf_end 1
  }
  if (( ${#dm_changed[@]} )); then
    if [[ ${DNSMASQ_FIX:-yes} == [Nn][Oo] ]]; then report "dnsmasq settings left (DNSMASQ_FIX=no)"
    elif forensics_gate "edit dnsmasq settings"; then fix "fix dnsmasq settings in ${dm_changed[*]} (dnsmasq --test checked)" dm_fix; fi
  else ok "dnsmasq: no root user, outside log, unknown script or outside answer"; fi
  for f in "${dm_files[@]}"; do m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  tr=$(awk -F= '/^[ \t]*tftp-root[ \t]*=/ {v=$2; sub(/,.*/,"",v); gsub(/[ \t]/,"",v)} END {print v}' "${dm_files[@]}")
  if [[ -n $tr && $tr != / && -d $tr ]] && (( 8#$(stat -Lc %a "$tr") & 8#022 )); then
    fix "chmod go-w $tr (dnsmasq's TFTP folder, was $(stat -Lc %a "$tr"))" chmod go-w "$tr"
  fi
fi

section "Firebird settings (FIREBIRD_FIX)"
# firebird_conf_stream, firebird_dbconf_stream and firebird_db_dirs in lib/common.sh (see there). firebird.conf loses
# write access for group and others. The server is restarted and both files put back if it does not come back.
FBD=/etc/firebird/3.0; FBC=$FBD/firebird.conf; FBDB=$FBD/databases.conf
if [[ -f $FBC && ${FIREBIRD_FIX,,} != no ]]; then
  fb_dirs=$(firebird_db_dirs "$FBDB"); fb_svc=$(systemctl list-unit-files 'firebird*.service' --no-legend 2>/dev/null | awk 'NR==1{print $1}')
  fb_same() { cmp -s <(firebird_conf_stream "$FBC" "$fb_dirs") "$FBC" && { [[ ! -f $FBDB ]] || cmp -s <(firebird_dbconf_stream "$FBDB") "$FBDB"; }; }
  if fb_same && ! (( 8#$(stat -Lc %a "$FBC") & 8#022 )); then ok "firebird: no legacy logins, wire encryption, no outside libraries or files, databases only in $fb_dirs"
  else
    diff <(firebird_conf_stream "$FBC" "$fb_dirs") "$FBC" | grep '^>' | while IFS= read -r l; do report "firebird: $FBC: ${l#> }"; done
    [[ -f $FBDB ]] && diff <(firebird_dbconf_stream "$FBDB") "$FBDB" | grep '^>' | while IFS= read -r l; do report "firebird: $FBDB: ${l#> }"; done
    fb_fix() {
      conf_begin "$fb_svc" "$FBC" "$FBDB" || return 1
      edit_file_with "$FBC" firebird_conf_stream "$FBC" "$fb_dirs" || { conf_back; return 1; }
      [[ -f $FBDB ]] && { edit_file_with "$FBDB" firebird_dbconf_stream "$FBDB" || { conf_back; return 1; }; }
      chmod go-w "$FBC"
      conf_end 3
    }
    if forensics_gate "edit Firebird's settings"; then fix "Firebird settings in $FBD (restarted; put back if it does not start)" fb_fix; fi
  fi
fi

section "MPD (MPD_FIX, MPD_MAX_CONNECTIONS, MPD_DEFAULT_PERMISSIONS)"
# mpd_conf_stream in lib/common.sh: no files outside the music folder through links, no zeroconf announcement, a
# connection limit, its own account instead of root, and read-only rights for clients without the password. mpd.conf
# can hold that password, so it loses read access for others. mpd is restarted and the file put back if it does not
# come back. Port, bind_to_address and password lines are never changed.
MC=/etc/mpd.conf
if [[ -f $MC && ${MPD_FIX,,} != no ]]; then
  if cmp -s <(mpd_conf_stream "$MC") "$MC" && ! (( 8#$(stat -Lc %a "$MC") & 8#007 )); then ok "mpd: no outside links, no zeroconf, connection limit, own account, read-only guests, file not readable by others"
  else
    diff <(mpd_conf_stream "$MC") "$MC" | grep '^>' | while IFS= read -r l; do report "mpd: $MC: ${l#> }"; done
    mp_fix() {
      conf_begin mpd "$MC" || return 1
      edit_file_with "$MC" mpd_conf_stream "$MC" || { conf_back; return 1; }
      chmod o-rwx "$MC"; id mpd >/dev/null 2>&1 && chgrp "$(id -gn mpd)" "$MC" 2>/dev/null; chmod g+r "$MC"
      conf_end 3
    }
    if forensics_gate "edit MPD's settings"; then fix "MPD settings in $MC (restarted; put back if it does not start)" mp_fix; fi
  fi
fi

section "tinc VPN settings (TINC_FIX, TINC_NODES)"
# tinc_harden in lib/common.sh, for each network folder in /etc/tinc. tinc@<net> (or tinc) is restarted when it ran,
# and the files put back if it does not come back.
tinc_restart_l() { # unit (empty: it did not run)
  [[ -n ${1:-} ]] || return 0
  systemctl restart "$1" 2>/dev/null; sleep 3; systemctl is-active --quiet "$1"
}
if [[ -d /etc/tinc && ${TINC_FIX,,} != no ]]; then
  for td in /etc/tinc /etc/tinc/*/; do
    td=${td%/}; [[ -f $td/tinc.conf ]] || continue
    # Asked before the edit: after a failed start the unit is not active, and must still be started again.
    tu=""; for u in "tinc@${td##*/}" tinc; do systemctl is-active --quiet "$u" 2>/dev/null && { tu=$u; break; }; done
    tinc_harden "$td" "tinc_restart_l $tu"
  done
fi

section "ser2net settings (SER2NET_FIX)"
# ser2net_harden in lib/common.sh: trace files, a control port open to the network, and (with SER2NET_PORTS)
# connections on ports the README does not name.
for f in /etc/ser2net.yaml /etc/ser2net/ser2net.yaml; do
  [[ ${SER2NET_FIX,,} != no && -f $f ]] && ser2net_harden "$f"
done

section "hitch TLS settings (HITCH_FIX)"
# hitch_harden in lib/common.sh for /etc/hitch/hitch.conf.
[[ ${HITCH_FIX,,} != no && -f /etc/hitch/hitch.conf ]] && hitch_harden /etc/hitch/hitch.conf

section "fail2ban settings (F2B_FIX, F2B_IGNOREIP, F2B_DESTEMAIL)"
# fail2ban_harden in lib/common.sh for /etc/fail2ban (jail.conf / fail2ban.conf stay: the package's files, which
# the .local and .d files override).
[[ ${F2B_FIX,,} != no ]] && fail2ban_harden

# dnsdist, collectd and apcupsd: lib/apps (module 110), the same code for Linux and FreeBSD.
section "tac_plus settings (TACPLUS_FIX, TACPLUS_USERS)"
# tacplus_harden in lib/common.sh: no "default authentication" for every account of this machine (unless a device user
# has no other login), no unknown authorization program, no user but TACPLUS_USERS (empty: reported), tac_plus.conf 600. tacacs_plus is
# restarted when it ran, and the file put back if it does not come back.
tacplus_restart_l() {
  [[ -n $tac_unit ]] || return 0
  systemctl restart "$tac_unit" 2>/dev/null; sleep 2; systemctl is-active --quiet "$tac_unit"
}
# Which unit runs is asked before the edit: after a failed start it is not active, and must still be started again.
tac_unit=""; for u in tacacs_plus tac_plus; do systemctl is-active --quiet "$u" 2>/dev/null && { tac_unit=$u; break; }; done
if [[ ${TACPLUS_FIX,,} != no ]]; then
  for tc in /etc/tacacs+/tac_plus.conf /etc/tac_plus.conf; do [[ -f $tc ]] && tacplus_harden "$tc" tacplus_restart_l; done
fi

section "NRPE (NRPE_FIX, NRPE_ALLOWED_HOSTS, NRPE_ARGS)"
# nrpe_cfg_stream in lib/common.sh over nrpe.cfg and every nrpe.d drop-in: no arguments from the caller, no $(...) in
# commands, no weak random seed, TLS 1.2 or newer, no allowed_hosts entry that lets any address in, and no command
# that runs what the caller sends. NRPE_OPTS in /etc/default/nagios-nrpe-server loses -n (no TLS). The files lose
# write access for group and others. nagios-nrpe-server is restarted and every file put back if it does not come back.
NC=/etc/nagios/nrpe.cfg
if [[ -f $NC && ${NRPE_FIX,,} != no ]]; then
  nr_files=("$NC"); for f in /etc/nagios/nrpe.d/*.cfg /etc/nagios/nrpe_local.cfg; do [[ -f $f ]] && nr_files+=("$f"); done
  nr_def=/etc/default/nagios-nrpe-server; nr_lan=no; svc_wanted nagios-nrpe-server nrpe && nr_lan=yes
  nr_stream() { if [[ $1 == "$nr_def" ]]; then sed -E '/^[[:space:]]*NRPE_OPTS=/{s/(["[:space:]=])-n([[:space:]"]|$)/\1\2/g; s/=" /="/}' "$1"
                elif [[ $1 == "$NC" ]]; then nrpe_cfg_stream "$1" 1 "$nr_lan"; [[ -z $nr_none ]] || echo "allowed_hosts=$nr_none"; else nrpe_cfg_stream "$1" 0 "$nr_lan"; fi; }
  # without an allowed_hosts line NRPE answers every address
  nr_none=""; if ! grep -hsE '^allowed_hosts=[^[:space:]]' "${nr_files[@]}" >/dev/null && ! grep -hsE '^[[:space:]]*allowed_hosts[[:space:]]*=' "$NC" >/dev/null; then
    nr_none="${NRPE_ALLOWED_HOSTS[*]}"; [[ -z $nr_none && $nr_lan == yes ]] && nr_none="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"; nr_none="127.0.0.1,::1${nr_none:+,${nr_none// /,}}"; fi
  [[ -f $nr_def ]] && nr_files+=("$nr_def")
  nr_bad=(); for f in "${nr_files[@]}"; do { ! cmp -s <(nr_stream "$f") "$f" || (( 8#$(stat -Lc %a "$f") & 8#022 )); } && nr_bad+=("$f"); done
  if (( ${#NRPE_ALLOWED_HOSTS[@]} == 0 )) && [[ $nr_lan == yes ]] && { [[ -n $nr_none ]] || grep -hsE '^[[:space:]]*allowed_hosts[[:space:]]*=' "${nr_files[@]}" | grep -qE '(=|,)[[:space:]]*((0\.0\.0\.0|::0?|\*)?(/0+)?|[0-9.]+/0*[1-7])[[:space:]]*(,|$)'; }; then
    end_warn "nrpe answered every address; now this machine and the private networks (10/8, 172.16/12, 192.168/16) - set NRPE_ALLOWED_HOSTS to the README's monitoring server"
  fi
  (( ${#NRPE_ALLOWED_HOSTS[@]} )) || report "nrpe: set NRPE_ALLOWED_HOSTS to the README's monitoring server(s); now only any-address entries are dropped"
  if (( ${#nr_bad[@]} == 0 )); then ok "nrpe: no caller arguments, no \$(...), TLS 1.2+, only listed hosts, files not writable by others"
  else
    for f in "${nr_bad[@]}"; do diff <(nr_stream "$f") "$f" | grep '^>' | while IFS= read -r l; do report "nrpe: $f: ${l#> }"; done; done
    nr_fix() {
      local f; conf_begin nagios-nrpe-server "${nr_bad[@]}" || return 1
      for f in "${nr_bad[@]}"; do edit_file_with "$f" nr_stream "$f" || { conf_back; return 1; }; chmod go-w "$f"; done
      conf_end 3
    }
    if forensics_gate "edit NRPE's settings"; then fix "NRPE settings in ${nr_bad[*]} (restarted; put back if it does not start)" nr_fix; fi
  fi
fi

section "Bacula file daemon (BACULA_FIX, BACULA_DIRECTORS, BACULA_MONITORS)"
# bacula_fd_stream in lib/common.sh: Director blocks the README does not list are commented out and its monitor gets
# Monitor = yes. bacula-fd.conf holds every director's password, so it loses read access for others (Debian ships it
# 640 root:bacula). bacula-fd -t must accept the file, and bacula-fd is restarted; the old file is put back otherwise.
BF=/etc/bacula/bacula-fd.conf
if [[ -f $BF && ${BACULA_FIX,,} != no ]]; then
  bf_dirs=$(awk 'tolower($0) ~ /^[ \t]*director[ \t]*\{/ {d=1} d && tolower($0) ~ /^[ \t]*name[ \t]*=/ {v=$0; sub(/^[^=]*=[ \t]*/,"",v); gsub(/[" \t]/,"",v); printf "%s ", v} /^[ \t]*\}/ {d=0}' "$BF")
  (( ${#BACULA_DIRECTORS[@]} )) || report "bacula-fd: directors allowed to connect: ${bf_dirs:-none}; set BACULA_DIRECTORS to the README's director(s) and monitor"
  if cmp -s <(bacula_fd_stream "$BF") "$BF" && ! (( 8#$(stat -Lc %a "$BF") & 8#007 )); then ok "bacula-fd: only the listed directors (${bf_dirs:-none}), file not readable by others"
  else
    diff <(bacula_fd_stream "$BF") "$BF" | grep '^>' | while IFS= read -r l; do report "bacula-fd: $BF: ${l#> }"; done
    bf_fix() {
      conf_begin bacula-fd "$BF" || return 1
      edit_file_with "$BF" bacula_fd_stream "$BF" || { conf_back; return 1; }
      chmod o-rwx "$BF"
      if command -v bacula-fd >/dev/null && ! bacula-fd -t -c "$BF" >/dev/null 2>&1; then conf_back "bacula-fd -t refused the new file - put back"; return 1; fi
      conf_end 3
    }
    if forensics_gate "edit bacula-fd's settings"; then fix "bacula-fd: only BACULA_DIRECTORS may connect, Monitor = yes for BACULA_MONITORS, $BF not readable by others (bacula-fd -t; restarted)" bf_fix; fi
  fi
fi

section "InfluxDB settings (INFLUXDB_FIX)"
# influx_conf_stream in lib/common.sh (see there); the file loses write access for group and others. influxdb is
# restarted and the file put back if it does not come back.
IX=/etc/influxdb/influxdb.conf
# With authentication on and no admin user, InfluxDB refuses everyone, so it is only switched on when there is one.
ix_admin() { # 0: an admin user exists; 1: none; 2: InfluxDB does not say
  local o p; p=$(ini_get_ci "$IX" http bind-address | tr -d '"'); p=${p##*:}; p=${p:-8086}
  if command -v influx >/dev/null; then o=$(timeout 15 influx -host 127.0.0.1 -port "$p" -execute 'SHOW USERS' 2>&1)
  else o=$(python3 -I -c 'import json,sys,urllib.request
r = json.load(urllib.request.urlopen("http://127.0.0.1:%s/query?q=SHOW%%20USERS" % sys.argv[1], timeout=10))["results"][0]
print("user admin"); [print(*map(str, v)) for s in r.get("series", []) for v in s.get("values", [])]' "$p" 2>&1); fi
  # an empty list is an empty answer or only the heading
  grep -Eiq '^[^[:space:]]+[[:space:]]+true$' <<<"$o" && return 0
  grep -Eiq 'error|refused|unable|failed|traceback|not found' <<<"$o" && return 2
  return 1
}
if [[ -f $IX && ${INFLUXDB_FIX,,} != no && ${INFLUXDB_AUTH,,} != no && $(ini_get_ci "$IX" http auth-enabled | tr 'A-Z' 'a-z') != true* ]]; then
  ix_admin; rc=$?
  if (( rc )); then
    INFLUXDB_AUTH=no
    if (( rc == 1 )); then end_warn "influxdb lets everyone in, and has no admin user, so authentication stays off - make one (CREATE USER name WITH PASSWORD '...' WITH ALL PRIVILEGES), give the clients a login, and run again"
    else end_warn "influxdb lets everyone in, and does not say whether it has an admin user (is it running?) - authentication stays off; run again when it runs"; fi
  else report "influxdb: authentication goes on - clients without a login are refused from now on (INFLUXDB_AUTH)"; fi
fi
if [[ -f $IX && ${INFLUXDB_FIX,,} != no ]]; then
  if cmp -s <(influx_conf_stream "$IX") "$IX" && ! (( 8#$(stat -Lc %a "$IX") & 8#022 )); then ok "influxdb: $([[ ${INFLUXDB_AUTH,,} == no ]] && echo "(authentication not judged)" || echo "authentication on"), no profiler, no Flux, requests logged, certificates checked"
  else
    diff <(influx_conf_stream "$IX") "$IX" | grep '^>' | while IFS= read -r l; do report "influxdb: $IX: ${l#> }"; done
    ix_fix() {
      conf_begin influxdb "$IX" || return 1
      edit_file_with "$IX" influx_conf_stream "$IX" || { conf_back; return 1; }
      chmod go-w "$IX"
      if command -v influxd >/dev/null && ! influxd config -config "$IX" >/dev/null 2>&1; then conf_back "influxd config refuses the new settings - file put back"; return 1; fi
      conf_end 3
    }
    if forensics_gate "edit InfluxDB's settings"; then fix "InfluxDB settings in $IX (restarted; put back if it does not start)" ix_fix; fi
  fi
fi

section "Gitea settings (GITEA_FIX)"
# gitea_ini_stream and gitea_template_stream in lib/common.sh (see there). gitea is restarted and every file put back
# if it does not come back.
GI=""; for f in /etc/gitea/app.ini /etc/gitea/conf/app.ini /var/lib/gitea/custom/conf/app.ini; do [[ -f $f ]] && { GI=$f; break; }; done
if [[ -n $GI && ${GITEA_FIX,,} != no ]]; then
  gt_tmpl=(); while IFS= read -r -d '' t; do ! cmp -s <(gitea_template_stream "$t") "$t" && ! is_pkg_file "$t" && gt_tmpl+=("$t"); done < <(
    find "$(dirname "$GI")/templates" "$(dirname "$(dirname "$GI")")/templates" /var/lib/gitea/custom/templates -name '*.tmpl' -type f -print0 2>/dev/null)
  if cmp -s <(gitea_ini_stream "$GI") "$GI" && (( ${#gt_tmpl[@]} == 0 )); then ok "gitea: installation locked, no sign-up, sign-in to view, no web hooks, no profiler, no outside scripts"
  else
    diff <(gitea_ini_stream "$GI") "$GI" | grep '^>' | while IFS= read -r l; do report "gitea: $GI: ${l#> }"; done
    for t in "${gt_tmpl[@]}"; do report "gitea: $t loads something from another server"; done
    gt_fix() {
      local t; conf_begin gitea "$GI" "${gt_tmpl[@]}" || return 1
      edit_file_with "$GI" gitea_ini_stream "$GI" || { conf_back; return 1; }
      for t in "${gt_tmpl[@]}"; do edit_file_with "$t" gitea_template_stream "$t" || { conf_back; return 1; }; done
      conf_end 3
    }
    if forensics_gate "edit Gitea's settings"; then fix "Gitea settings in $GI and its custom templates (restarted; put back if it does not start)" gt_fix; fi
  fi
fi

section "Netatalk (AFP) settings (NETATALK_FIX)"
# afp_conf_stream in lib/common.sh. netatalk is restarted and the old file put back if it does not come back.
AF=/etc/netatalk/afp.conf
if [[ -f $AF ]]; then
  if cmp -s <(afp_conf_stream "$AF") "$AF"; then ok "netatalk: no guest or plain-text login, no saved passwords, no admin group, no whole-disk volume"
  else
    diff <(afp_conf_stream "$AF") "$AF" | grep '^>' | while IFS= read -r l; do report "netatalk: $AF: ${l#> }"; done
    afp_fix() {
      conf_begin netatalk "$AF" || return 1
      edit_file_with "$AF" afp_conf_stream "$AF" || { conf_back; return 1; }
      conf_end 2
    }
    if [[ ${NETATALK_FIX,,} == no ]]; then report "netatalk settings left (NETATALK_FIX=no)"
    elif forensics_gate "edit $AF"; then fix "Netatalk settings in $AF (restarted; put back if it does not start)" afp_fix; fi
  fi
  grep -qiE '^[[:space:]]*hosts allow[[:space:]]*=' "$AF" || [[ -n $NETATALK_HOSTS_ALLOW ]] ||
    info "netatalk: no hosts allow - every address may connect; set NETATALK_HOSTS_ALLOW to the README's network"
  m=$(stat -Lc %a "$AF"); (( 8#$m & 8#022 )) && fix "chmod go-w $AF (was $m)" chmod go-w "$AF"
fi

section "PowerDNS Recursor settings (PDNS_FIX)"
# pdns_recursor_stream in lib/common.sh, for recursor.conf and the files of its include-dir. The Recursor is restarted
# and every file put back if it does not come back (rec_control ping). The include-dir loses write for others.
PR=/etc/powerdns/recursor.conf
if command -v pdns_recursor >/dev/null && PRY=$(recursor_yml "${PR%/*}"); then
  info "$PRY has the YAML form of version 5: module 110 reviews it when REQUIRED_SERVICES names pdns-recursor"
elif [[ -f $PR ]] && command -v pdns_recursor >/dev/null; then
  pr_files=("$PR"); prd=$(awk -F= '/^[ \t]*include-dir[ \t]*=/ {v=$2; gsub(/[ \t]/,"",v)} END {print v}' "$PR")
  [[ -n $prd && -d $prd ]] && for f in "$prd"/*.conf; do [[ -f $f ]] && pr_files+=("$f"); done
  pr_changed=(); for f in "${pr_files[@]}"; do
    pm=""; [[ $f == "$PR" ]] && pm=main
    if ! cmp -s <(pdns_recursor_stream "$f" $pm) "$f"; then pr_changed+=("$f")
      diff <(pdns_recursor_stream "$f" $pm) "$f" | grep '^>' | while IFS= read -r l; do report "pdns-recursor: $f: ${l#> }"; done; fi
  done
  pr_fix() {
    local f u; u=$(systemctl list-unit-files 'pdns-recursor*.service' --no-legend 2>/dev/null | awk 'NR==1{print $1}'); u=${u%.service}
    conf_begin "${u:-pdns-recursor}" "${pr_changed[@]}" || return 1
    for f in "${pr_changed[@]}"; do edit_file_with "$f" pdns_recursor_stream "$f" "$([[ $f == "$PR" ]] && echo main)" || { conf_back; return 1; }; done
    conf_end 3
  }
  # networks outside the private ranges that may still ask: the README decides
  while IFS= read -r l; do end_warn "pdns-recursor: allow-from still lets $l ask - compare it with the README"; done < <(
    for f in "${pr_files[@]}"; do pdns_recursor_stream "$f" "$([[ $f == "$PR" ]] && echo main)"; done | sed -nE 's/^[[:space:]]*allow-from[[:space:]]*\+?=//p' | tr ',' '\n' | tr -d ' \t' |
      grep -Ev '^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1|[fF][cdCD]|[fF][eE]80:|$)' | { [[ -n ${PDNS_ALLOW_FROM:-} ]] && grep -vxF -f <(tr -d ' ' <<<"$PDNS_ALLOW_FROM" | tr ',' '\n') || cat; } | sort -u)
  if (( ${#pr_changed[@]} == 0 )); then ok "pdns-recursor: local networks only, DNSSEC, quiet, no version, web page off or local, no outside forward"
  elif [[ ${PDNS_FIX,,} == no ]]; then report "pdns-recursor settings left (PDNS_FIX=no)"
  elif forensics_gate "edit the PowerDNS Recursor settings"; then fix "PowerDNS Recursor settings in ${pr_changed[*]} (restarted; put back if it does not come back)" pr_fix; fi
  for f in "${pr_files[@]}"; do m=$(stat -Lc %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  prs=${PR%/*}; if ! is_protected_path "$prs" && (( 8#$(stat -Lc %a "$prs") & 8#022 )); then
    fix "chmod go-w $prs (others could put a file in place of the settings, was $(stat -Lc %a "$prs"))" chmod go-w "$prs"
  fi
  if [[ -n $prd && -d $prd ]] && (( 8#$(stat -Lc %a "$prd") & 8#022 )); then
    fix "chmod go-w $prd (the Recursor reads every file in it, was $(stat -Lc %a "$prd"))" chmod go-w "$prd"
  fi
fi

# CUPS printer sharing (Browsing in cupsd.conf). READMEs go both ways: one needs printers shared with another PC,
# another says CUPS must not advertise printers. Option CUPS_BROWSING: "no" or "yes" from the README; "" leaves it.
section "uWSGI settings (UWSGI_FIX)"
# uWSGI app files in /etc/uwsgi/apps-enabled (lib/common.sh uwsgi_ini_stream): not as root, no raw-protocol TCP
# socket for other machines beside the app's HTTP socket, the stats server on this machine only, request logging on,
# no pythonpath in a folder anyone can write to, and no attach-daemon/exec/hook/cron program that looks like a backdoor
# (prog_bad_why; any other program from no package is only reported, it may be the app's own worker). uWSGI is
# restarted when it ran, and the files come back if an app that ran does not start. The settings folders lose write
# access for group and others; the app's own folder only for others (the app or its editors may write there by group).
if [[ -d /etc/uwsgi/apps-enabled ]]; then
  uw_files=(); for f in /etc/uwsgi/apps-enabled/*.ini; do [[ -f $f ]] && uw_files+=("$f"); done
  for f in /etc/uwsgi/apps-enabled/*.yaml /etc/uwsgi/apps-enabled/*.yml /etc/uwsgi/apps-enabled/*.xml /etc/uwsgi/apps-enabled/*.json; do
    [[ -f $f ]] || continue
    l=$(grep -EinH 'uid|gid|stats|socket|daemon|cron|exec|hook|mule|pythonpath' "$f" | cut -d: -f2- | tr -s ' \t' ' ' | paste -sd';' - | cut -c1-300)
    report "uWSGI app file $f is not checked (only .ini files are) - look for uid root, an open stats server or socket, and programs it starts: $l"
  done
  uw_runas=""; id www-data >/dev/null 2>&1 && uw_runas=www-data
  uw_bp=""; uw_bd=""; uw_kp=""; uw_left=0
  if (( ${#uw_files[@]} )); then
    while read -r p; do
      case $p in /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*) uw_bd+="$p " ;;
        *) [[ -d $p ]] && (( 8#$(stat -c %a "$p") & 8#002 )) && uw_bd+="$p " ;; esac
    done < <(awk "$UWSGI_AWK"' kv($0) && K ~ /^(pythonpath|python-path|pp)$/ { print V }' "${uw_files[@]}" </dev/null)
    while IFS=$'\t' read -r p v; do
      q=$p; [[ $q == */* ]] || q=$(command -v "$q" 2>/dev/null) || q=$p
      is_protected_path "$v" && continue
      uw_own=1; [[ -e $q ]] && is_pkg_file "$q" && uw_own=0
      why=$(prog_bad_why "$q" "$v")
      if [[ -n $why ]]; then uw_bp+="$v"$'\n'; report "uWSGI starts $q: $why"
      elif (( uw_own )); then report "uWSGI starts $q, from no package - read it; it stays (it may be the app's own)"; fi
    done < <(uwsgi_programs "${uw_files[@]}")
    # A web server here may reach the raw socket by this machine's own address: that port must keep listening there.
    while IFS=$'\t' read -r f p; do
      grep -RhosE "[][A-Za-z0-9_.:-]*:$p([^0-9]|\$)" /etc/nginx /etc/apache2 /etc/lighttpd /etc/haproxy /etc/caddy 2>/dev/null | grep -qvE '^(127\.|localhost:|\[::1\])' && uw_kp+="$p "
    done < <(uwsgi_raw_ports "${uw_files[@]}")
  fi
  uw_stream() { uwsgi_ini_stream "$1" "$uw_runas" "$uw_bp" "$uw_bd" "$uw_kp"; }
  uw_chg=(); for f in "${uw_files[@]}"; do cmp -s <(uw_stream "$f") "$f" || uw_chg+=("$f"); done
  for f in "${uw_files[@]}"; do
    while IFS=$'\t' read -r _ p; do uw_left=1
      report "$f: other machines can reach uWSGI's raw protocol on TCP port $p, and it may be how a web server reaches the app - bind it to 127.0.0.1 or a unix socket by hand if no other machine needs it"
    done < <(uwsgi_raw_ports <(uw_stream "$f"))
  done
  uw_alive() { local p; p=$(cat "/run/uwsgi/app/$1/pid" 2>/dev/null) && [[ -n $p ]] && kill -0 "$p" 2>/dev/null; }
  uw_fix() {
    local bak f n was=0 bad="" ran=(); bak=$(mktemp -d) || return 1
    systemctl is-active --quiet uwsgi 2>/dev/null && was=1
    for f in "${uw_files[@]}"; do n=$(basename "$f" .ini); uw_alive "$n" && ran+=("$n"); done
    files_save "$bak" "${uw_chg[@]}" || { rm -rf "$bak"; return 1; }
    for f in "${uw_chg[@]}"; do edit_file_with "$f" uw_stream "$f" || { files_back "$bak" "${uw_chg[@]}"; rm -rf "$bak"; return 1; }; done
    if (( was )); then
      systemctl restart uwsgi 2>/dev/null; sleep 3
      systemctl is-active --quiet uwsgi || bad=uwsgi
      for n in "${ran[@]}"; do uw_alive "$n" || bad+=" $n"; done
      if [[ -n $bad ]]; then
        files_back "$bak" "${uw_chg[@]}"; rm -rf "$bak"
        systemctl restart uwsgi 2>/dev/null; echo "uWSGI did not start with the new settings ($bad) - files restored"; return 1
      fi
    fi
    rm -rf "$bak"
  }
  if (( ${#uw_chg[@]} )); then
    if [[ ${UWSGI_FIX:-yes} == [Nn][Oo] ]]; then report "uWSGI settings left (UWSGI_FIX=no): ${uw_chg[*]}"
    else fix "uWSGI: root account, raw TCP socket, stats server, logging, writable pythonpath, backdoor programs in ${uw_chg[*]} (restarted when it ran)" uw_fix; fi
  elif (( ${#uw_files[@]} && ! uw_left )); then ok "uWSGI: not root, no raw TCP socket for other machines, no open stats server, logging on"; fi
  if [[ ${UWSGI_FIX:-yes} != [Nn][Oo] ]]; then
    uw_perm() { # mask path...
      local k=$1 p m; shift
      for p in "$@"; do
        p=$(readlink -f "$p") && [[ -e $p ]] || continue
        case $p in /|/usr|/usr/*|/bin|/sbin|/lib*|/srv|/opt|/var|/home|/tmp|/var/tmp) continue ;; esac
        m=$(stat -c %a "$p"); if (( 8#$m & 8#$k )); then
          if [[ $k == 022 ]]; then fix "chmod go-w $p (uWSGI settings, was $m)" chmod go-w "$p"; else fix "chmod o-w $p (uWSGI app code, was $m)" chmod o-w "$p"; fi
        fi
      done
    }
    uw_perm 022 /etc/uwsgi /etc/uwsgi/apps-enabled /etc/uwsgi/apps-available "${uw_files[@]}"
    uw_app=(); while read -r v; do [[ -n $v ]] || continue; uw_app+=("$v"); [[ -f $v ]] && uw_app+=("$(dirname "$v")"); done < <(awk "$UWSGI_AWK"' kv($0) && K ~ /^(wsgi-file|module-file|wsgi)$/ { print V }' "${uw_files[@]}" /dev/null 2>/dev/null </dev/null)
    uw_perm 002 "${uw_app[@]}"
  fi
fi

section "SpamAssassin and spamd settings (SPAMASSASSIN_FIX, SPAMD_ALLOWED_IPS)"
# Mail::SpamAssassin::Conf and spamd(1), lib/common.sh sa_cf_stream / spamd_default_stream: required_score at most 6
# (else the default 5.0), no trusted_networks of every address, no user rules, no whitelist_from/welcomelist_from (a
# forged From passes them), no loadplugin of a .pm file no package installed; spamd without --allow-tell, and with
# --allowed-ips of every address replaced by 127.0.0.1 plus SPAMD_ALLOWED_IPS (the README's mail gateway). Every
# edit must pass "spamassassin --lint" and spamd must start again, or the files come back. /etc/spamassassin loses
# group and other write.
if [[ -d /etc/spamassassin ]]; then
  sa_files=(); for f in /etc/spamassassin/*.cf /etc/spamassassin/*.pre; do [[ -f $f ]] && sa_files+=("$f"); done
  sa_bp=""
  while read -r pm; do [[ -n $pm ]] || continue; [[ -e $pm ]] && is_pkg_file "$pm" && continue; is_protected_path "$pm" && continue; sa_bp+="$pm "
    report "SpamAssassin loads the plugin $pm - from no package"; done < <(awk '!/^[ \t]*#/ && tolower($1) == "loadplugin" && NF >= 3 { print $3 }' "${sa_files[@]}" /dev/null 2>/dev/null </dev/null)
  sa_def=""; for f in /etc/default/spamd /etc/default/spamassassin; do [[ -f $f ]] && grep -q '^[[:space:]]*OPTIONS' "$f" && { sa_def=$f; break; }; done
  sa_svc=spamd; systemctl cat spamd >/dev/null 2>&1 || sa_svc=spamassassin
  sa_al=""; if (( ${#SPAMD_ALLOWED_IPS[@]} )); then sa_al=127.0.0.1; for a in "${SPAMD_ALLOWED_IPS[@]}"; do [[ $a == 127.0.0.1 ]] || sa_al+=",$a"; done; fi
  sa_br=$(sa_plugin_rules "$sa_bp" "${sa_files[@]}")
  sa_chg=(); for f in "${sa_files[@]}"; do diff -q <(sa_cf_stream "$f" "$sa_bp" "$sa_br") "$f" >/dev/null || sa_chg+=("$f"); done
  [[ -n $sa_def ]] && ! diff -q <(spamd_default_stream "$sa_def" "$sa_al") "$sa_def" >/dev/null && sa_chg+=("$sa_def")
  if [[ -n $sa_def ]] && grep -Eq '^[[:space:]]*OPTIONS.*(--allowed-ips|-A)[= ]*([^ "]*,)?0(\.0\.0\.0)?/0' "$sa_def" && [[ -z $sa_al ]]; then
    report "$sa_def: spamd answers every address (--allowed-ips 0.0.0.0/0) - set SPAMD_ALLOWED_IPS to the mail gateway(s) from the README"
  fi
  sa_write() { # plugins rules
    local f; for f in "${sa_chg[@]}"; do
      if [[ $f == "$sa_def" ]]; then edit_file_with "$f" spamd_default_stream "$f" "$sa_al" || return 1
      else edit_file_with "$f" sa_cf_stream "$f" "$1" "$2" || return 1; fi
    done
  }
  sa_lint() { ! command -v spamassassin >/dev/null || spamassassin --lint >/dev/null 2>&1; }
  sa_fix() {
    local bak was=0 lint=1; bak=$(mktemp -d) || return 1
    systemctl is-active --quiet "$sa_svc" 2>/dev/null && was=1
    sa_lint || lint=0   # already rejected before the edit: then lint says nothing about the edit
    files_save "$bak" "${sa_chg[@]}" || { rm -rf "$bak"; return 1; }
    sa_write "$sa_bp" "$sa_br" || { files_back "$bak" "${sa_chg[@]}"; rm -rf "$bak"; return 1; }
    if (( lint )) && ! sa_lint && [[ -n $sa_bp ]]; then
      # Other rules still need the plugin: everything else is fixed, and the plugin stays for a person to take out.
      files_back "$bak" "${sa_chg[@]}"; sa_write "" "" || { files_back "$bak" "${sa_chg[@]}"; rm -rf "$bak"; return 1; }; sa_left=1
    fi
    if (( lint )) && ! sa_lint; then
      files_back "$bak" "${sa_chg[@]}"; rm -rf "$bak"; echo "spamassassin --lint rejects the edited settings - files restored"; return 1
    fi
    if (( was )); then
      systemctl restart "$sa_svc" 2>/dev/null; sleep 2
      if ! systemctl is-active --quiet "$sa_svc"; then
        files_back "$bak" "${sa_chg[@]}"; rm -rf "$bak"
        systemctl restart "$sa_svc" 2>/dev/null; echo "spamd did not start with the new settings - files restored"; return 1
      fi
    fi
    rm -rf "$bak"
  }
  # What SpamAssassin itself reads from all its files (only asked when no unknown plugin would be loaded for it).
  # The library makes ~/.spamassassin; a throwaway home keeps look-only mode from leaving anything behind.
  sa_effective() { local h; h=$(mktemp -d) || return; HOME=$h timeout 60 perl -MMail::SpamAssassin -e 'my $s = Mail::SpamAssassin->new({local_tests_only => 1, dont_copy_prefs => 1, userprefs_filename => "/dev/null", userstate_dir => $ENV{HOME}, user_dir => $ENV{HOME}, home_dir_for_helpers => $ENV{HOME}}); $s->init(1); print $s->{conf}{required_score}, " ", ($s->{conf}{allow_user_rules} ? 1 : 0), "\n"' 2>/dev/null; rm -rf "$h"; }
  if (( ${#sa_chg[@]} )); then
    if [[ ${SPAMASSASSIN_FIX:-yes} == [Nn][Oo] ]]; then report "SpamAssassin settings left (SPAMASSASSIN_FIX=no): ${sa_chg[*]}"
    else
      sa_left=0; fix "SpamAssassin/spamd: spam score, trusted networks, user rules, welcome lists, unknown plugins, --allow-tell, open --allowed-ips in ${sa_chg[*]} ($sa_svc restarted when it ran)" sa_fix
      (( sa_left )) && end_warn "SpamAssassin STILL loads ${sa_bp% }: other rules need it, and --lint fails without it - take the loadplugin line and those rules out by hand"
    fi
  else
    read -r sa_score sa_ur < <(sa_effective); sa_score=${sa_score:-0}
    if awk -v s="$sa_score" 'BEGIN { exit !(s + 0 > 6) }'; then report "SpamAssassin: the score in effect is $sa_score, from a file outside /etc/spamassassin/*.cf - put required_score 5.0 in local.cf"
    elif [[ ${sa_ur:-0} == 1 ]]; then report "SpamAssassin: user rules are in effect, from a file outside /etc/spamassassin/*.cf"
    else ok "SpamAssassin/spamd: score, trusted networks, user rules, welcome lists, plugins and spamd options are safe"; fi
  fi
  if [[ ${SPAMASSASSIN_FIX:-yes} != [Nn][Oo] ]]; then
    for p in /etc/spamassassin "${sa_files[@]}"; do [[ -e $p && ! -L $p ]] || continue
      m=$(stat -c %a "$p"); (( 8#$m & 8#022 )) && fix "chmod go-w $p (SpamAssassin settings, was $m)" chmod go-w "$p"; done
  fi
fi

section "CUPS printer sharing"
CUPSD=/etc/cups/cupsd.conf
cups_browsing_set() { # yes|no
  local want=$1 v t; v=$([[ $want == yes ]] && echo Yes || echo No)
  t=$(mktemp) || return 1; backup_file "$CUPSD"
  if grep -qiE '^[[:space:]]*Browsing[[:space:]]' "$CUPSD"; then
    sed -E "s/^[[:space:]]*Browsing[[:space:]].*/Browsing $v/I" "$CUPSD" >"$t"
  else { cat "$CUPSD"; echo "Browsing $v"; } >"$t"; fi
  put_back "$t" "$CUPSD"
  [[ $want == no ]] && command -v cupsctl >/dev/null && cupsctl --no-share-printers >/dev/null 2>&1
  systemctl try-restart cups.service 2>/dev/null || true
  if [[ $want == no ]] && systemctl is-active -q cups-browsed 2>/dev/null; then disable_unit cups-browsed; fi
  return 0
}
if [[ -f $CUPSD ]]; then
  cur=$(awk 'tolower($1)=="browsing"{v=$2} END{print v}' "$CUPSD")
  case ${CUPS_BROWSING,,} in
    no|yes)
      want=${CUPS_BROWSING,,}
      if [[ ${cur,,} == "$want" || ( $want == yes && ${cur,,} == on ) || ( $want == no && ${cur,,} == off ) ]]; then ok "CUPS Browsing is ${cur} (README: $want)"
      elif ! is_apply; then would "set Browsing ${want^} in $CUPSD (was ${cur:-unset})"
      else fix "set Browsing ${want^} in $CUPSD (was ${cur:-unset})" cups_browsing_set "$want"; fi ;;
    *) info "CUPS Browsing is ${cur:-unset}; set CUPS_BROWSING to \"no\" or \"yes\" if the README says whether printers are shared" ;;
  esac
fi

section "CUPS settings (CUPS_HARDEN, CUPS_WEB_INTERFACE, CUPS_BACKEND_FIX)"
# cupsd.conf(5) and the CIS CUPS items: ServerTokens ProductOnly, LogLevel warn or more, DefaultEncryption not Never, WebInterface No,
# SystemGroup only lpadmin, FileDevice No, cups-browsed without the old CUPS protocol, no backend from no package.
cups_set() { # FILE KEY VALUE
  edit_file_with "$1" cups_kv_stream "$1" "$2" "$3"
}
cups_restart_check() { # cupsd -t, and cups started again when it ran; every CUPS file back if either fails
  if (( cups_tok )) && ! cupsd -t >/dev/null 2>&1; then conf_back "cupsd -t refuses the new settings - the CUPS files were put back"; return 1; fi
  conf_end 2
}
if [[ ${CUPS_HARDEN,,} != no && -f $CUPSD ]]; then
  cups_changed=0; cups_tok=0; is_apply && cupsd -t >/dev/null 2>&1 && cups_tok=1   # settings refused before the edit say nothing about it
  is_apply && conf_begin cups /etc/cups/cupsd.conf /etc/cups/cups-files.conf /etc/cups/*.convs /usr/share/cups/mime/*.convs
  for kv in "$CUPSD ServerTokens" "$CUPSD LogLevel" "$CUPSD DefaultEncryption" "$CUPSD AccessLogLevel" \
            "/etc/cups/cups-files.conf FileDevice" "/etc/cups/cups-files.conf SystemGroup" "/etc/cups/cups-files.conf Sandboxing" \
            "/etc/cups/cups-files.conf LogFilePerm" "/etc/cups/cups-files.conf ConfigFilePerm"; do
    f=${kv% *}; k=${kv##* }; [[ -f $f ]] || continue
    cur=$(cups_kv_get "$f" "$k"); want=$(cups_want "$k" "$cur")
    [[ $k == SystemGroup ]] && for g in $cur; do a=$(cups_group_admins "$g" | paste -sd' ')
      [[ -n $a && ! $g =~ ^(lpadmin|root|sys|wheel)$ ]] && report "CUPS SystemGroup keeps $g: it holds the README's administrator(s) $a"; done
    if [[ -z $want ]]; then ok "CUPS $k is ${cur:-unset (default)} in $f"
    else fix "CUPS: $k ${cur:-unset} -> $want in $f" cups_set "$f" "$k" "$want" && cups_changed=1; fi
  done
  case ${CUPS_WEB_INTERFACE,,} in
    no|yes) want=$([[ ${CUPS_WEB_INTERFACE,,} == no ]] && echo No || echo Yes); cur=$(cups_kv_get "$CUPSD" WebInterface)
            if [[ ${cur,,} == "${want,,}" ]]; then ok "CUPS WebInterface is $cur (README: ${CUPS_WEB_INTERFACE,,})"
            else fix "CUPS: WebInterface ${cur:-unset} -> $want (README)" cups_set "$CUPSD" WebInterface "$want" && cups_changed=1; fi ;;
    *) info "CUPS WebInterface is $(cups_kv_get "$CUPSD" WebInterface | sed 's/^$/unset/'); set CUPS_WEB_INTERFACE to \"no\" when the README says the web pages must be off" ;;
  esac
  # ServerAlias * lets any host name reach cupsd (no Host check); CUPS_SERVER_ALIAS="no" (README: answer only to its
  # own name) removes every ServerAlias line. PreserveJobFiles from the README (CUPS_PRESERVE_JOB_FILES, e.g. No).
  if [[ -n $(diff <(cups_alias_stream "$CUPSD" "${CUPS_SERVER_ALIAS:-}") "$CUPSD") ]]; then
    fix "CUPS: comment out ServerAlias $([[ ${CUPS_SERVER_ALIAS,,} == no ]] && echo lines || echo '*') in $CUPSD" edit_file_with "$CUPSD" cups_alias_stream "$CUPSD" "${CUPS_SERVER_ALIAS:-}" && cups_changed=1
  else ok "CUPS: no ServerAlias * line"; fi
  if [[ -n ${CUPS_PRESERVE_JOB_FILES:-} ]]; then
    cur=$(cups_kv_get "$CUPSD" PreserveJobFiles)
    if [[ ${cur,,} == "${CUPS_PRESERVE_JOB_FILES,,}" ]]; then ok "CUPS PreserveJobFiles is $cur (README)"
    else fix "CUPS: PreserveJobFiles ${cur:-unset} -> $CUPS_PRESERVE_JOB_FILES (README)" cups_set "$CUPSD" PreserveJobFiles "$CUPS_PRESERVE_JOB_FILES" && cups_changed=1; fi
  fi
  # Conversion rules (*.convs) whose filter no package installed: CUPS runs that filter on every matching job.
  for cv in /etc/cups/*.convs /usr/share/cups/mime/*.convs; do
    [[ -f $cv ]] || continue
    while IFS= read -r l; do
      report "CUPS conversion rule with a filter from no package in $cv: $l"
      if [[ ${CUPS_BACKEND_FIX,,} != no ]] && forensics_gate "edit $cv"; then
        fix "CUPS: comment out in $cv: $l" edit_file_with "$cv" awk -v l="$l" '{ x = $0; gsub(/[ \t]+/, " ", x); sub(/^ /, "", x); sub(/ $/, "", x) } x == l { print "# disabled by cp scripts (filter from no package): " $0; next } { print }' "$cv" && cups_changed=1
      fi
    done < <(cups_convs_bad "$cv")
  done
  if (( cups_changed )) && is_apply; then fix "check the CUPS settings (cupsd -t), and restart it when it ran" cups_restart_check
  elif [[ -n $CF_DIR ]]; then rm -rf "$CF_DIR"; fi
  CB=/etc/cups/cups-browsed.conf
  if [[ -f $CB ]]; then
    cur=$(cups_kv_get "$CB" BrowseRemoteProtocols); want=$(cups_want BrowseRemoteProtocols "$cur")
    if [[ -z $want ]]; then ok "cups-browsed BrowseRemoteProtocols is ${cur:-unset}"
    else fix "cups-browsed: BrowseRemoteProtocols $cur -> $want (no old CUPS protocol)" cups_set "$CB" BrowseRemoteProtocols "$want" &&
         { ! is_apply || systemctl try-restart cups-browsed.service 2>/dev/null || true; }; fi
  fi
  # Backends no package installed. They run as root when not world-readable, for every printer list and job.
  for b in /usr/lib/cups/backend/*; do
    [[ -f $b && ! -L $b ]] || continue
    cups_backend_stock "$b" && continue
    users=$(grep -l "^[[:space:]]*DeviceURI[[:space:]]\+$(basename "$b"):" /etc/cups/printers.conf 2>/dev/null)
    report "CUPS backend from no package: $b (mode $(stat -c %a "$b"))${users:+; printers.conf has a printer using it}"
    if [[ ${CUPS_BACKEND_FIX,,} != no ]] && forensics_gate "remove CUPS backend $b"; then
      fix "CUPS: move backend $b (from no package) to the backup folder" bash -c 'mkdir -p "$1$(dirname "$2")" && mv "$2" "$1$2"' _ "$CP_BACKUP" "$b"
    fi
  done
fi

section "Everything listening on the network (read this list)"
ss -tulnp 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
# Units behind those sockets that no list above asks about: packaged, reachable from other machines, not required.
while read -r u; do
  u=${u%.service}; [[ $u == *@* || $u == systemd-* || $seen == *" $u "* || " $REQ_UNITS" == *" $u "* ]] && continue
  case $u in ssh|NetworkManager|networking|dhcpcd|chrony|ntpsec|ntp|cups-browsed|dbus) continue ;; esac
  is_protected_service "$u" && continue
  [[ -n $(unit_pkg "$u") && -z $(unit_wanted_by "$u") ]] && report "$u answers other machines and is not required. If the README does not need it, add it to DISABLE_SERVICES"
done < <(ss -H -tulnp 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/' | grep -oE 'pid=[0-9]+' | sort -u | while IFS='=' read -r _ u; do ps -o unit= -p "$u" 2>/dev/null; done | grep '\.service$' | sort -u)
info "for each line ask: does the README need this? Unknown program names are covered by 100-persistence.sh"
cp_done
