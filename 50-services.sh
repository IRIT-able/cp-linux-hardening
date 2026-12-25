#!/usr/bin/env bash
# 50-services.sh - required services stay up, requested software gets installed, unneeded services are offered for disabling.
# Catalog: "Services & daemons". Which services are unneeded is a README decision: nothing is disabled
# unless it is in DISABLE_SERVICES or you answer yes for it.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "SERVICES" "$@"

# ---------- required services ----------
section "Required services (config: ${REQUIRED_SERVICES[*]:-none listed})"
(( ${#REQUIRED_SERVICES[@]} )) || report "REQUIRED_SERVICES is empty - if the README lists critical services, add them before applying"
for s in "${REQUIRED_SERVICES[@]}"; do
  u=$(resolve_unit "$s")
  if [[ -z $u ]]; then report "required service '$s' has no systemd unit - install its package (INSTALL_PACKAGES) or check the name"; continue; fi
  act=$(systemctl is-active "$u" 2>/dev/null); en=$(systemctl is-enabled "$u" 2>/dev/null)
  if [[ $u == ssh ]] && systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    ok "ssh is socket-activated (ssh.socket enabled) - this is the Ubuntu 24.04 default"; continue
  fi
  if [[ $act == active && ( $en == enabled || $en == alias || $en == static ) ]]; then ok "$u is active and enabled"
  else
    [[ $act == active ]] || unit_journal "$u" "it was $act before this step"
    fix "enable and start required service $u (was: $act/$en)" systemctl enable --now "$u"
    is_apply && ! systemctl is-active --quiet "$u" 2>/dev/null && unit_journal "$u" "still not running after the start"
  fi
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
seen=" "
for s in "${DISABLE_SERVICES[@]}" "${KNOWN[@]}"; do
  s=${s%.service}
  [[ $seen == *" $s "* ]] && continue; seen+="$s "
  unit_exists "$s.service" || continue
  act=$(systemctl is-active "$s" 2>/dev/null); en=$(systemctl is-enabled "$s" 2>/dev/null)
  sock=""; unit_exists "$s.socket" && sock=$(systemctl is-active "$s.socket" 2>/dev/null)
  [[ $act == active || $en == enabled || $sock == active ]] || continue
  [[ $en == alias ]] && continue
  if is_protected_service "$s"; then
    in_list "$s" "${DISABLE_SERVICES[@]}" && err "$s is in both REQUIRED_SERVICES and DISABLE_SERVICES - left running"
    continue
  fi
  if in_list "$s" "${DISABLE_SERVICES[@]}"; then
    fix "disable and stop $s (listed in DISABLE_SERVICES)" disable_unit "$s"
  elif ! is_apply; then
    report "$s is $act/$en and not required. If the README does not need it, add it to DISABLE_SERVICES (or answer yes in --apply)"
  elif confirm "Disable and stop $s? (README does not list it as required)"; then
    fix "disable and stop $s" disable_unit "$s"
  fi
done

# rsyslog actions that feed messages to a program: legacy "^/path" and single-line omprog. A program no package
# installed is commented out (FreeBSD practice images planted the syslog.conf equivalent). rsyslogd -N1 checks the
# result; the files are put back if it fails. Option SYSLOG_PIPE_FIX.
section "rsyslog actions that run a program"
rs_bad=()
for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
  [[ -f $f ]] || continue
  while IFS=: read -r n l; do
    prog=$(sed -nE 's/.*binary="([^" ]+).*/\1/p; s/^[^#]*[[:space:]]\^([^;[:space:]]+).*/\1/p' <<<"$l" | head -1)
    [[ -n $prog ]] || continue
    if is_pkg_file "$prog" || is_protected_path "$prog"; then info "$f:$n runs $prog for log messages (packaged or protected)"; continue; fi
    rs_bad+=("$f:$n"); report "$f:$n feeds log messages to $prog, which no package installed"
  done < <(grep -nE '^[^#]*(omprog[^)]*binary=|[[:space:]]\^/)' "$f")
done
if (( ${#rs_bad[@]} )); then
  rs_fix() {
    local e f n bak; bak=$(mktemp -d) || return 1
    for e in "${rs_bad[@]}"; do f=${e%:*}; [[ -e $bak/$(basename "$f") ]] || cp -a "$f" "$bak/"; done
    for e in "${rs_bad[@]}"; do f=${e%:*}; n=${e##*:}; backup_file "$f"; sed -i "${n}s/^/# disabled by cp scripts (feeds logs to an unknown program): /" "$f"; done
    if command -v rsyslogd >/dev/null && ! rsyslogd -N1 >/dev/null 2>&1; then
      for e in "${rs_bad[@]}"; do f=${e%:*}; cp -a "$bak/$(basename "$f")" "$f"; done; rm -rf "$bak"; echo "rsyslogd -N1 failed after the edit - files restored"; return 1
    fi
    rm -rf "$bak"; systemctl try-restart rsyslog 2>/dev/null || true
  }
  if [[ ${SYSLOG_PIPE_FIX:-yes} == [Nn][Oo] ]]; then report "${#rs_bad[@]} rsyslog program action(s) left (SYSLOG_PIPE_FIX=no)"
  else fix "comment out ${#rs_bad[@]} rsyslog action(s) that feed logs to unknown programs (rsyslogd -N1 checked)" rs_fix; fi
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
  tp_new=$(mktemp); tinyproxy_stream "$tpf" >"$tp_new"
  tp_try() { # file: 0 when tinyproxy starts with it
    local d c rc; d=$(mktemp -d); c=$d/t.conf
    sed -E -e "s|^[[:space:]]*Port[[:space:]].*|Port $((20000 + RANDOM % 20000))|" -e '/^[[:space:]]*(PidFile|LogFile|Syslog|Listen|Bind)[[:space:]]/d' "$1" >"$c"
    printf 'PidFile "%s/t.pid"\nLogFile "%s/t.log"\n' "$d" "$d" >>"$c"; chmod 755 "$d"; chmod 644 "$c"; touch "$d/t.log"; chmod 666 "$d/t.log"
    timeout 2 tinyproxy -d -c "$c" >/dev/null 2>&1; rc=$?; rm -rf "$d"; (( rc == 124 ))
  }
  if cmp -s "$tp_new" "$tpf"; then ok "tinyproxy: no upstream proxy, CONNECT to 443/563 only, no XTinyproxy or Via header, runs as tinyproxy"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$tpf") <(grep -Ev '^[[:space:]]*(#|$)' "$tp_new") | grep -E '^[<>]' | while IFS= read -r l; do report "tinyproxy: $l"; done
    [[ ${#TINYPROXY_ALLOW[@]} -eq 0 ]] && info "TINYPROXY_ALLOW is not set - if the README names the networks the proxy serves, set it (Allow lines)"
    tp_fix() {
      tp_try "$tp_new" || { echo "tinyproxy does not start with the new settings - file left"; return 1; }
      edit_file_with "$tpf" cat "$tp_new" || return 1
      systemctl try-restart tinyproxy 2>/dev/null || true
    }
    if [[ ${TINYPROXY_FIX:-yes} == [Nn][Oo] ]]; then report "tinyproxy settings left (TINYPROXY_FIX=no)"
    elif forensics_gate "edit $tpf"; then fix "tinyproxy settings in $tpf (tried on a spare port first; restarted)" tp_fix; fi
  fi
  rm -f "$tp_new"
  m=$(stat -c %a "$tpf"); (( 8#$m & 8#022 )) && fix "chmod go-w $tpf (was $m)" chmod go-w "$tpf"
fi

section "Radicale settings (RADICALE_FIX)"
# radicale_stream in lib/common.sh has the rules. The password file stays readable by root and the radicale group only.
# Radicale is restarted; if it does not come back, the old config is put back.
rcf=/etc/radicale/config
if [[ -f $rcf ]]; then
  rusers=$(awk -F= 'tolower($1) ~ /^[ \t]*htpasswd_filename[ \t]*$/ {gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}' "$rcf")
  [[ -z $rusers && -f /etc/radicale/users ]] && rusers=/etc/radicale/users
  [[ -n $rusers && ! -f $rusers ]] && rusers=""
  if cmp -s <(radicale_stream "$rcf" "$rusers" "${RADICALE_RIGHTS:-}") "$rcf"; then ok "radicale: passwords asked, per-owner rights, no hook, passwords masked, no cross-site header"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$rcf") <(radicale_stream "$rcf" "$rusers" "${RADICALE_RIGHTS:-}" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | while IFS= read -r l; do report "radicale: ${l#< }"; done
    rad_fix() {
      local b; b=$(mktemp) || return 1; cp -a "$rcf" "$b"
      edit_file_with "$rcf" radicale_stream "$rcf" "$rusers" "${RADICALE_RIGHTS:-}" || { rm -f "$b"; return 1; }
      systemctl try-restart radicale 2>/dev/null || true; sleep 2
      if systemctl is-enabled radicale >/dev/null 2>&1 && ! systemctl is-active --quiet radicale; then
        cp -a "$b" "$rcf"; rm -f "$b"; systemctl restart radicale 2>/dev/null
        echo "radicale did not start with the new settings - old config put back"; return 1
      fi
      rm -f "$b"
    }
    if [[ ${RADICALE_FIX:-yes} == [Nn][Oo] ]]; then report "radicale settings left (RADICALE_FIX=no)"
    elif forensics_gate "edit $rcf"; then fix "radicale settings in $rcf (restarted; put back if it does not start)" rad_fix; fi
  fi
  if [[ -n $rusers ]]; then
    m=$(stat -c %a "$rusers")
    if (( 8#$m & 8#037 )); then
      grp=root; getent group radicale >/dev/null && grp=radicale
      rad_users_mode() { chown "root:$2" "$1" && chmod 640 "$1"; }
      fix "chmod 640 $rusers, group $grp (was $m: passwords readable by others)" rad_users_mode "$rusers" "$grp"
    fi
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
  if cmp -s <(minidlna_stream "$mdf") "$mdf"; then ok "minidlna: no wide_links, not root, media folders as the README says"
  else
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$mdf") <(minidlna_stream "$mdf" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | while IFS= read -r l; do report "minidlna: ${l#< }"; done
    md_fix() {
      local b; b=$(mktemp) || return 1; cp -a "$mdf" "$b"
      edit_file_with "$mdf" minidlna_stream "$mdf" || { rm -f "$b"; return 1; }
      systemctl try-restart minidlna 2>/dev/null || true; sleep 2
      if systemctl is-enabled minidlna >/dev/null 2>&1 && ! systemctl is-active --quiet minidlna; then
        cp -a "$b" "$mdf"; rm -f "$b"; systemctl restart minidlna 2>/dev/null
        echo "minidlna did not start with the new settings - old file put back"; return 1
      fi
      rm -f "$b"
    }
    if [[ ${MINIDLNA_FIX:-yes} == [Nn][Oo] ]]; then report "minidlna settings left (MINIDLNA_FIX=no)"
    elif forensics_gate "edit $mdf"; then fix "minidlna settings in $mdf (restarted; put back if it does not start)" md_fix; fi
  fi
  m=$(stat -c %a "$mdf"); (( 8#$m & 8#022 )) && fix "chmod go-w $mdf (was $m)" chmod go-w "$mdf"
  [[ -f /etc/default/minidlna ]] && grep -Eq '^[[:space:]]*USER="?root"?[[:space:]]*$' /etc/default/minidlna &&
    fix "/etc/default/minidlna: USER=minidlna (was root)" sed -E -i 's/^([[:space:]]*USER=)"?root"?[[:space:]]*$/\1"minidlna"/' /etc/default/minidlna
fi

section "Tor settings (TOR_FIX)"
# torrc_stream in lib/common.sh. tor --verify-config must accept the result; tor is restarted and the old file put
# back if it does not come back. TOR_SOCKS_ALLOW: the networks the README lets use the SocksPort.
tf=/etc/tor/torrc
if [[ -f $tf ]]; then
  if cmp -s <(torrc_stream "$tf") "$tf"; then ok "tor: safe logging, padding, no debugger, SafeSocks, no tunnel/open control port/foreign bridge"
  else
    diff <(torrc_stream "$tf") "$tf" | grep -E '^[<>]' | while IFS= read -r l; do report "tor: $l"; done
    tor_fix() {
      local b t; b=$(mktemp) && t=$(mktemp) || return 1; cp -a "$tf" "$b"; torrc_stream "$tf" >"$t"
      if command -v tor >/dev/null && ! tor --verify-config -f "$t" >/dev/null 2>&1; then
        rm -f "$b" "$t"; echo "tor --verify-config refused the new settings - left as it was"; return 1; fi
      rm -f "$t"; edit_file_with "$tf" torrc_stream "$tf" || { rm -f "$b"; return 1; }
      systemctl try-restart tor 2>/dev/null || true; sleep 2
      if systemctl is-enabled tor >/dev/null 2>&1 && ! systemctl is-active --quiet tor; then
        cp -a "$b" "$tf"; rm -f "$b"; systemctl restart tor 2>/dev/null; echo "tor did not start with the new settings - old file put back"; return 1
      fi
      rm -f "$b"
    }
    if [[ ${TOR_FIX,,} == no ]]; then report "tor settings left (TOR_FIX=no)"
    elif forensics_gate "edit $tf"; then fix "tor settings in $tf (verified, restarted; put back if it does not start)" tor_fix; fi
  fi
  grep -Eq '^[[:space:]]*SocksPort[[:space:]]+([0-9]{1,3}\.){3}[0-9]{1,3}:' "$tf" && [[ ${#TOR_SOCKS_ALLOW[@]} -eq 0 ]] &&
    ! grep -Eq '^[[:space:]]*SocksPolicy[[:space:]].*reject[[:space:]]+\*' "$tf" &&
    info "tor: the SocksPort listens on the network and no SocksPolicy rejects the rest - set TOR_SOCKS_ALLOW to the README's networks"
  m=$(stat -c %a "$tf"); (( 8#$m & 8#022 )) && fix "chmod go-w $tf (was $m)" chmod go-w "$tf"
fi

section "Snapcast server settings (SNAPSERVER_FIX)"
# snapserver_conf_stream in lib/common.sh. The service is restarted; if it does not come back, the old file is put back.
snf=/etc/snapserver.conf
if [[ -f $snf ]]; then
  if cmp -s <(snapserver_conf_stream "$snf") "$snf"; then ok "snapserver: control port local, own web files, no program or open tcp:// stream"
  else
    diff <(snapserver_conf_stream "$snf") "$snf" | grep -E '^>' | while IFS= read -r l; do report "snapserver: ${l#> }"; done
    sn_fix() {
      local b; b=$(mktemp) || return 1; cp -a "$snf" "$b"
      edit_file_with "$snf" snapserver_conf_stream "$snf" || { rm -f "$b"; return 1; }
      systemctl try-restart snapserver 2>/dev/null || true; sleep 2
      if systemctl is-enabled snapserver >/dev/null 2>&1 && ! systemctl is-active --quiet snapserver; then
        cp -a "$b" "$snf"; rm -f "$b"; systemctl restart snapserver 2>/dev/null
        echo "snapserver did not start with the new settings - old file put back"; return 1
      fi
      rm -f "$b"
    }
    if [[ ${SNAPSERVER_FIX,,} == no ]]; then report "snapserver settings left (SNAPSERVER_FIX=no)"
    elif forensics_gate "edit $snf"; then fix "snapserver settings in $snf (restarted; put back if it does not start)" sn_fix; fi
  fi
  m=$(stat -c %a "$snf"); (( 8#$m & 8#022 )) && fix "chmod go-w $snf (was $m)" chmod go-w "$snf"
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
  [[ -f $f ]] && { m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; }
fi

section "FreeRADIUS settings (RADIUS_FIX)"
# radiusd_conf_stream, radius_eap_stream and radius_users_stream in lib/common.sh. clients.conf (the access points'
# shared secrets) goes to root:freerad 640. freeradius -C must accept the result, or every file is put back.
RD=; for d in /etc/freeradius/3.0 /etc/freeradius /etc/raddb; do [[ -f $d/radiusd.conf ]] && { RD=$d; break; }; done
if [[ -n $RD ]]; then
  rd_files=(); rd_perm=()
  cmp -s <(radiusd_conf_stream "$RD/radiusd.conf") "$RD/radiusd.conf" || rd_files+=("$RD/radiusd.conf")
  for f in "$RD/mods-enabled/eap" "$RD/mods-available/eap"; do
    [[ -f $f && ! -L $f ]] && ! cmp -s <(radius_eap_stream "$f") "$f" && rd_files+=("$f")
  done
  for f in "$RD/users" "$RD/mods-config/files/authorize"; do
    [[ -f $f && ! -L $f ]] && ! cmp -s <(radius_users_stream "$f") "$f" && rd_files+=("$f")
  done
  [[ -f $RD/clients.conf ]] && (( 8#$(stat -c %a "$RD/clients.conf") & 8#027 )) && rd_perm+=("$RD/clients.conf")
  mapfile -t rd_users < <(for f in "$RD/users" "$RD/mods-config/files/authorize"; do [[ -f $f ]] && readlink -f "$f"; done | sort -u)
  (( ${#rd_users[@]} )) && grep -sHE '^[^#[:space:]][^[:space:]]*[[:space:]].*Cleartext-Password' "${rd_users[@]}" | sed -E 's/(Password[[:space:]]*:?=[[:space:]]*).*/\1(hidden)/' |
    while IFS= read -r l; do report "FreeRADIUS account with a password in the users list (check it against the README): $l"; done
  for f in "${rd_files[@]}"; do
    case $f in */radiusd.conf) st=radiusd_conf_stream ;; */eap) st=radius_eap_stream ;; *) st=radius_users_stream ;; esac
    diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <($st "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | sed -E 's/^< //' |
      while IFS= read -r l; do report "FreeRADIUS $f: $l"; done
  done
  if (( ${#rd_files[@]} + ${#rd_perm[@]} == 0 )); then ok "FreeRADIUS: no passwords logged, attempts logged, reject delay, attribute limit, TLS 1.2, nobody let in by default, clients.conf 640"
  elif [[ ${RADIUS_FIX:-yes} == [Nn][Oo] ]]; then report "FreeRADIUS settings left (RADIUS_FIX=no)"
  else
    rd_fix() {
      local f st b i=0; b=$(mktemp -d) || return 1
      for f in "${rd_files[@]}"; do cp -a "$f" "$b/$((i++))"; done
      for f in "${rd_files[@]}"; do
        case $f in */radiusd.conf) st=radiusd_conf_stream ;; */eap) st=radius_eap_stream ;; *) st=radius_users_stream ;; esac
        edit_file_with "$f" "$st" "$f" || return 1
      done
      for f in "${rd_perm[@]}"; do chown root:freerad "$f" 2>/dev/null || true; chmod 640 "$f"; done
      local bin; bin=$(command -v freeradius || command -v radiusd)
      if [[ -n $bin ]] && ! "$bin" -C >/dev/null 2>&1; then
        i=0; for f in "${rd_files[@]}"; do cp -a "$b/$((i++))" "$f"; done; rm -rf "$b"
        echo "freeradius -C did not accept the new settings - old files put back"; return 1
      fi
      rm -rf "$b"; systemctl try-restart freeradius 2>/dev/null || true
    }
    if forensics_gate "edit the FreeRADIUS settings"; then fix "FreeRADIUS: ${rd_files[*]}${rd_perm[*]:+ 640 ${rd_perm[*]}} (freeradius -C must accept them)" rd_fix; fi
  fi
fi

section "Cockpit settings (COCKPIT_FIX)"
# cockpit_conf_stream and cockpit_socket_stream in lib/common.sh: HTTPS only, no extra Origins or trusted proxy
# headers (unless COCKPIT_PROXY), no LoginTo, an idle limit, no port but 9090. A pam_exec line in /etc/pam.d/cockpit
# that runs a program from no package is handled in 100-persistence.sh with the other PAM files.
ck_files=(); ck_sock=()
if [[ -f /etc/cockpit/cockpit.conf ]]; then cmp -s <(cockpit_conf_stream /etc/cockpit/cockpit.conf) /etc/cockpit/cockpit.conf || ck_files+=(/etc/cockpit/cockpit.conf); fi
for f in /etc/systemd/system/cockpit.socket.d/*.conf; do
  [[ -f $f ]] && ! cmp -s <(cockpit_socket_stream "$f") "$f" && ck_sock+=("$f")
done
for f in "${ck_files[@]}" "${ck_sock[@]}"; do
  st=cockpit_conf_stream; [[ $f == */cockpit.socket.d/* ]] && st=cockpit_socket_stream
  diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <($st "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | sed -E 's/^< //' |
    while IFS= read -r l; do report "Cockpit $f: $l"; done
done
if (( ${#ck_files[@]} + ${#ck_sock[@]} == 0 )); then
  [[ -d /etc/cockpit ]] && ok "Cockpit: HTTPS only, no extra origins or trusted headers, no LoginTo, idle limit, port 9090 only"
elif [[ ${COCKPIT_FIX:-yes} == [Nn][Oo] ]]; then report "Cockpit settings left (COCKPIT_FIX=no)"
else
  ck_fix() {
    local f
    for f in "${ck_files[@]}"; do edit_file_with "$f" cockpit_conf_stream "$f" || return 1; done
    for f in "${ck_sock[@]}"; do edit_file_with "$f" cockpit_socket_stream "$f" || return 1; done
    if (( ${#ck_sock[@]} )); then systemctl daemon-reload 2>/dev/null || true; systemctl try-restart cockpit.socket 2>/dev/null || true; fi
    systemctl try-restart cockpit.service 2>/dev/null || true
  }
  if forensics_gate "edit the Cockpit settings"; then fix "Cockpit: ${ck_files[*]} ${ck_sock[*]}" ck_fix; fi
fi

section "nsd settings (NSD_FIX)"
# nsd_conf_stream in lib/common.sh: its own account, no version or identity given out, no ANY answers, no zone transfer
# or notify for every address without a key. A file holding a TSIG secret is root:nsd 640. hide-version, hide-identity
# and refuse-any are added to the server: section when no file sets them. nsd-checkconf must accept the result, or the
# old files are put back; nsd is restarted only when it runs.
nd2_files=(); nd2_perm=(); nd2_add=()
if [[ -f /etc/nsd/nsd.conf ]]; then
  for f in /etc/nsd/nsd.conf /etc/nsd/nsd.conf.d/*.conf; do
    [[ -f $f ]] || continue
    cmp -s <(nsd_conf_stream "$f") "$f" || nd2_files+=("$f")
    grep -Eq '^[[:space:]]*secret[[:space:]]*:' "$f" && (( 8#$(stat -c %a "$f") & 8#037 )) && nd2_perm+=("$f")
  done
  for k in hide-version hide-identity refuse-any; do
    grep -Eqs "^[[:space:]]*$k[[:space:]]*:" /etc/nsd/nsd.conf /etc/nsd/nsd.conf.d/*.conf || nd2_add+=("$k")
  done
fi
for f in "${nd2_files[@]}"; do
  diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <(nsd_conf_stream "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' | sed -E 's/^< //' |
    while IFS= read -r l; do report "nsd $f: $l"; done
done
if [[ ! -f /etc/nsd/nsd.conf ]]; then :
elif (( ${#nd2_files[@]} + ${#nd2_perm[@]} + ${#nd2_add[@]} == 0 )); then ok "nsd: own account, version and identity hidden, ANY refused, no open zone transfer or notify, keys 640"
elif [[ ${NSD_FIX:-yes} == [Nn][Oo] ]]; then report "nsd settings left (NSD_FIX=no)"
else
  nd2_fix() {
    local f b i=0 tgt; b=$(mktemp -d) || return 1
    for f in /etc/nsd/nsd.conf /etc/nsd/nsd.conf.d/*.conf; do [[ -f $f ]] && cp -a "$f" "$b/$((i++))"; done
    for f in "${nd2_files[@]}"; do edit_file_with "$f" nsd_conf_stream "$f" || return 1; done
    if (( ${#nd2_add[@]} )); then
      tgt=$(grep -lE '^[[:space:]]*server[[:space:]]*:' /etc/nsd/nsd.conf.d/*.conf /etc/nsd/nsd.conf 2>/dev/null | head -1)
      [[ -n $tgt ]] && { backup_file "$tgt"; for k in "${nd2_add[@]}"; do sed -i -E "0,/^[[:space:]]*server[[:space:]]*:/s//&\n\t$k: yes/" "$tgt"; done; }
    fi
    for f in "${nd2_perm[@]}"; do chown root:nsd "$f" 2>/dev/null || true; chmod 640 "$f"; done
    if command -v nsd-checkconf >/dev/null && ! nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; then
      i=0; for f in /etc/nsd/nsd.conf /etc/nsd/nsd.conf.d/*.conf; do [[ -f $b/$i ]] && cp -a "$b/$i" "$f"; i=$((i+1)); done; rm -rf "$b"
      echo "nsd-checkconf did not accept the new settings - old files put back"; return 1
    fi
    rm -rf "$b"; systemctl try-restart nsd 2>/dev/null || true
  }
  if forensics_gate "edit the nsd settings"; then
    fix "nsd: ${nd2_files[*]:-}${nd2_add[*]:+ add ${nd2_add[*]}}${nd2_perm[*]:+ 640 ${nd2_perm[*]}} (nsd-checkconf must accept them)" nd2_fix
  fi
fi

section "munin-node settings (MUNIN_FIX)"
# munin_node_conf_stream and munin_plugin_conf_stream in lib/common.sh: no allow line for every address, no [*] user root.
# A plugin in /etc/munin/plugins that came with no package (not a link to munin's own plugins) runs as munin-node's
# user whenever the server asks: removed (a copy stays in the backup folder). plugin-conf.d may hold database
# passwords: root:munin 640. Restarted; if munin-node does not come back, the old files are put back.
mn_files=(); mn_fn=(); mn_plug=(); mn_perm=()
if [[ -d /etc/munin ]]; then
  f=/etc/munin/munin-node.conf
  [[ -f $f ]] && ! cmp -s <(munin_node_conf_stream "$f") "$f" && { mn_files+=("$f"); mn_fn+=(munin_node_conf_stream); }
  for f in /etc/munin/plugin-conf.d/*; do
    [[ -f $f ]] || continue
    cmp -s <(munin_plugin_conf_stream "$f") "$f" || { mn_files+=("$f"); mn_fn+=(munin_plugin_conf_stream); }
    (( 8#$(stat -c %a "$f") & 8#037 )) && mn_perm+=("$f")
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
for f in "${mn_plug[@]}"; do report "munin plugin from no package: $f$( [[ -L $f ]] && echo " -> $(readlink "$f")")"; done
if [[ ! -d /etc/munin ]]; then :
elif (( ${#mn_files[@]} + ${#mn_plug[@]} + ${#mn_perm[@]} == 0 )); then ok "munin-node: no allow for every address, no [*] user root, only packaged plugins, plugin settings 640"
elif [[ ${MUNIN_FIX:-yes} == [Nn][Oo] ]]; then report "munin-node settings left (MUNIN_FIX=no)"
else
  mn_fix() {
    local i f b; b=$(mktemp -d) || return 1
    for i in "${!mn_files[@]}"; do cp -a "${mn_files[i]}" "$b/$i"; edit_file_with "${mn_files[i]}" "${mn_fn[i]}" "${mn_files[i]}" || return 1; done
    for f in "${mn_plug[@]}"; do backup_file "$f"; cp -a "$f" "$b/plug-${f##*/}"; rm -f -- "$f"; done
    for f in "${mn_perm[@]}"; do chown root:munin "$f" 2>/dev/null || true; chmod 640 "$f"; done
    systemctl try-restart munin-node 2>/dev/null || true; sleep 2
    if systemctl is-enabled munin-node >/dev/null 2>&1 && ! systemctl is-active --quiet munin-node; then
      for i in "${!mn_files[@]}"; do cp -a "$b/$i" "${mn_files[i]}"; done
      for f in "${mn_plug[@]}"; do cp -a "$b/plug-${f##*/}" "$f"; done; rm -rf "$b"; systemctl restart munin-node 2>/dev/null
      echo "munin-node did not start with the new settings - old files put back"; return 1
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
ex_files=(); ex_fn=()
[[ -f /etc/exim4/update-exim4.conf.conf ]] && ! cmp -s <(exim_update_conf_stream /etc/exim4/update-exim4.conf.conf) /etc/exim4/update-exim4.conf.conf &&
  { ex_files+=(/etc/exim4/update-exim4.conf.conf); ex_fn+=(exim_update_conf_stream); }
for f in /etc/exim4/exim4.conf.localmacros /etc/exim4/conf.d/main/*; do
  [[ -f $f ]] || continue
  cmp -s <(exim_macros_stream "$f") "$f" || { ex_files+=("$f"); ex_fn+=(exim_macros_stream); }
done
for i in "${!ex_files[@]}"; do
  diff <(grep -Ev '^[[:space:]]*(#|$)' "${ex_files[i]}") <(${ex_fn[i]} "${ex_files[i]}" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' |
    sed -E 's/^< //' | while IFS= read -r l; do report "exim ${ex_files[i]}: $l"; done
done
ex_pw=/etc/exim4/passwd.client; ex_pw_bad=0
[[ -f $ex_pw ]] && (( 8#$(stat -c %a "$ex_pw") & 8#037 )) && ex_pw_bad=1
if [[ ! -d /etc/exim4 ]]; then :
elif (( ${#ex_files[@]} == 0 && ! ex_pw_bad )); then ok "Exim: no open relay, CFILEMODE 644, no plain-text passwords, normal logging, no unknown system filter, passwd.client 640"
elif [[ ${EXIM_FIX:-yes} == [Nn][Oo] ]]; then report "Exim settings left (EXIM_FIX=no)"
else
  ex_fix() {
    local i b; b=$(mktemp -d) || return 1
    for i in "${!ex_files[@]}"; do cp -a "${ex_files[i]}" "$b/$i"; edit_file_with "${ex_files[i]}" "${ex_fn[i]}" "${ex_files[i]}" || return 1; done
    if (( ex_pw_bad )); then chown root:Debian-exim "$ex_pw" 2>/dev/null || chown root:root "$ex_pw"; chmod 640 "$ex_pw"; fi
    if command -v update-exim4.conf >/dev/null && ! { update-exim4.conf && exim4 -bV >/dev/null 2>&1; }; then
      for i in "${!ex_files[@]}"; do cp -a "$b/$i" "${ex_files[i]}"; done; rm -rf "$b"; update-exim4.conf 2>/dev/null
      echo "exim did not accept the new settings - old files put back"; return 1
    fi
    rm -rf "$b"; systemctl try-restart exim4 2>/dev/null || true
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
for pair in "netdata.conf netdata_conf_stream" "stream.conf netdata_stream_stream" "health_alarm_notify.conf netdata_notify_stream"; do
  read -r nf fn <<<"$pair"; f=/etc/netdata/$nf
  [[ -f $f ]] || continue
  cmp -s <($fn "$f") "$f" && continue
  nd_files+=("$f"); nd_fn+=("$fn")
  diff <(grep -Ev '^[[:space:]]*(#|$)' "$f") <($fn "$f" | grep -Ev '^[[:space:]]*(#|$)') | grep -E '^<' |
    sed -E 's/^< //' | while IFS= read -r l; do report "netdata $f: $l"; done
done
if [[ ! -d /etc/netdata ]]; then :
elif (( ${#nd_files[@]} == 0 )); then ok "netdata: own account, dashboard not open to every address, management local, stock plugins, no streamed-in metrics, no unknown alert program"
else
  nd_fix() {
    local i b; b=$(mktemp -d) || return 1
    for i in "${!nd_files[@]}"; do cp -a "${nd_files[i]}" "$b/$i"; edit_file_with "${nd_files[i]}" "${nd_fn[i]}" "${nd_files[i]}" || return 1; done
    systemctl try-restart netdata 2>/dev/null || true; sleep 3
    if systemctl is-enabled netdata >/dev/null 2>&1 && ! systemctl is-active --quiet netdata; then
      for i in "${!nd_files[@]}"; do cp -a "$b/$i" "${nd_files[i]}"; done; rm -rf "$b"; systemctl restart netdata 2>/dev/null
      echo "netdata did not start with the new settings - old files put back"; return 1
    fi
    rm -rf "$b"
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
      local f b; b=$(mktemp -d) || return 1
      for f in "${mo_bad[@]}"; do cp -a "$f" "$b/$(echo "$f" | tr / _)"; edit_file_with "$f" motion_stream "$f" || return 1; done
      systemctl try-restart motion 2>/dev/null || true; sleep 2
      if systemctl is-enabled motion >/dev/null 2>&1 && ! systemctl is-active --quiet motion; then
        for f in "${mo_bad[@]}"; do cp -a "$b/$(echo "$f" | tr / _)" "$f"; done; rm -rf "$b"; systemctl restart motion 2>/dev/null
        echo "motion did not start with the new settings - old files put back"; return 1
      fi
      rm -rf "$b"
    }
    if [[ ${MOTION_FIX:-yes} == [Nn][Oo] ]]; then report "motion settings left (MOTION_FIX=no)"
    elif forensics_gate "edit the motion settings"; then fix "motion settings in ${mo_bad[*]} (restarted; put back if it does not start)" mo_fix; fi
  fi
  for f in "${mofs[@]}"; do
    m=$(stat -c %a "$f"); (( 8#$m & 8#037 )) || continue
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
      local b; b=$(mktemp) || return 1; cp -a "$mmf" "$b"
      edit_file_with "$mmf" murmur_stream "$mmf" "$mmsec" || { rm -f "$b"; return 1; }
      systemctl try-restart mumble-server 2>/dev/null || true; sleep 2
      if systemctl is-enabled mumble-server >/dev/null 2>&1 && ! systemctl is-active --quiet mumble-server; then
        cp -a "$b" "$mmf"; rm -f "$b"; systemctl restart mumble-server 2>/dev/null
        echo "mumble-server did not start with the new settings - old file put back"; return 1
      fi
      rm -f "$b"
    }
    if [[ ${MURMUR_FIX:-yes} == [Nn][Oo] ]]; then report "murmur settings left (MURMUR_FIX=no)"
    elif forensics_gate "edit $mmf"; then fix "murmur settings in $mmf (restarted; put back if it does not start)" mm_fix; fi
  fi
  m=$(stat -c %a "$mmf")
  if (( 8#$m & 8#037 )); then
    if getent group mumble-server >/dev/null; then fix "$mmf: root:mumble-server 640 (was $m; it holds the server password)" eval 'chown root:mumble-server "$mmf" && chmod 640 "$mmf"'
    else fix "chmod 640 $mmf (was $m)" chmod 640 "$mmf"; fi
  fi
fi

section "Prosody chat server settings (PROSODY_FIX)"
# prosody_stream in lib/common.sh has the rules: no registration from a client, encrypted client and server links,
# no password over an unencrypted link. The private keys it names (and those in /etc/prosody/certs) become
# root:prosody 640. prosodyctl must accept the result and the service must come back, or the old files are put back.
if [[ -f /etc/prosody/prosody.cfg.lua ]]; then
  pr_files=(/etc/prosody/prosody.cfg.lua); for f in /etc/prosody/conf.d/*.lua /etc/prosody/conf.avail/*.lua; do [[ -f $f ]] && pr_files+=("$f"); done
  pr_chg=()
  for f in "${pr_files[@]}"; do
    m=""; [[ $f == /etc/prosody/prosody.cfg.lua ]] && m=main
    cmp -s <(prosody_stream "$f" "$m") "$f" || { pr_chg+=("$f"); diff "$f" <(prosody_stream "$f" "$m") | grep -E '^>' | while IFS= read -r l; do report "prosody $f: ${l#> }"; done; }
  done
  if (( ${#pr_chg[@]} == 0 )); then ok "prosody: no client registration, encrypted links, no plain-text passwords"
  else
    pr_fix() {
      local b f m; b=$(mktemp -d) || return 1
      tar -C / -cf "$b/old.tar" "${pr_chg[@]#/}" 2>/dev/null || { rm -rf "$b"; return 1; }
      for f in "${pr_chg[@]}"; do m=""; [[ $f == /etc/prosody/prosody.cfg.lua ]] && m=main; edit_file_with "$f" prosody_stream "$f" "$m" || { rm -rf "$b"; return 1; }; done
      if command -v prosodyctl >/dev/null && prosodyctl check config 2>&1 | grep -qi "couldn't load\|syntax error\|unexpected symbol\|error loading"; then
        tar -C / -xf "$b/old.tar"; rm -rf "$b"; echo "prosodyctl did not accept the new settings - old files put back"; return 1
      fi
      systemctl try-restart prosody 2>/dev/null || true; sleep 2
      if systemctl is-enabled prosody >/dev/null 2>&1 && ! systemctl is-active --quiet prosody; then
        tar -C / -xf "$b/old.tar"; rm -rf "$b"; systemctl restart prosody 2>/dev/null
        echo "prosody did not start with the new settings - old files put back"; return 1
      fi
      rm -rf "$b"
    }
    if [[ ${PROSODY_FIX:-yes} == [Nn][Oo] ]]; then report "prosody settings left (PROSODY_FIX=no)"
    elif forensics_gate "edit prosody config"; then fix "prosody settings in ${pr_chg[*]} (checked with prosodyctl, restarted; put back if it does not start)" pr_fix; fi
  fi
  # Private keys: only root and the prosody group may read them.
  pr_keys() {
    { grep -hoE '^[[:space:]]*key[[:space:]]*=[[:space:]]*"[^"]+"' "${pr_files[@]}" 2>/dev/null | sed -E 's/.*"([^"]+)".*/\1/'
      ls /etc/prosody/certs/*.key 2>/dev/null; } | while IFS= read -r k; do readlink -f -- "$k"; done | sort -u
  }
  while IFS= read -r k; do
    [[ -f $k ]] || continue
    m=$(stat -c %a "$k"); g=$(stat -c %G "$k")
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
    local f bak; bak=$(mktemp -d) || return 1
    for f in "${ac_chg[@]}"; do
      cp -a "$f" "$bak/${f//\//_}"
      if [[ $f == "$acb" ]]; then edit_file_with "$f" acng_backends_stream "$f" || return 1
      else edit_file_with "$f" acng_stream "$f" || return 1; fi
    done
    systemctl try-restart apt-cacher-ng 2>/dev/null || true; sleep 2
    if systemctl is-enabled apt-cacher-ng >/dev/null 2>&1 && ! systemctl is-active --quiet apt-cacher-ng; then
      for f in "${ac_chg[@]}"; do cp -a "$bak/${f//\//_}" "$f"; done
      systemctl restart apt-cacher-ng 2>/dev/null; rm -rf -- "$bak"
      echo "apt-cacher-ng did not start with the new settings - old files put back"; return 1
    fi
    rm -rf -- "$bak"
  }
  if (( ${#ac_chg[@]} == 0 )); then ok "apt-cacher-ng: no tunnels, only its own documentation published, Debian mirrors only"
  elif [[ ${ACNG_FIX:-yes} == [Nn][Oo] ]]; then report "apt-cacher-ng settings left (ACNG_FIX=no)"
  elif forensics_gate "edit apt-cacher-ng settings"; then fix "apt-cacher-ng settings in ${ac_chg[*]} (restarted; put back if it does not start)" ac_fix; fi
  acs=/etc/apt-cacher-ng/security.conf
  if [[ -f $acs ]]; then
    m=$(stat -c %a "$acs"); o=$(stat -c %U "$acs")
    if (( 8#$m & 8#077 )) || [[ $o != apt-cacher-ng && $o != root ]]; then
      fix "security.conf readable only by apt-cacher-ng and root (was $o, mode $m)" sh -c "chown apt-cacher-ng:apt-cacher-ng '$acs' 2>/dev/null || chown root:root '$acs'; chmod 600 '$acs'"
    else ok "security.conf mode $m owner $o"; fi
  fi
  for f in /etc/apt-cacher-ng/*.conf; do [[ -f $f ]] || continue; m=$(stat -c %a "$f"); (( 8#$m & 8#002 )) && fix "chmod o-w $f (was $m)" chmod o-w "$f"; done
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
    local f bak; bak=$(mktemp -d) || return 1
    for f in "${rs_chg[@]}"; do cp -a "$f" "$bak/$(echo "$f" | tr / _)"; done
    for f in "${rs_chg[@]}"; do edit_file_with "$f" rsyslog_stream "$f" || return 1; done
    if ! rsyslogd -N1 >/dev/null 2>&1; then
      for f in "${rs_chg[@]}"; do cp -a "$bak/$(echo "$f" | tr / _)" "$f"; done; rm -rf "$bak"; echo "rsyslogd -N1 failed after the edit - files restored"; return 1
    fi
    rm -rf "$bak"; systemctl try-restart rsyslog 2>/dev/null || true
  }
  if (( ${#rs_chg[@]} )); then
    if [[ ${RSYSLOG_FIX:-yes} == [Nn][Oo] ]]; then report "rsyslog settings left (RSYSLOG_FIX=no)"
    elif forensics_gate "edit rsyslog settings"; then fix "rsyslog settings in ${rs_chg[*]} (rsyslogd -N1 checked)" rsc_fix; fi
  else ok "rsyslog: create modes, control characters and AllowedSender as they should be"; fi
  for f in "${rsf[@]}"; do m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
fi

section "xrdp settings (XRDP_FIX)"
# xrdp.ini(5) and sesman.ini(5): connections encrypted with TLS (security_layer rdp -> tls), high encryption, TLS 1.2
# and 1.3 only; the session manager only on the loopback address, no root logins, at most 3 password tries, a
# disconnected session closed within an hour; with XRDP_GROUP (the README's group) only its members get a session
# (TerminalServerUsers, AlwaysGroupCheck=true). xrdp is restarted, and the files come back if it does not start.
if [[ -f /etc/xrdp/xrdp.ini || -f /etc/xrdp/sesman.ini ]]; then
  xi=/etc/xrdp/xrdp.ini; si=/etc/xrdp/sesman.ini; xs=(); ss=()
  iget() { awk -F= -v sec="$2" -v k="$3" '/^[ \t]*\[/ { c=$0; gsub(/^[ \t]*\[|\][ \t]*$/,"",c); next } c==sec && $1==k { v=$2 } END { print v }' "$1" 2>/dev/null; }
  if [[ -f $xi ]]; then
    if [[ $(iget $xi Globals security_layer) == rdp ]]; then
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
    case $(iget $xi Globals crypt_level) in none|low|medium|client) xs+=("Globals|crypt_level|high") ;; esac
    sp=$(iget $xi Globals ssl_protocols); [[ -n $sp && $sp =~ TLSv1(,|$|[[:space:]]|\.1) ]] && xs+=("Globals|ssl_protocols|TLSv1.2, TLSv1.3")
  fi
  if [[ -f $si ]]; then
    la=$(iget $si Globals ListenAddress); [[ -n $la && ! $la =~ ^(127\.0\.0\.1|::1|localhost)$ ]] && ss+=("Globals|ListenAddress|127.0.0.1")
    [[ $(iget $si Security AllowRootLogin) =~ ^([Tt]rue|1|[Yy]es)$ ]] && ss+=("Security|AllowRootLogin|false")
    mr=$(iget $si Security MaxLoginRetry); [[ $mr =~ ^[0-9]+$ ]] && (( mr == 0 || mr > 3 )) && ss+=("Security|MaxLoginRetry|3")
    if [[ -n $XRDP_GROUP ]]; then
      [[ $(iget $si Security TerminalServerUsers) == "$XRDP_GROUP" ]] || ss+=("Security|TerminalServerUsers|$XRDP_GROUP")
      [[ $(iget $si Security AlwaysGroupCheck) =~ ^([Tt]rue|1)$ ]] || ss+=("Security|AlwaysGroupCheck|true")
      getent group "$XRDP_GROUP" >/dev/null || report "XRDP_GROUP $XRDP_GROUP does not exist yet (GROUPS_CREATE makes it in 10-users.sh)"
    fi
    dt=$(iget $si Sessions DisconnectedTimeLimit); [[ $dt =~ ^[0-9]+$ ]] && (( dt == 0 || dt > 3600 )) && ss+=("Sessions|DisconnectedTimeLimit|3600")
  fi
  xr_fix() {
    local bak; bak=$(mktemp -d) || return 1
    [[ -f $xi ]] && cp -a "$xi" "$bak/"; [[ -f $si ]] && cp -a "$si" "$bak/"
    (( ${#xs[@]} )) && { edit_file_with "$xi" ini_set_stream "$xi" "${xs[@]}" || return 1; }
    (( ${#ss[@]} )) && { edit_file_with "$si" ini_set_stream "$si" "${ss[@]}" || return 1; }
    systemctl restart xrdp-sesman xrdp 2>/dev/null; sleep 1
    if systemctl is-enabled --quiet xrdp 2>/dev/null && ! systemctl is-active --quiet xrdp; then
      [[ -f $bak/xrdp.ini ]] && cp -a "$bak/xrdp.ini" "$xi"; [[ -f $bak/sesman.ini ]] && cp -a "$bak/sesman.ini" "$si"
      systemctl restart xrdp-sesman xrdp 2>/dev/null; rm -rf "$bak"; echo "xrdp did not start with the new settings - files restored"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#xs[@]} + ${#ss[@]} )); then
    if [[ ${XRDP_FIX:-yes} == [Nn][Oo] ]]; then report "xrdp settings left (XRDP_FIX=no): ${xs[*]} ${ss[*]}"
    else fix "xrdp: ${xs[*]} ${ss[*]} (xrdp restarted)" xr_fix; fi
  else ok "xrdp: TLS, high encryption, TLS 1.2+, sesman on loopback, no root, at most 3 tries"; fi
  for f in "$xi" "$si"; do [[ -f $f ]] || continue; m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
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
  od_fix() {
    local bak; bak=$(mktemp) || return 1; cp -a "$od" "$bak"
    edit_file_with "$od" opendkim_stream "$od" "$od_svc" "${OPENDKIM_INTERNAL:-}" || { rm -f "$bak"; return 1; }
    if ! opendkim -n -x "$od" >/dev/null 2>&1; then cp -a "$bak" "$od"; rm -f "$bak"; echo "opendkim -n refused the new settings - file restored"; return 1; fi
    systemctl restart opendkim 2>/dev/null; sleep 1
    if systemctl is-enabled --quiet opendkim 2>/dev/null && ! systemctl is-active --quiet opendkim; then
      cp -a "$bak" "$od"; systemctl restart opendkim 2>/dev/null; rm -f "$bak"; echo "opendkim did not start with the new settings - file restored"; return 1
    fi
    rm -f "$bak"
  }
  if ! diff -q <(opendkim_stream "$od" "$od_svc" "${OPENDKIM_INTERNAL:-}") "$od" >/dev/null; then
    if [[ ${OPENDKIM_FIX:-yes} == [Nn][Oo] ]]; then report "OpenDKIM settings left (OPENDKIM_FIX=no)"
    else fix "OpenDKIM: account, UMask, rsa-sha256, key size, safe keys, version header, InternalHosts in $od (checked, restarted)" od_fix; fi
  else ok "OpenDKIM: own account, UMask, rsa-sha256, 1024-bit keys, safe keys, no version header"; fi
  m=$(stat -c %a "$od"); (( 8#$m & 8#022 )) && fix "chmod go-w $od (was $m)" chmod go-w "$od"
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
    m=$(stat -c %a "$f"); g=$(stat -c %G "$f"); o=$(stat -c %U "$f")
    od_reads "$f" && before=1
    # The daemon reads it neither as owner nor through its group (only through "others", or not at all): make it the owner.
    if [[ -n $od_u && $od_u != root && $o != "$od_u" && $g != "$od_g" ]]; then chown "$od_u" "$f"; before=1; fi
    # Group read stays only when the daemon reads through its group: a file the daemon owns needs no group access.
    o=$(stat -c %U "$f"); gmask=0; [[ -n $od_g && $g == "$od_g" && $o != "$od_u" ]] && { [[ $kind == DIR ]] && gmask=5 || gmask=4; }
    want=$(printf '%o' $(( (8#$m & 8#700) | (8#$m & (gmask << 3)) )))
    [[ $want == "$m" ]] || chmod "$want" "$f"
    if (( before )) && ! od_reads "$f"; then chmod "$m" "$f"; chown "$o:$g" "$f"; echo "$od_u could no longer read $f - mode and owner put back"; return 1; fi
  }
  od_need() { # PATH DIR|KEY: is there anything for od_perm to do?
    local m g o gmask; m=$(stat -c %a "$1"); g=$(stat -c %G "$1"); o=$(stat -c %U "$1"); od_reads "$1" || return 0
    gmask=0; [[ -n $od_g && $g == "$od_g" && $o != "$od_u" ]] && { [[ $2 == DIR ]] && gmask=5 || gmask=4; }
    (( 8#$m & 8#077 & ~(gmask << 3) ))
  }
  for d in /etc/dkimkeys /etc/opendkim/keys; do [[ -d $d ]] || continue
    od_need "$d" DIR && fix "DKIM key folder $d: no access for others, group only the daemon's (was $(stat -c '%a %U:%G' "$d"))" od_perm "$d" DIR; done
  for k in $(printf '%s\n' "${od_keys[@]}" | sort -u); do
    [[ $k == *.txt ]] && continue   # the public half (DNS record) may be read
    od_need "$k" KEY && fix "DKIM private key $k: readable only by its owner and the daemon's group (was $(stat -c '%a %U:%G' "$k"))" od_perm "$k" KEY; done
fi

section "RabbitMQ settings (RABBITMQ_FIX)"
# rabbitmq.conf: the guest account only from this machine, the management page only on the loopback address unless
# RABBITMQ_MGMT_REMOTE=yes, no cross-site (CORS) origins for the management API, no definitions file from no package
# loaded at start, connections logged. rabbitmq-server is restarted, and the file comes back if it does not start.
rq=/etc/rabbitmq/rabbitmq.conf
if [[ -f $rq ]]; then
  rq_bad=""
  while read -r p; do [[ -n $p ]] || continue; [[ -e $p ]] && is_pkg_file "$p" && continue; rq_bad+="$p"$'\n'
    report "RabbitMQ loads definitions (users, permissions) from $p at start - from no package; check it"; done < <(
    awk -F= '!/^[ \t]*#/ { k=$1; gsub(/[ \t]/, "", k); if (k == "load_definitions") { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v } }' "$rq")
  rq_fix() {
    local bak; bak=$(mktemp) || return 1; cp -a "$rq" "$bak"
    edit_file_with "$rq" rabbitmq_stream "$rq" "${RABBITMQ_MGMT_REMOTE:-no}" "$rq_bad" || { rm -f "$bak"; return 1; }
    systemctl restart rabbitmq-server 2>/dev/null; sleep 3
    if systemctl is-enabled --quiet rabbitmq-server 2>/dev/null && ! systemctl is-active --quiet rabbitmq-server; then
      cp -a "$bak" "$rq"; systemctl restart rabbitmq-server 2>/dev/null; rm -f "$bak"; echo "rabbitmq-server did not start with the new settings - file restored"; return 1
    fi
    rm -f "$bak"
  }
  if ! diff -q <(rabbitmq_stream "$rq" "${RABBITMQ_MGMT_REMOTE:-no}" "$rq_bad") "$rq" >/dev/null; then
    if [[ ${RABBITMQ_FIX:-yes} == [Nn][Oo] ]]; then report "RabbitMQ settings left (RABBITMQ_FIX=no)"
    else fix "RabbitMQ: guest only from this machine, management on loopback, no CORS, unknown definitions, connection log in $rq (restarted)" rq_fix; fi
  else ok "RabbitMQ: guest only local, management not on every address, no CORS, connections logged"; fi
  m=$(stat -c %a "$rq"); (( 8#$m & 8#022 )) && fix "chmod go-w $rq (was $m)" chmod go-w "$rq"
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
    local bak; bak=$(mktemp) || return 1; cp -a "$bb" "$bak"
    edit_file_with "$bb" bitlbee_stream "$bb" "$bb_svc" "${BITLBEE_AUTHMODE:-}" "${BITLBEE_PROXY:-no}" || { rm -f "$bak"; return 1; }
    systemctl restart bitlbee 2>/dev/null; sleep 1
    if systemctl is-enabled --quiet bitlbee 2>/dev/null && ! systemctl is-active --quiet bitlbee; then
      cp -a "$bak" "$bb"; systemctl restart bitlbee 2>/dev/null; rm -f "$bak"; echo "bitlbee did not start with the new settings - file restored"; return 1
    fi
    rm -f "$bak"
  }
  if ! diff -q <(bitlbee_stream "$bb" "$bb_svc" "${BITLBEE_AUTHMODE:-}" "${BITLBEE_PROXY:-no}") "$bb" >/dev/null; then
    if [[ ${BITLBEE_FIX:-yes} == [Nn][Oo] ]]; then report "BitlBee settings left (BITLBEE_FIX=no)"
    else fix "BitlBee: own account, no plain OperPassword, no Proxy, AuthMode in $bb (restarted)" bb_fix; fi
  else ok "BitlBee: own account, no plain OperPassword, no Proxy"; fi
  m=$(stat -c %a "$bb"); (( 8#$m & 8#027 )) && fix "chmod 640 $bb (was $m; it holds passwords)" chmod 640 "$bb"
  if [[ -d /var/lib/bitlbee ]]; then
    m=$(stat -c %a /var/lib/bitlbee); (( 8#$m & 8#077 )) && fix "chmod 700 /var/lib/bitlbee (saved chat accounts, was $m)" chmod 700 /var/lib/bitlbee
    for f in /var/lib/bitlbee/*; do [[ -f $f ]] || continue; m=$(stat -c %a "$f"); (( 8#$m & 8#077 )) && fix "chmod 600 $f (was $m)" chmod 600 "$f"; done
  fi
fi

section "memcached settings (MEMCACHED_FIX)"
# memcached(1): only on 127.0.0.1 unless MEMCACHED_REMOTE=yes, no UDP port, no shutdown command. Restarted, and the
# file comes back if it does not start.
mcf=/etc/memcached.conf
if [[ -f $mcf ]]; then
  if ! diff -q <(memcached_conf_stream "$mcf" "${MEMCACHED_REMOTE:-no}") "$mcf" >/dev/null; then
    mc_fix() {
      local bak; bak=$(mktemp) || return 1; cp -a "$mcf" "$bak"
      edit_file_with "$mcf" memcached_conf_stream "$mcf" "${MEMCACHED_REMOTE:-no}" || { rm -f "$bak"; return 1; }
      systemctl restart memcached 2>/dev/null; sleep 1
      if systemctl is-enabled --quiet memcached 2>/dev/null && ! systemctl is-active --quiet memcached; then
        cp -a "$bak" "$mcf"; systemctl restart memcached 2>/dev/null; rm -f "$bak"; echo "memcached did not start with the new settings - file restored"; return 1
      fi
      rm -f "$bak"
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
  nb_bad=""
  while read -r p; do [[ -n $p ]] || continue; [[ -e $p ]] && is_pkg_file "$p" && continue; nb_bad+="$p"$'\n'
    report "nbd-server runs $p (prerun/postrun) - from no package"; done < <(awk -F= '!/^[ \t]*[#;]/ && $1 ~ /^[ \t]*(pre|post)run[ \t]*$/ { v=$2; sub(/^[ \t]+/, "", v); sub(/[ \t].*/, "", v); print v }' "${nb_files[@]}")
  nb_chg=(); for f in "${nb_files[@]}"; do
    w=main; [[ $f == "$nb_main" ]] || w=part
    diff -q <(nbd_stream "$f" "$w" "$nb_svc" "$nb_bad" "${NBD_READONLY_EXPORTS[*]}") "$f" >/dev/null || nb_chg+=("$f"); done
  nb_auth=$(awk -F= '!/^[ \t]*[#;]/ && $1 ~ /^[ \t]*authfile[ \t]*$/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "$nb_main")
  [[ -z $nb_auth && -f /etc/nbd-server/allow ]] && nb_auth=/etc/nbd-server/allow
  [[ -n $nb_auth && -f $nb_auth ]] && ! diff -q <(nbd_allow_stream "$nb_auth") "$nb_auth" >/dev/null && nb_chg+=("$nb_auth")
  nb_fix() {
    local bak f; bak=$(mktemp -d) || return 1
    for f in "${nb_chg[@]}"; do cp -a "$f" "$bak/$(echo "$f" | tr / _)"; done
    for f in "${nb_chg[@]}"; do
      if [[ $f == "$nb_auth" ]]; then edit_file_with "$f" nbd_allow_stream "$f" || return 1
      else w=main; [[ $f == "$nb_main" ]] || w=part
        edit_file_with "$f" nbd_stream "$f" "$w" "$nb_svc" "$nb_bad" "${NBD_READONLY_EXPORTS[*]}" || return 1; fi
    done
    systemctl restart nbd-server 2>/dev/null; sleep 1
    if systemctl is-enabled --quiet nbd-server 2>/dev/null && ! systemctl is-active --quiet nbd-server; then
      for f in "${nb_chg[@]}"; do cp -a "$bak/$(echo "$f" | tr / _)" "$f"; done
      systemctl restart nbd-server 2>/dev/null; rm -rf "$bak"; echo "nbd-server did not start with the new settings - files restored"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#nb_chg[@]} )); then
    if [[ ${NBD_FIX:-yes} == [Nn][Oo] ]]; then report "nbd-server settings left (NBD_FIX=no): ${nb_chg[*]}"
    else fix "nbd-server: root account, export list, unknown prerun/postrun, system exports, open authfile in ${nb_chg[*]} (restarted)" nb_fix; fi
  else ok "nbd-server: own account, no export list, no unknown prerun, no system export"; fi
  while read -r e; do [[ -f $e ]] || continue; m=$(stat -c %a "$e"); (( 8#$m & 8#022 )) && fix "chmod go-w $e (nbd export, was $m)" chmod go-w "$e"
  done < <(awk -F= '!/^[ \t]*[#;]/ && $1 ~ /^[ \t]*exportname[ \t]*$/ { v=$2; gsub(/^[ \t]+|[ \t]+$/, "", v); print v }' "${nb_files[@]}")
  for f in "${nb_files[@]}"; do m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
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
    awk '!/^[ \t]*#/ && $1=="allow" && (NF==1 || $2=="all")' "$f" | grep -q . && (( ${#CHRONY_ALLOW[@]} == 0 )) &&
      report "$f answers NTP for every address (allow all) - set CHRONY_ALLOW to the README's networks"
    if (( ${#CHRONY_SERVERS[@]} == 0 )) && ! is_pkg_file "$f"; then
      awk '!/^[ \t]*#/ && ($1=="server" || $1=="pool" || $1=="peer") {print $1, $2}' "$f" | while read -r k h; do
        report "$f (from no package): chrony $k $h - if the README does not name it, list the README's servers in CHRONY_SERVERS"; done
    fi
  done
  cr_fix() {
    local f bak; bak=$(mktemp -d) || return 1
    for f in "${cr_changed[@]}"; do cp -a "$f" "$bak/$(echo "$f" | tr / _)"; done
    for f in "${cr_changed[@]}"; do edit_file_with "$f" chrony_stream "$f" "$cr_user" || return 1; done
    if ! chronyd -p >/dev/null 2>&1; then
      for f in "${cr_changed[@]}"; do cp -a "$bak/$(echo "$f" | tr / _)" "$f"; done; rm -rf "$bak"
      echo "chronyd -p failed after the edit - files restored"; return 1
    fi
    rm -rf "$bak"; systemctl try-restart chrony 2>/dev/null || systemctl try-restart chronyd 2>/dev/null || true
  }
  if (( ${#cr_changed[@]} )); then
    if [[ ${CHRONY_FIX:-yes} == [Nn][Oo] ]]; then report "chrony settings left (CHRONY_FIX=no)"
    elif forensics_gate "edit chrony settings"; then fix "fix chrony settings in ${cr_changed[*]} (chronyd -p checked)" cr_fix; fi
  else ok "chrony: own account, chronyc only from here, no local clock, no allow-all, no unnamed server"; fi
  for f in "${cr_files[@]}"; do m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  for k in /etc/chrony/chrony.keys /etc/chrony.keys; do
    [[ -f $k ]] || continue; m=$(stat -c %a "$k")
    (( 8#$m & 8#027 )) && fix "chmod u=rw,g=r,o= $k (was $m; chrony's keys are secret)" chmod 640 "$k"
  done
fi

section "dnsmasq settings (DNSMASQ_FIX)"
dm_files=(); for f in /etc/dnsmasq.conf /etc/dnsmasq.d/*; do [[ -f $f && $f != *.dpkg-* && $f != *~ ]] && dm_files+=("$f"); done
if (( ${#dm_files[@]} )) && command -v dnsmasq >/dev/null; then
  own=$(hostname -I 2>/dev/null); dm_changed=()
  for f in "${dm_files[@]}"; do
    bad=""; while IFS= read -r p; do [[ -n $p ]] || continue; is_pkg_file "$p" || bad+="$p "; done < <(dnsmasq_progs "$f")
    if [[ -n $(diff <(dnsmasq_stream "$f" "$bad" "$own") "$f") ]]; then
      dm_changed+=("$f"); report "$f: $(diff <(dnsmasq_stream "$f" "$bad" "$own") "$f" | grep -c '^>') setting(s) to change (root user, log outside /var/log, unknown script, outside answer, TFTP root, upstream)"
    fi
    grep -qE '^[[:space:]]*tftp-root[[:space:]]*=[[:space:]]*/([[:space:]]*|,.*)$' "$f" && [[ -z ${DNSMASQ_TFTP_ROOT:-} ]] &&
      report "$f serves TFTP from / (the whole disk) - set DNSMASQ_TFTP_ROOT to the README's folder"
  done
  dm_fix() {
    local f bak; bak=$(mktemp -d) || return 1
    for f in "${dm_changed[@]}"; do cp -a "$f" "$bak/$(basename "$f")"; done
    for f in "${dm_changed[@]}"; do
      bad=""; while IFS= read -r p; do [[ -n $p ]] || continue; is_pkg_file "$p" || bad+="$p "; done < <(dnsmasq_progs "$f")
      edit_file_with "$f" dnsmasq_stream "$f" "$bad" "$own" || return 1
    done
    if ! dnsmasq --test >/dev/null 2>&1; then
      for f in "${dm_changed[@]}"; do cp -a "$bak/$(basename "$f")" "$f"; done; rm -rf "$bak"; echo "dnsmasq --test failed after the edit - files restored"; return 1
    fi
    rm -rf "$bak"; systemctl try-restart dnsmasq 2>/dev/null || true
  }
  if (( ${#dm_changed[@]} )); then
    if [[ ${DNSMASQ_FIX:-yes} == [Nn][Oo] ]]; then report "dnsmasq settings left (DNSMASQ_FIX=no)"
    elif forensics_gate "edit dnsmasq settings"; then fix "fix dnsmasq settings in ${dm_changed[*]} (dnsmasq --test checked)" dm_fix; fi
  else ok "dnsmasq: no root user, outside log, unknown script or outside answer"; fi
  for f in "${dm_files[@]}"; do m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  tr=$(awk -F= '/^[ \t]*tftp-root[ \t]*=/ {v=$2; sub(/,.*/,"",v); gsub(/[ \t]/,"",v)} END {print v}' "${dm_files[@]}")
  if [[ -n $tr && $tr != / && -d $tr ]] && (( 8#$(stat -c %a "$tr") & 8#022 )); then
    fix "chmod go-w $tr (dnsmasq's TFTP folder, was $(stat -c %a "$tr"))" chmod go-w "$tr"
  fi
fi

section "Firebird settings (FIREBIRD_FIX)"
# firebird_conf_stream, firebird_dbconf_stream and firebird_db_dirs in lib/common.sh (see there). firebird.conf loses
# write access for group and others. The server is restarted and both files put back if it does not come back.
FBD=/etc/firebird/3.0; FBC=$FBD/firebird.conf; FBDB=$FBD/databases.conf
if [[ -f $FBC && ${FIREBIRD_FIX,,} != no ]]; then
  fb_dirs=$(firebird_db_dirs "$FBDB"); fb_svc=$(systemctl list-unit-files 'firebird*.service' --no-legend 2>/dev/null | awk 'NR==1{print $1}')
  fb_same() { cmp -s <(firebird_conf_stream "$FBC" "$fb_dirs") "$FBC" && { [[ ! -f $FBDB ]] || cmp -s <(firebird_dbconf_stream "$FBDB") "$FBDB"; }; }
  if fb_same && ! (( 8#$(stat -c %a "$FBC") & 8#022 )); then ok "firebird: no legacy logins, wire encryption, no outside libraries or files, databases only in $fb_dirs"
  else
    diff <(firebird_conf_stream "$FBC" "$fb_dirs") "$FBC" | grep '^>' | while IFS= read -r l; do report "firebird: $FBC: ${l#> }"; done
    [[ -f $FBDB ]] && diff <(firebird_dbconf_stream "$FBDB") "$FBDB" | grep '^>' | while IFS= read -r l; do report "firebird: $FBDB: ${l#> }"; done
    fb_fix() {
      local b; b=$(mktemp -d) || return 1; cp -a "$FBC" "$b/c"; [[ -f $FBDB ]] && cp -a "$FBDB" "$b/d"
      edit_file_with "$FBC" firebird_conf_stream "$FBC" "$fb_dirs" || return 1
      [[ -f $FBDB ]] && { edit_file_with "$FBDB" firebird_dbconf_stream "$FBDB" || return 1; }
      chmod go-w "$FBC"
      [[ -n $fb_svc ]] && { systemctl try-restart "$fb_svc" 2>/dev/null || true; sleep 3; }
      if [[ -n $fb_svc ]] && systemctl is-enabled "$fb_svc" >/dev/null 2>&1 && ! systemctl is-active --quiet "$fb_svc"; then
        cp -a "$b/c" "$FBC"; [[ -f $b/d ]] && cp -a "$b/d" "$FBDB"; rm -rf "$b"; systemctl restart "$fb_svc" 2>/dev/null
        echo "$fb_svc did not start with the new settings - files put back"; return 1
      fi
      rm -rf "$b"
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
  if cmp -s <(mpd_conf_stream "$MC") "$MC" && ! (( 8#$(stat -c %a "$MC") & 8#007 )); then ok "mpd: no outside links, no zeroconf, connection limit, own account, read-only guests, file not readable by others"
  else
    diff <(mpd_conf_stream "$MC") "$MC" | grep '^>' | while IFS= read -r l; do report "mpd: $MC: ${l#> }"; done
    mp_fix() {
      local b; b=$(mktemp) || return 1; cp -a "$MC" "$b"
      edit_file_with "$MC" mpd_conf_stream "$MC" || { rm -f "$b"; return 1; }
      chmod o-rwx "$MC"; id mpd >/dev/null 2>&1 && chgrp "$(id -gn mpd)" "$MC" 2>/dev/null; chmod g+r "$MC"
      systemctl try-restart mpd 2>/dev/null || true; sleep 3
      if systemctl is-enabled mpd >/dev/null 2>&1 && ! systemctl is-active --quiet mpd; then
        cp -a "$b" "$MC"; rm -f "$b"; systemctl restart mpd 2>/dev/null; echo "mpd did not start with the new settings - file put back"; return 1
      fi
      rm -f "$b"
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

section "dnsdist settings (DNSDIST_FIX, DNSDIST_KEEP_SPOOF)"
# dnsdist_harden in lib/common.sh for /etc/dnsdist/dnsdist.conf and the folders it includes.
[[ ${DNSDIST_FIX,,} != no && -f /etc/dnsdist/dnsdist.conf ]] && dnsdist_harden /etc/dnsdist/dnsdist.conf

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

section "collectd settings (COLLECTD_FIX, COLLECTD_SERVERS, COLLECTD_SECURITY_LEVEL)"
# collectd_conf_stream in lib/common.sh over collectd.conf and every file it includes: no forwarding of the readings
# it receives, a Server outside only as the README names it (COLLECTD_SERVERS; empty: reported), SecurityLevel None
# raised in a Listen block with an AuthFile, a control socket closed to others, and no Exec of a program from no
# package. AuthFile password files lose read access for others, and the config files write access. collectd -t must
# accept the result; collectd is restarted when it ran, and every file put back if it does not come back.
CDD=/etc/collectd
if [[ -f $CDD/collectd.conf && ${COLLECTD_FIX,,} != no ]]; then
  cd_files=("$CDD/collectd.conf"); while IFS= read -r f; do [[ $f == "$CDD/collectd.conf" ]] || cd_files+=("$f"); done < <(collectd_includes "$CDD/collectd.conf")
  cd_bad=""; while IFS= read -r p; do [[ -n $p ]] && ! is_protected_path "$p" || continue; if [[ ! -e $p ]] || ! is_pkg_file "$p"; then cd_bad+="$p"$'\n'; fi; done < <(collectd_exec_programs "${cd_files[@]}")
  cd_srv="${COLLECTD_SERVERS[*]}"; cd_left=0
  cd_stream() { collectd_conf_stream "$1" "$cd_bad" "$cd_srv" "$COLLECTD_SECURITY_LEVEL"; }
  if [[ -z $cd_srv ]]; then
    while IFS= read -r l; do cd_left=1; report "collectd sends its readings to a server outside this network: $l - if the README does not name it, take the line out; COLLECTD_SERVERS lists the ones to keep"; done < <(collectd_outside_servers "" "${cd_files[@]}")
  fi
  while IFS= read -r l; do cd_left=1; report "collectd takes readings from any sender: $l - it needs an AuthFile with a user per sender before SecurityLevel${COLLECTD_SECURITY_LEVEL:+ $COLLECTD_SECURITY_LEVEL} can be set (without one collectd closes the port)"; done < <(collectd_open_listens "${cd_files[@]}")
  cd_auth=(); while IFS= read -r p; do [[ -f $p ]] && (( 8#$(stat -Lc %a "$p") & 8#007 )) && cd_auth+=("$p"); done < <(awk "$COLLECTD_AWK"' key($0) == "authfile" { print arg($0, 2) }' "${cd_files[@]}" </dev/null | sort -u)
  cd_chg=(); for f in "${cd_files[@]}"; do { ! cmp -s <(cd_stream "$f") "$f" || (( 8#$(stat -Lc %a "$f") & 8#022 )); } && cd_chg+=("$f"); done
  if (( ${#cd_chg[@]} == 0 && ${#cd_auth[@]} == 0 )); then (( cd_left )) || ok "collectd: no forwarding, no outside server, closed socket, no unknown Exec, password files not readable by others"
  else
    for f in "${cd_chg[@]}"; do diff <(cd_stream "$f") "$f" | grep '^>' | while IFS= read -r l; do report "collectd: $f: ${l#> }"; done; done
    for p in "${cd_auth[@]}"; do report "collectd: password file $p is readable by other users"; done
    cd_fix() {
      local b f was; b=$(mktemp -d) || return 1; was=$(systemctl is-active collectd 2>/dev/null)
      files_save "$b" "${cd_chg[@]}" || { rm -rf "$b"; return 1; }
      for f in "${cd_chg[@]}"; do edit_file_with "$f" cd_stream "$f" || { files_back "$b" "${cd_chg[@]}"; rm -rf "$b"; return 1; }; chmod go-w "$f"; done
      for f in "${cd_auth[@]}"; do backup_file "$f"; chmod o-rwx "$f"; done
      if command -v collectd >/dev/null && ! collectd -t -C "$CDD/collectd.conf" >/dev/null 2>&1; then
        files_back "$b" "${cd_chg[@]}"; rm -rf "$b"; echo "collectd -t rejects the edited settings - files put back"; return 1
      fi
      if [[ $was == active ]]; then
        systemctl restart collectd 2>/dev/null; sleep 3
        if ! systemctl is-active --quiet collectd; then
          files_back "$b" "${cd_chg[@]}"; rm -rf "$b"
          systemctl restart collectd 2>/dev/null; echo "collectd did not start with the new settings - files put back"; return 1
        fi
      fi
      rm -rf "$b"
    }
    if forensics_gate "edit collectd's settings"; then fix "collectd settings in ${cd_chg[*]:-(modes only)} (checked with collectd -t; restarted when it ran)" cd_fix; fi
  fi
fi

section "apcupsd settings (APCUPSD_FIX, APCUPSD_BATTERYLEVEL, APCUPSD_MINUTES, APCUPSD_NISIP)"
# apcupsd_conf_stream in lib/common.sh: shutdown thresholds back to at least the README's (or Debian's) values, event
# scripts only from /etc/apcupsd, and the status server on this machine only. apcupsd.conf loses write access for group
# and others. apcupsd is restarted when it was running, and the file put back if it does not come back.
AC=/etc/apcupsd/apcupsd.conf
if [[ -f $AC && ${APCUPSD_FIX,,} != no ]]; then
  if cmp -s <(apcupsd_conf_stream "$AC") "$AC" && ! (( 8#$(stat -c %a "$AC") & 8#022 )); then ok "apcupsd: shutdown thresholds, event scripts from /etc/apcupsd, status server on ${APCUPSD_NISIP:-127.0.0.1}, file not writable by others"
  else
    diff <(apcupsd_conf_stream "$AC") "$AC" | grep '^>' | while IFS= read -r l; do report "apcupsd: $AC: ${l#> }"; done
    ap_fix() {
      local b was; b=$(mktemp -d) || return 1; files_save "$b" "$AC" || return 1; was=$(systemctl is-active apcupsd 2>/dev/null)
      edit_file_with "$AC" apcupsd_conf_stream "$AC" || { files_back "$b" "$AC"; rm -rf "$b"; return 1; }
      chmod go-w "$AC"
      if [[ $was == active ]]; then
        systemctl restart apcupsd 2>/dev/null; sleep 3
        if ! systemctl is-active --quiet apcupsd; then
          files_back "$b" "$AC"; rm -rf "$b"; systemctl restart apcupsd 2>/dev/null; echo "apcupsd did not start with the new settings - file put back"; return 1
        fi
      fi
      rm -rf "$b"
    }
    if forensics_gate "edit apcupsd's settings"; then fix "apcupsd settings in $AC (restarted when it ran; put back if it does not start)" ap_fix; fi
  fi
fi

section "NRPE (NRPE_FIX, NRPE_ALLOWED_HOSTS, NRPE_ARGS)"
# nrpe_cfg_stream in lib/common.sh over nrpe.cfg and every nrpe.d drop-in: no arguments from the caller, no $(...) in
# commands, no weak random seed, TLS 1.2 or newer, no allowed_hosts entry that lets any address in, and no command
# that runs what the caller sends. NRPE_OPTS in /etc/default/nagios-nrpe-server loses -n (no TLS). The files lose
# write access for group and others. nagios-nrpe-server is restarted and every file put back if it does not come back.
NC=/etc/nagios/nrpe.cfg
if [[ -f $NC && ${NRPE_FIX,,} != no ]]; then
  nr_files=("$NC"); for f in /etc/nagios/nrpe.d/*.cfg /etc/nagios/nrpe_local.cfg; do [[ -f $f ]] && nr_files+=("$f"); done
  nr_def=/etc/default/nagios-nrpe-server
  nr_stream() { if [[ $1 == "$nr_def" ]]; then sed -E '/^[[:space:]]*NRPE_OPTS=/{s/(["[:space:]=])-n([[:space:]"]|$)/\1\2/g; s/=" /="/}' "$1"
                elif [[ $1 == "$NC" ]]; then nrpe_cfg_stream "$1" 1; else nrpe_cfg_stream "$1"; fi; }
  [[ -f $nr_def ]] && nr_files+=("$nr_def")
  nr_bad=(); for f in "${nr_files[@]}"; do { ! cmp -s <(nr_stream "$f") "$f" || (( 8#$(stat -c %a "$f") & 8#022 )); } && nr_bad+=("$f"); done
  (( ${#NRPE_ALLOWED_HOSTS[@]} )) || report "nrpe: set NRPE_ALLOWED_HOSTS to the README's monitoring server(s); now only any-address entries are dropped"
  if (( ${#nr_bad[@]} == 0 )); then ok "nrpe: no caller arguments, no \$(...), TLS 1.2+, only listed hosts, files not writable by others"
  else
    for f in "${nr_bad[@]}"; do diff <(nr_stream "$f") "$f" | grep '^>' | while IFS= read -r l; do report "nrpe: $f: ${l#> }"; done; done
    nr_fix() {
      local b f; b=$(mktemp -d) || return 1; for f in "${nr_bad[@]}"; do cp -a "$f" "$b/$(echo "$f" | tr / _)"; done
      for f in "${nr_bad[@]}"; do edit_file_with "$f" nr_stream "$f" || return 1; chmod go-w "$f"; done
      systemctl try-restart nagios-nrpe-server 2>/dev/null || true; sleep 3
      if systemctl is-enabled nagios-nrpe-server >/dev/null 2>&1 && ! systemctl is-active --quiet nagios-nrpe-server; then
        for f in "${nr_bad[@]}"; do cp -a "$b/$(echo "$f" | tr / _)" "$f"; done; rm -rf "$b"
        systemctl restart nagios-nrpe-server 2>/dev/null; echo "nagios-nrpe-server did not start with the new settings - files put back"; return 1
      fi
      rm -rf "$b"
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
  if cmp -s <(bacula_fd_stream "$BF") "$BF" && ! (( 8#$(stat -c %a "$BF") & 8#007 )); then ok "bacula-fd: only the listed directors (${bf_dirs:-none}), file not readable by others"
  else
    diff <(bacula_fd_stream "$BF") "$BF" | grep '^>' | while IFS= read -r l; do report "bacula-fd: $BF: ${l#> }"; done
    bf_fix() {
      local b; b=$(mktemp) || return 1; cp -a "$BF" "$b"
      edit_file_with "$BF" bacula_fd_stream "$BF" || { rm -f "$b"; return 1; }
      chmod o-rwx "$BF"
      if command -v bacula-fd >/dev/null && ! bacula-fd -t -c "$BF" >/dev/null 2>&1; then
        cp -a "$b" "$BF"; rm -f "$b"; echo "bacula-fd -t refused the new file - put back"; return 1
      fi
      systemctl try-restart bacula-fd 2>/dev/null || true; sleep 3
      if systemctl is-enabled bacula-fd >/dev/null 2>&1 && ! systemctl is-active --quiet bacula-fd; then
        cp -a "$b" "$BF"; rm -f "$b"; systemctl restart bacula-fd 2>/dev/null; echo "bacula-fd did not start with the new settings - file put back"; return 1
      fi
      rm -f "$b"
    }
    if forensics_gate "edit bacula-fd's settings"; then fix "bacula-fd: only BACULA_DIRECTORS may connect, Monitor = yes for BACULA_MONITORS, $BF not readable by others (bacula-fd -t; restarted)" bf_fix; fi
  fi
fi

section "InfluxDB settings (INFLUXDB_FIX)"
# influx_conf_stream in lib/common.sh (see there); the file loses write access for group and others. influxdb is
# restarted and the file put back if it does not come back.
IX=/etc/influxdb/influxdb.conf
if [[ -f $IX && ${INFLUXDB_FIX,,} != no ]]; then
  if cmp -s <(influx_conf_stream "$IX") "$IX" && ! (( 8#$(stat -c %a "$IX") & 8#022 )); then ok "influxdb: authentication on, no profiler, no Flux, requests logged, certificates checked"
  else
    diff <(influx_conf_stream "$IX") "$IX" | grep '^>' | while IFS= read -r l; do report "influxdb: $IX: ${l#> }"; done
    ix_fix() {
      local b; b=$(mktemp) || return 1; cp -a "$IX" "$b"
      edit_file_with "$IX" influx_conf_stream "$IX" || { rm -f "$b"; return 1; }
      chmod go-w "$IX"
      # Stopped, it is not restarted (try-restart): influxd's own config check judges the file instead.
      if ! systemctl is-active --quiet influxdb 2>/dev/null && command -v influxd >/dev/null && ! influxd config -config "$IX" >/dev/null 2>&1; then
        cp -a "$b" "$IX"; rm -f "$b"; echo "influxd config refuses the new settings - file put back"; return 1
      fi
      systemctl try-restart influxdb 2>/dev/null || true; sleep 3
      if systemctl is-enabled influxdb >/dev/null 2>&1 && ! systemctl is-active --quiet influxdb; then
        cp -a "$b" "$IX"; rm -f "$b"; systemctl restart influxdb 2>/dev/null; echo "influxdb did not start with the new settings - file put back"; return 1
      fi
      rm -f "$b"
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
      local b t; b=$(mktemp -d) || return 1; for t in "$GI" "${gt_tmpl[@]}"; do cp -a "$t" "$b/$(echo "$t" | tr / _)"; done
      edit_file_with "$GI" gitea_ini_stream "$GI" || return 1
      for t in "${gt_tmpl[@]}"; do edit_file_with "$t" gitea_template_stream "$t" || return 1; done
      systemctl try-restart gitea 2>/dev/null || true; sleep 3
      if systemctl is-enabled gitea >/dev/null 2>&1 && ! systemctl is-active --quiet gitea; then
        for t in "$GI" "${gt_tmpl[@]}"; do cp -a "$b/$(echo "$t" | tr / _)" "$t"; done; rm -rf "$b"
        systemctl restart gitea 2>/dev/null; echo "gitea did not start with the new settings - files put back"; return 1
      fi
      rm -rf "$b"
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
      local b; b=$(mktemp) || return 1; cp -a "$AF" "$b"; edit_file_with "$AF" afp_conf_stream "$AF" || { rm -f "$b"; return 1; }
      systemctl try-restart netatalk 2>/dev/null || true; sleep 2
      if systemctl is-enabled netatalk >/dev/null 2>&1 && ! systemctl is-active --quiet netatalk; then
        cp -a "$b" "$AF"; rm -f "$b"; systemctl restart netatalk 2>/dev/null; echo "netatalk did not start with the new settings - old file put back"; return 1
      fi
      rm -f "$b"
    }
    if [[ ${NETATALK_FIX,,} == no ]]; then report "netatalk settings left (NETATALK_FIX=no)"
    elif forensics_gate "edit $AF"; then fix "Netatalk settings in $AF (restarted; put back if it does not start)" afp_fix; fi
  fi
  grep -qiE '^[[:space:]]*hosts allow[[:space:]]*=' "$AF" || [[ -n $NETATALK_HOSTS_ALLOW ]] ||
    info "netatalk: no hosts allow - every address may connect; set NETATALK_HOSTS_ALLOW to the README's network"
  m=$(stat -c %a "$AF"); (( 8#$m & 8#022 )) && fix "chmod go-w $AF (was $m)" chmod go-w "$AF"
fi

section "PowerDNS Recursor settings (PDNS_FIX)"
# pdns_recursor_stream in lib/common.sh, for recursor.conf and the files of its include-dir. The Recursor is restarted
# and every file put back if it does not come back (rec_control ping). The include-dir loses write for others.
PR=/etc/powerdns/recursor.conf
if [[ -f $PR ]] && command -v pdns_recursor >/dev/null; then
  pr_files=("$PR"); prd=$(awk -F= '/^[ \t]*include-dir[ \t]*=/ {v=$2; gsub(/[ \t]/,"",v)} END {print v}' "$PR")
  [[ -n $prd && -d $prd ]] && for f in "$prd"/*.conf; do [[ -f $f ]] && pr_files+=("$f"); done
  pr_changed=(); for f in "${pr_files[@]}"; do
    if ! cmp -s <(pdns_recursor_stream "$f") "$f"; then pr_changed+=("$f")
      diff <(pdns_recursor_stream "$f") "$f" | grep '^>' | while IFS= read -r l; do report "pdns-recursor: $f: ${l#> }"; done; fi
  done
  pr_fix() {
    local f bak u; bak=$(mktemp -d) || return 1
    for f in "${pr_changed[@]}"; do cp -a "$f" "$bak/$(echo "$f" | tr / _)"; done
    for f in "${pr_changed[@]}"; do edit_file_with "$f" pdns_recursor_stream "$f" || return 1; done
    u=$(systemctl list-unit-files 'pdns-recursor*.service' --no-legend 2>/dev/null | awk 'NR==1{print $1}'); u=${u:-pdns-recursor.service}
    systemctl try-restart "$u" 2>/dev/null || true; sleep 3
    if systemctl is-enabled "$u" >/dev/null 2>&1 && ! systemctl is-active --quiet "$u"; then
      for f in "${pr_changed[@]}"; do cp -a "$bak/$(echo "$f" | tr / _)" "$f"; done; rm -rf "$bak"
      systemctl restart "$u" 2>/dev/null; echo "the Recursor did not start with the new settings - files put back"; return 1
    fi
    rm -rf "$bak"
  }
  if (( ${#pr_changed[@]} == 0 )); then ok "pdns-recursor: local networks only, DNSSEC, quiet, no version, web page off or local, no outside forward"
  elif [[ ${PDNS_FIX,,} == no ]]; then report "pdns-recursor settings left (PDNS_FIX=no)"
  elif forensics_gate "edit the PowerDNS Recursor settings"; then fix "PowerDNS Recursor settings in ${pr_changed[*]} (restarted; put back if it does not come back)" pr_fix; fi
  for f in "${pr_files[@]}"; do m=$(stat -c %a "$f"); (( 8#$m & 8#022 )) && fix "chmod go-w $f (was $m)" chmod go-w "$f"; done
  if [[ -n $prd && -d $prd ]] && (( 8#$(stat -c %a "$prd") & 8#022 )); then
    fix "chmod go-w $prd (the Recursor reads every file in it, was $(stat -c %a "$prd"))" chmod go-w "$prd"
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
  sa_effective() { timeout 60 perl -MMail::SpamAssassin -e 'my $s = Mail::SpamAssassin->new({local_tests_only => 1, dont_copy_prefs => 1, userprefs_filename => "/dev/null"}); $s->init(1); print $s->{conf}{required_score}, " ", ($s->{conf}{allow_user_rules} ? 1 : 0), "\n"' 2>/dev/null; }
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
cups_restart_check() { # restart cups; roll every CUPS file back if it does not come back
  systemctl try-restart cups.service 2>/dev/null
  sleep 2
  systemctl is-active -q cups.service 2>/dev/null && return 0
  local f; for f in /etc/cups/cupsd.conf /etc/cups/cups-files.conf; do [[ -f $CP_BACKUP$f ]] && cat "$CP_BACKUP$f" >"$f"; done
  systemctl restart cups.service 2>/dev/null
  echo "cups did not come back after the edits; the CUPS files were rolled back"; return 1
}
if [[ ${CUPS_HARDEN,,} != no && -f $CUPSD ]]; then
  cups_changed=0
  for kv in "$CUPSD ServerTokens" "$CUPSD LogLevel" "$CUPSD DefaultEncryption" "$CUPSD AccessLogLevel" \
            "/etc/cups/cups-files.conf FileDevice" "/etc/cups/cups-files.conf SystemGroup" "/etc/cups/cups-files.conf Sandboxing" \
            "/etc/cups/cups-files.conf LogFilePerm" "/etc/cups/cups-files.conf ConfigFilePerm"; do
    f=${kv% *}; k=${kv##* }; [[ -f $f ]] || continue
    cur=$(cups_kv_get "$f" "$k"); want=$(cups_want "$k" "$cur")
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
  if (( cups_changed )) && is_apply; then fix "restart CUPS and check it comes back" cups_restart_check; fi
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
info "for each line ask: does the README need this? Unknown program names are covered by 100-persistence.sh"
cp_done
