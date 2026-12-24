#!/usr/bin/env bash
# freebsd/40-firewall.sh - host firewall. pf (default): a default-deny-in /etc/pf.conf that lets in only the ports of
# REQUIRED_SERVICES and FW_ALLOW (ssh only when sshd is required), checked with "pfctl -nf" before it is installed,
# then pf_enable/pflog_enable and the rules loaded. ipfw when FIREWALL="ipfw" (the README asks for it): the stock
# "workstation" ruleset from rc.firewall with the same ports.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/pf.sh"
cp_init "FIREWALL" "$@"
on() { [[ ${!1,,} != no ]]; }

FW=${FIREWALL,,}
if [[ $FW == none ]]; then skip "FIREWALL=none - the firewall is left alone"; cp_done; exit 0; fi

# ---------- ports to let in ----------
section "Ports for required services"
SSH_PORTS=$( { /usr/sbin/sshd -T 2>/dev/null || /usr/local/sbin/sshd -T 2>/dev/null; } | awk 'tolower($1)=="port"{print $2}' | sort -u | tr '\n' ' ')
SSH_PORTS=${SSH_PORTS:-22}
TCP=(); UDP=()
for s in "${REQUIRED_SERVICES[@]}"; do
  got=0
  while read -r p; do
    [[ -z $p ]] && continue; got=1
    case $p in */udp) UDP+=("${p%/udp}") ;; *) TCP+=("${p%/tcp}") ;; esac
  done < <(svc_ports "$s")
  (( got )) || report "no known port for required service '$s' - add it to FW_ALLOW (e.g. \"8080/tcp\")"
  case $(svc_key "$s") in vsftpd|proftpd|pure-ftpd|ftpd) report "FTP passive data ports are not opened by these rules - if passive FTP must work from outside, add the pasv port range to FW_ALLOW" ;; esac
done
for p in "${FW_ALLOW[@]}"; do
  case $p in */udp) UDP+=("${p%/udp}") ;; */tcp) TCP+=("${p%/tcp}") ;; *[!0-9]*) err "FW_ALLOW: '$p' is not PORT/tcp or PORT/udp" ;; *) TCP+=("$p") ;; esac
done
TCP_S=$(printf '%s\n' "${TCP[@]}" | sed '/^$/d' | sort -un | tr '\n' ' '); TCP_S=${TCP_S% }
UDP_S=$(printf '%s\n' "${UDP[@]}" | sed '/^$/d' | sort -un | tr '\n' ' '); UDP_S=${UDP_S% }
info "allowed in: tcp ${TCP_S:-none}; udp ${UDP_S:-none}"
is_protected_service sshd || info "sshd is not a required service, so ssh (port $SSH_PORTS) is not let in"

# ---------- pf ----------
pf_running() { pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; }
if [[ $FW == pf ]]; then
  section "pf ruleset (/etc/pf.conf)"
  PFC=$(rc_get pf_rules 2>/dev/null); PFC=${PFC:-/etc/pf.conf}
  [[ $PFC != /etc/pf.conf ]] && info "pf_rules points at $PFC"
  NEW=$(pf_conf_text "$TCP_S" "$UDP_S")
  write_pf() {
    local t; t=$(mktemp) || return 1
    printf '%s\n' "$NEW" >"$t"
    kldstat -q -m pf || kldload -n pf    # pfctl -n still opens /dev/pf, which exists only with pf.ko loaded
    if ! pfctl -nf "$t"; then echo "pfctl -nf rejects the new ruleset; $PFC left unchanged"; rm -f "$t"; return 1; fi
    backup_file "$PFC"; put_back "$t" "$PFC"; chmod 600 "$PFC"; rm -f "$t"
  }
  need=0; why=()
  if [[ ! -f $PFC ]]; then need=1; why+=("no ruleset")
  else
    grep -Ev '^[[:space:]]*(#|$)' "$PFC" | sed 's/^/      /' | tee -a "$CP_LOG"
    is_apply && { kldstat -q -m pf || kldload -n pf; } >/dev/null 2>&1   # pfctl -n needs /dev/pf (pf.ko)
    if kldstat -q -m pf; then pfctl -nf "$PFC" >>"$CP_LOG" 2>&1 || { need=1; why+=("pfctl -nf rejects it"); }
    else info "pf.ko is not loaded, so the ruleset syntax is not checked in audit mode"; fi
    an=$(pf_inbound "$PFC")
    grep -qx BLOCK <<<"$an" || { need=1; why+=("no default 'block in' rule"); }
    grep -qx ANY <<<"$an" && { need=1; why+=("a pass-in rule without a port"); }
    allowed=" $TCP_S $UDP_S "
    while read -r _ p; do
      n=$(port_number "$p"); [[ -z $n ]] && n=$p
      [[ $allowed == *" $n "* ]] || { need=1; why+=("lets in port $p, which no required service uses"); }
    done < <(grep '^PORT ' <<<"$an")
    for n in $TCP_S $UDP_S; do
      grep '^PORT ' <<<"$an" | while read -r _ p; do [[ $(port_number "$p") == "$n" ]] && echo hit; done | grep -q hit || { need=1; why+=("no pass rule for required port $n"); }
    done
    # An anchor loaded from its own file can let in ports that pf.conf itself does not show; the rewrite drops it.
    while read -r anm af; do
      [[ -f $af ]] || continue
      aa=$(pf_inbound "$af")
      grep -qx ANY <<<"$aa" && { need=1; why+=("anchor $anm ($af) has a pass-in rule without a port"); }
      while read -r _ p; do
        n=$(port_number "$p"); [[ -z $n ]] && n=$p
        [[ $allowed == *" $n "* ]] || { need=1; why+=("anchor $anm ($af) lets in port $p, which no required service uses"); }
      done < <(grep '^PORT ' <<<"$aa")
    done < <(pf_anchor_files "$PFC")
  fi
  if (( ! need )); then ok "$PFC denies inbound by default and lets in only the required ports"
  elif on PF_REWRITE; then
    printf '%s\n' "$NEW" | sed 's/^/      new: /' | tee -a "$CP_LOG"
    fix "write a default-deny-in $PFC (old one backed up): ${why[*]}" write_pf
  else report "$PFC needs attention: ${why[*]} (PF_REWRITE=no)"; fi

  section "pf state"
  if on FIREWALL_ENABLE; then
    for kv in pf_enable=YES pflog_enable=YES; do
      k=${kv%%=*}; v=${kv#*=}; cur=$(rc_get "$k" 2>/dev/null)
      if yes_value "$cur"; then ok "$k=$cur"; else fix "sysrc $k=$v (was ${cur:-unset})" rc_set "$k" "$v"; fi
    done
    if pf_running; then
      if is_apply && (( N_CHANGED )); then fix "reload the pf rules (pfctl -f $PFC)" pfctl -f "$PFC"; else ok "pf is running"; fi
    else
      fix "start pf (service pf start: loads pf.ko, the rules, and enables it)" service pf start
      is_apply && ! pf_running && fix "enable pf directly (pfctl -f $PFC; pfctl -e)" sh -c "pfctl -f '$PFC' && pfctl -e"
    fi
    svc_running pflog || fix "start pflog (blocked packets logged to /var/log/pflog)" service pflog start
  else
    pf_running && ok "pf is running" || report "pf is not running (FIREWALL_ENABLE=no)"
  fi
  if pf_running || is_apply; then info "rules loaded now:"; pfctl -sr 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"; fi
  yes_value "$(rc_get firewall_enable 2>/dev/null)" && report "ipfw is also enabled (firewall_enable=YES) - two firewalls; the README asks for pf, so disable ipfw by hand if it gets in the way"
fi

# ---------- ipfw ----------
if [[ $FW == ipfw ]]; then
  section "ipfw (rc.firewall workstation ruleset)"
  svcs="$(for p in $TCP_S; do printf '%s/tcp ' "$p"; done)$(for p in $UDP_S; do printf '%s/udp ' "$p"; done)"; svcs=${svcs% }
  for kv in firewall_enable=YES firewall_type=workstation "firewall_myservices=$svcs" firewall_allowservices=any firewall_logdeny=YES; do
    k=${kv%%=*}; v=${kv#*=}; cur=$(rc_get "$k" 2>/dev/null)
    if [[ $cur == "$v" ]] || { [[ $k == firewall_enable ]] && yes_value "$cur"; }; then ok "$k=\"$cur\""
    elif on FIREWALL_ENABLE; then fix "sysrc $k=\"$v\" (was \"${cur:-unset}\")" rc_set "$k" "$v"
    else report "$k is \"${cur:-unset}\" (want \"$v\")"; fi
  done
  if on FIREWALL_ENABLE && is_apply && (( N_CHANGED )); then fix "(re)start ipfw with the workstation ruleset" service ipfw restart; fi
  if ipfw list >/dev/null 2>&1; then info "ipfw rules:"; ipfw list 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
  else is_apply || would "start ipfw"; fi
  yes_value "$(rc_get pf_enable 2>/dev/null)" && report "pf is also enabled (pf_enable=YES) while the config asks for ipfw"
fi
cp_done
