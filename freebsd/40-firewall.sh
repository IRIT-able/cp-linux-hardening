#!/usr/bin/env bash
# freebsd/40-firewall.sh - host firewall. pf (default): a default-deny-in /etc/pf.conf that lets in only the ports of
# REQUIRED_SERVICES and FW_ALLOW (ssh only when sshd is required), checked with "pfctl -nf" before it is installed,
# then pf_enable/pflog_enable and the rules loaded. ipfw when FIREWALL="ipfw" (the README asks for it): the stock
# "workstation" ruleset from rc.firewall with the same ports. A pf.conf with translation, anchors, tables or rules for jails
# is not written anew: only what lets too much in is commented out, and what is missing is added.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
. "$CP_BSD/lib/pf.sh"
cp_init "FIREWALL" "$@"
on() { [[ ${!1,,} != no ]]; }

FW=${FIREWALL,,}
if [[ $FW == none ]]; then skip "FIREWALL=none - the firewall is left alone"; cp_done; exit 0; fi

# ---------- ports to let in ----------
section "Ports for required services"
sshd_server   # SSHD, CFG, RC: base or the openssh-portable package
SSH_PORTS=$(sshd_ports "$(rc_get "${RC}_flags" 2>/dev/null)" | tr '\n' ' '); SSH_PORTS=${SSH_PORTS% }
TCP=(); UDP=()
fw_ports() { # PORT/tcp|udp...: into TCP and UDP, names as numbers
  local p n pr
  for p in "$@"; do
    pr=${p#*/}; n=$(port_number "${p%%/*}")
    if [[ ! $n =~ ^[0-9]+(:[0-9]+)?$ || $pr != @(tcp|udp) ]]; then err "FW_ALLOW: '$p' is not PORT/tcp or PORT/udp"
    elif [[ $pr == udp ]]; then UDP+=("$n"); else TCP+=("$n"); fi
  done
}
# haproxy_socket_ports: TCP ports of "stats socket" lines that other machines reach, in its own file and its -f files
haproxy_socket_ports() {
  local c f w; c=$(rc_get haproxy_config 2>/dev/null) || c=""; c=${c:-/usr/local/etc/haproxy.conf}
  w=$(rc_get haproxy_flags 2>/dev/null) || w=""
  for f in "$c" $(awk '{ for (i = 1; i < NF; i++) if ($i == "-f") print $(i + 1) }' <<<"$w"); do
    [[ -f $f ]] && sed -nE 's/^[[:space:]]*stats[[:space:]]+socket[[:space:]]+(ipv[46]@)?([^[:space:]]+):([0-9]+)([[:space:]].*)?$/\2 \3/p' "$f"
  done | awk '$1 !~ /^(127\.|localhost|\[::1\]|::1)/ { print $2 }' | sort -u | tr '\n' ' '
}
for p in "${FW_ALLOW[@]}"; do [[ $p == *[!0-9]* ]] || p=$p/tcp; fw_ports "$p"; done
for s in "${REQUIRED_SERVICES[@]}"; do
  mapfile -t known < <(svc_ports "$s")
  if (( ! ${#known[@]} )); then
    mapfile -t all < <(svc_usual "$s"); mapfile -t known < <(usual_live "$s" "${all[@]}")
    for p in "${all[@]}"; do [[ " ${known[*]} " == *" $p "* ]] || info "$s runs and does not listen on ${p%/*}, so it is not let in (FW_ALLOW opens it)"; done
  fi
  fw_ports "${known[@]}"
  # Where the service listens now: it may have been given other ports than the usual ones.
  usual=0; more=()
  while read -r p; do if [[ " ${known[*]} " == *" $p/tcp "* ]]; then usual=1; elif ! in_list "$p" "${TCP[@]}"; then more+=("$p"); fi; done < <(svc_listen "$s")
  # svc_listen lists TCP only: a service whose usual ports are all UDP (an SNMP agent) still answers on them, so its other
  # TCP ports (a management or sub-agent socket) are extra ones, not its usual port moved.
  (( ${#known[@]} )) && [[ " ${known[*]} " != */tcp\ * ]] && usual=1
  # 110-apps-desktop.sh puts HAProxy's admin socket on this machine (HAPROXY_REMOTE_SOCKET): its TCP port is not let in.
  if [[ $(svc_key "$s") == haproxy ]] && on HAPROXY_FIX && [[ ${HAPROXY_REMOTE_SOCKET:-no} != [Yy]* ]] && (( ${#more[@]} )); then
    sk=" $(haproxy_socket_ports) "; keep=()
    for p in "${more[@]}"; do if [[ $sk == *" $p "* ]]; then end_warn "haproxy's admin socket on port $p is put on this machine only (110-apps-desktop.sh; HAPROXY_REMOTE_SOCKET=\"yes\" keeps it open), so it is not let in"; else keep+=("$p"); fi; done
    more=("${keep[@]}")
  fi
  # 110-apps-desktop.sh and 50-services.sh bind these two to this machine: a rule made now would go again in the next run.
  loc=""
  case $(svc_key "$s") in
    redis) on REDIS_HARDEN && loc='REDIS_HARDEN="no"' ;;
    memcached) on MEMCACHED_FIX && [[ ${MEMCACHED_REMOTE,,} != yes ]] && loc='MEMCACHED_REMOTE="yes"' ;;
  esac
  if [[ -n $loc ]]; then end_warn "$s is kept to programs on this machine (127.0.0.1), so no port is opened for it. If the README has other machines use it: $loc, and its port in FW_ALLOW"; continue; fi
  if (( ${#more[@]} && usual )); then end_warn "$s also listens on ${more[*]}, which the rules do not let in - add it to FW_ALLOW if the README needs it (\"${more[0]}/tcp\")"
  elif (( ${#more[@]} )); then
    end_warn "$s listens on ${more[*]} and not on its usual port${known[*]:+ (${known[*]})}: let in too, because $s is a required service"
    fw_ports "${more[@]/%//tcp}"
  elif (( ! ${#known[@]} )) && [[ -z $(svc_listen "$s") ]]; then
    mapfile -t more < <(svc_socks "$s")
    if (( ${#more[@]} )); then end_warn "$s listens on ${more[*]}: let in, because $s is a required service - check that against the README"; fw_ports "${more[@]}"
    elif svc_exists "$(svc_key "$s")" && ! svc_running "$(svc_key "$s")"; then
      end_warn "required service '$s' is not running and its port is not known, so nothing is let in for it: once it runs, run 40-firewall.sh again, or add the port to FW_ALLOW (e.g. \"8080/tcp\")"
    else report "no known port for required service '$s' - add it to FW_ALLOW (e.g. \"8080/tcp\") if other machines use it"; fi
  fi
  if [[ $(svc_key "$s") == nfsd && ! $(rc_get mountd_flags 2>/dev/null) =~ (^|[[:space:]])-p ]] && ! yes_value "$(rc_get nfsv4_server_only 2>/dev/null)"; then
    end_warn "NFS: NFSv4 clients get in; NFSv3 clients also need mountd, whose port changes at every start. If the README's clients use NFSv3: sysrc mountd_flags=\"-r -S -p 635\", add 635/tcp and 635/udp to FW_ALLOW, restart mountd"; fi
  case $(svc_key "$s") in vsftpd|proftpd|pure-ftpd|ftpd) report "FTP passive data ports are not opened by these rules - if passive FTP must work from outside, add the pasv port range to FW_ALLOW" ;; esac
done
# FW_ONLY="yes": the README lists the ports to let in and says nothing else may be reachable. Only FW_ALLOW is let in; a port a
# required service uses besides those stays closed and is named. Without FW_ALLOW the switch is ignored (it would close every
# port). Loopback stays open: the ruleset skips lo0 whatever the ports are.
if [[ ${FW_ONLY,,} == yes ]]; then
  if (( ${#FW_ALLOW[@]} )); then
    ST=("${TCP[@]}") SU=("${UDP[@]}"); TCP=(); UDP=()
    for p in "${FW_ALLOW[@]}"; do [[ $p == *[!0-9]* ]] || p=$p/tcp; fw_ports "$p"; done
    miss=(); for p in "${ST[@]}"; do in_list "$p" "${TCP[@]}" || in_list "$p/tcp" "${miss[@]}" || miss+=("$p/tcp"); done
    for p in "${SU[@]}"; do in_list "$p" "${UDP[@]}" || in_list "$p/udp" "${miss[@]}" || miss+=("$p/udp"); done
    (( ${#miss[@]} )) && end_warn "FW_ONLY: ports of required services that FW_ALLOW does not list stay closed: ${miss[*]} - if the README needs one, add it to FW_ALLOW"
  else report "FW_ONLY=\"yes\" but FW_ALLOW is empty: ignored (it would close every port) - write the README's ports into FW_ALLOW"; fi
fi
uniq_ports() { printf '%s\n' "$@" | awk 'NF && !s[$0]++' | sort -n | tr '\n' ' '; }   # by text: 6000 and 6000:6010 both stay
TCP_S=$(uniq_ports "${TCP[@]}"); TCP_S=${TCP_S% }
UDP_S=$(uniq_ports "${UDP[@]}"); UDP_S=${UDP_S% }
info "allowed in: tcp ${TCP_S:-none}; udp ${UDP_S:-none}"
is_protected_service sshd || info "sshd is not a required service, so ssh (port $SSH_PORTS) is not let in"

# ---------- pf ----------
pf_running() { pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; }
if [[ $FW == pf ]]; then
  section "pf ruleset (/etc/pf.conf)"
  PFC=$(rc_get pf_rules 2>/dev/null); PFC=${PFC:-/etc/pf.conf}
  [[ $PFC != /etc/pf.conf ]] && info "pf_rules points at $PFC"
  F2B=0; is_protected_service fail2ban && [[ ${F2B_FIX,,} != no ]] && F2B=1
  pf_new_text() { if (( F2B )); then pf_conf_text "$TCP_S" "$UDP_S" | pf_f2b_anchor; else pf_conf_text "$TCP_S" "$UDP_S"; fi; }
  NEW=$(pf_new_text)
  write_pf() {
    local t; t=$(mktemp) || return 1
    printf '%s\n' "$NEW" >"$t"
    kldstat -q -m pf || kldload -n pf    # pfctl -n still opens /dev/pf, which exists only with pf.ko loaded
    # A file pf cannot load and did not load has nothing in force to keep: when the edit does not repair it, it is written anew.
    if (( extra )) && ! pfctl -nf "$t" && ! pf_running && ! pfctl -nf "$PFC"; then ANEW=1; pf_new_text >"$t"; fi
    if ! pfctl -nf "$t"; then echo "pfctl -nf rejects the new ruleset; $PFC left unchanged"; rm -f "$t"; return 1; fi
    backup_file "$(readlink -f "$PFC")"; put_back "$t" "$PFC" && chmod 600 "$PFC"   # a linked pf.conf: the file, not the link
  }
  need=0; why=(); extra=0; bad_anchors=""
  if [[ ! -f $PFC ]]; then need=1; why+=("no ruleset")
  else
    grep -Ev '^[[:space:]]*(#|$)' "$PFC" | sed 's/^/      /' | tee -a "$CP_LOG"
    is_apply && { kldstat -q -m pf || kldload -n pf; } >/dev/null 2>&1   # pfctl -n needs /dev/pf (pf.ko)
    if kldstat -q -m pf; then pfctl -nf "$PFC" >>"$CP_LOG" 2>&1 || { need=1; why+=("pfctl -nf rejects it"); }
    else info "pf.ko is not loaded, so the ruleset syntax is not checked in audit mode"; fi
    an=$(pf_inbound "$PFC")
    grep -Eqx 'EXTRA|FWD .*' <<<"$an" || grep -Eq '^[[:space:]]*include[[:space:]]' "$PFC" && extra=1
    if grep -qx BLOCK <<<"$an"; then :
    elif (( extra )) && grep -q '^BLOCKIF ' <<<"$an"; then report "$PFC denies inbound by default on $(sed -n 's/^BLOCKIF //p' <<<"$an" | paste -sd, -) only - is that every network card?"
    else need=1; why+=("no default 'block in' rule"); fi
    while read -r _ p; do need=1; why+=("'set skip on $p': pf filters nothing on that network card"); done < <(grep '^SKIP ' <<<"$an")
    grep -qx ANY <<<"$an" && { need=1; why+=("a pass-in rule without a port"); }
    allowed=" $TCP_S $UDP_S "
    while read -r _ p; do allowed+="$(port_number "$p") "; done < <(grep '^RPORT ' <<<"$an")   # a redirect's own pass rule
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
      grep -qx ANY <<<"$aa" && { need=1; bad_anchors+=" $anm"; why+=("anchor $anm ($af) has a pass-in rule without a port"); }
      while read -r _ p; do
        n=$(port_number "$p"); [[ -z $n ]] && n=$p
        [[ $allowed == *" $n "* ]] || { need=1; bad_anchors+=" $anm"; why+=("anchor $anm ($af) lets in port $p, which no required service uses"); }
      done < <(grep '^PORT ' <<<"$aa")
    done < <(pf_anchor_files "$PFC")
    # Everything else is right: only this line is added, and the rules (with the addresses they name) stay.
    if (( F2B )) && ! cmp -s <(pf_f2b_anchor <"$PFC") "$PFC"; then (( need )) || extra=1; need=1; why+=("no anchor for the required fail2ban, which would block nobody"); fi
    if (( extra )); then
      names=$(grep -E '^R?PORT ' <<<"$an" | while read -r _ p; do [[ $p == [a-z]* ]] && echo "$p=$(port_number "$p")"; done | tr '\n' ' ')
      NEW=$(pf_edit_text "$PFC" "$TCP_S" "$UDP_S" "${bad_anchors# }" "$names")
      (( F2B )) && NEW=$(pf_f2b_anchor <<<"$NEW")
    fi
    while read -r _ p; do end_warn "$PFC forwards connections from outside: '$p' - kept; remove the line if the README does not explain it"; done < <(grep '^FWD ' <<<"$an")
  fi
  if (( ! need )); then ok "$PFC denies inbound by default and lets in only the required ports"
  elif on PF_REWRITE; then
    printf '%s\n' "$NEW" | sed 's/^/      new: /' | tee -a "$CP_LOG"
    ANEW=0
    if (( extra )); then fix "edit $PFC (old one backed up; translation, anchors, tables and rules for jails stay): $(printf '%s; ' "${why[@]}")" write_pf
      (( ANEW )) && end_warn "pf could not load the old $PFC (syntax error), so a new one was written: address translation, redirects or rules for jails the README needs are in the backup under $CP_BACKUP"
    else fix "write a default-deny-in $PFC (old one backed up): $(printf '%s; ' "${why[@]}")" write_pf; fi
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
  svcs="$(for p in $TCP_S; do printf '%s/tcp ' "${p/:/-}"; done)$(for p in $UDP_S; do printf '%s/udp ' "${p/:/-}"; done)"; svcs=${svcs% }   # ipfw writes a range 6000-6010
  for kv in firewall_enable=YES firewall_type=workstation "firewall_myservices=$svcs" firewall_allowservices=any firewall_logdeny=YES; do
    k=${kv%%=*}; v=${kv#*=}; cur=$(rc_get "$k" 2>/dev/null)
    if [[ $cur == "$v" ]] || { [[ $k == firewall_enable ]] && yes_value "$cur"; }; then ok "$k=\"$cur\""
    elif on FIREWALL_ENABLE; then fix "sysrc $k=\"$v\" (was \"${cur:-unset}\")" rc_set "$k" "$v"
    else report "$k is \"${cur:-unset}\" (want \"$v\")"; fi
  done
  # rc.d/ipfw runs firewall_script in place of rc.firewall, and then none of the keys above counts. rc.firewall lets
  # everything in from each firewall_trusted entry.
  cur=$(rc_get firewall_script 2>/dev/null)
  if [[ -z $cur || $cur == /etc/rc.firewall ]]; then ok "firewall_script=\"$cur\""
  elif grep -Eqs '^[^#]*(nat|divert|fwd|forward)[[:space:]]' "$cur"; then end_warn "firewall_script=\"$cur\" loads its own rules, address translation or forwarding among them, so the ports above are not used: read it"
  elif on FIREWALL_ENABLE; then
    fix "sysrc firewall_script=\"/etc/rc.firewall\" (was \"$cur\", which loads its own rules)" rc_set firewall_script /etc/rc.firewall && end_warn "ipfw no longer runs $cur (the file is still there): a rule the README needs goes into FW_ALLOW"
  else report "firewall_script is \"$cur\": it loads its own rules"; fi
  cur=$(rc_get firewall_trusted 2>/dev/null); all=0
  for p in $cur; do [[ ${p,,} == any || $p =~ /[0-7]$ ]] && all=1; done
  if [[ -z $cur ]]; then ok "firewall_trusted is empty"
  elif (( all )) && on FIREWALL_ENABLE; then fix "sysrc firewall_trusted=\"\" (was \"$cur\": everything let in from everywhere)" rc_set firewall_trusted ""
  else end_warn "firewall_trusted=\"$cur\": everything is let in from there - does the README name it?"; fi
  if on FIREWALL_ENABLE && is_apply && (( N_CHANGED )); then fix "(re)start ipfw with the workstation ruleset" service ipfw restart; fi
  if ipfw list >/dev/null 2>&1; then info "ipfw rules:"; ipfw list 2>/dev/null | sed 's/^/      /' | tee -a "$CP_LOG"
  else is_apply || would "start ipfw"; fi
  yes_value "$(rc_get pf_enable 2>/dev/null)" && report "pf is also enabled (pf_enable=YES) while the config asks for ipfw"
fi
cp_done
