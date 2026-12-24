#!/usr/bin/env bash
# freebsd/lib/pf.sh - pure helpers for the firewall module (no side effects when sourced). Tested offline by
# freebsd/tests/test-pf.sh.

# svc_ports service -> "port/proto" lines for a required service (sshd's port is passed in by the caller)
svc_ports() {
  case $(svc_key "$1") in
    sshd) echo "${SSH_PORTS:-22}" | tr ' ' '\n' | sed '/^$/d; s|$|/tcp|' ;;
    vsftpd|proftpd|pure-ftpd|ftpd) echo 21/tcp ;;
    apache24|nginx|lighttpd|httpd) echo 80/tcp; echo 443/tcp ;;
    samba_server) echo 139/tcp; echo 445/tcp; echo 137/udp; echo 138/udp ;;
    named|unbound|local_unbound|dnsmasq) echo 53/tcp; echo 53/udp ;;
    postfix|sendmail|exim|smtpd|opensmtpd) echo 25/tcp; echo 587/tcp ;;
    dovecot) echo 993/tcp ;;   # IMAPS only, as on Linux: plain IMAP 143 and POP3 110/995 open only when FW_ALLOW lists them
    cupsd) echo 631/tcp ;;
    mysql-server) echo 3306/tcp ;;
    postgresql) echo 5432/tcp ;;
    ntpd) echo 123/udp ;;
    snmpd|bsnmpd) echo 161/udp ;;
    tftpd) echo 69/udp ;;
    xrdp) echo 3389/tcp ;;
    *) ;;
  esac
}

# pf_conf_text "tcp ports" "udp ports" -> a default-deny-in ruleset
pf_conf_text() {
  local tcp=$1 udp=$2
  cat <<EOF
# /etc/pf.conf - written by cp-linux-hardening freebsd/40-firewall.sh
# Inbound is denied by default; only the services the README requires are let in. Outbound is allowed.
# Check with: pfctl -nf /etc/pf.conf    Load with: service pf reload    Show: pfctl -sr
EOF
  [[ -n $tcp ]] && printf 'tcp_in = "{ %s }"\n' "$(sed 's/ /, /g' <<<"$tcp")"
  [[ -n $udp ]] && printf 'udp_in = "{ %s }"\n' "$(sed 's/ /, /g' <<<"$udp")"
  cat <<'EOF'

set skip on lo0
set block-policy drop
scrub in all

block in log all
pass out all keep state
pass in inet proto icmp icmp-type { echoreq, unreach } keep state
pass in inet6 proto icmp6 all keep state
EOF
  [[ -n $tcp ]] && echo 'pass in proto tcp to port $tcp_in keep state'
  [[ -n $udp ]] && echo 'pass in proto udp to port $udp_in keep state'
  return 0
}

# pf_anchor_files file -> "NAME FILE" for every 'load anchor "NAME" from "FILE"' line in the ruleset; an anchor's
# pass rules live in FILE, where pf_inbound on pf.conf alone never sees them.
pf_anchor_files() {
  awk '{ sub(/#.*/, "") } /^[ \t]*load[ \t]+anchor[ \t]/ {
    l = $0; sub(/^[ \t]*load[ \t]+anchor[ \t]+/, "", l); n = l; sub(/[ \t].*/, "", n); gsub(/"/, "", n)
    f = l; sub(/^.*[ \t]from[ \t]+/, "", f); gsub(/["\t ]/, "", f); if (n != "" && f != "") print n " " f }' "$1" </dev/null
}

# pf_inbound file -> analysis lines: "BLOCK" if a default block-in-all rule exists, "ANY" if a pass-in rule has no
# port (and is not ICMP), "PORT n" per port a pass-in rule admits (macros expanded; names are left as names).
pf_inbound() {
  awk '
    function expand(s,   i, k, changed, r) {
      for (r = 0; r < 4; r++) for (k in mac) gsub("\\$" k, mac[k], s)
      return s
    }
    { sub(/#.*/, ""); gsub(/^[ \t]+|[ \t]+$/, "") }
    $0 == "" { next }
    /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=/ {
      k = $0; sub(/[ \t]*=.*/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/"/, "", v); mac[k] = v; next
    }
    {
      l = expand($0)
      if (l ~ /^block([ \t]+(drop|return))?[ \t]+(in[ \t]+)?(log[ \t]+)?(quick[ \t]+)?all$/ || l ~ /^block([ \t]+(drop|return))?([ \t]+in)?([ \t]+log)?[ \t]*$/) print "BLOCK"
      if (l !~ /^pass/ || l ~ /[ \t]out([ \t]|$)/) next
      if (l ~ /proto[ \t]+(icmp|icmp6|ipv6-icmp)/) next
      gsub(/[{},=]/, " & ", l); n = split(l, t, /[ \t]+/); hasport = 0
      for (i = 1; i <= n; i++) {
        if (t[i] != "port") continue
        hasport = 1; j = i + 1; if (t[j] == "=") j++
        if (t[j] == "{") { for (j++; j <= n && t[j] != "}"; j++) if (t[j] != ",") print "PORT " t[j] }
        else print "PORT " t[j]
      }
      if (!hasport) print "ANY"
    }' "$1" | sort -u
}

# port name -> number (common names; /etc/services otherwise)
port_number() {
  case $1 in
    [0-9]*) echo "$1" ;;
    ftp) echo 21 ;; ssh) echo 22 ;; telnet) echo 23 ;; smtp) echo 25 ;; domain) echo 53 ;; tftp) echo 69 ;;
    http|www) echo 80 ;; pop3) echo 110 ;; sunrpc) echo 111 ;; imap) echo 143 ;; snmp) echo 161 ;; https) echo 443 ;;
    microsoft-ds) echo 445 ;; mysql) echo 3306 ;; ms-wbt-server) echo 3389 ;; postgresql) echo 5432 ;; vnc) echo 5900 ;;
    *) awk -v n="$1" '$1==n {split($2,a,"/"); print a[1]; exit}' /etc/services 2>/dev/null ;;
  esac
}
