#!/usr/bin/env bash
# freebsd/lib/pf.sh - helpers for the firewall module, and those that find the sshd that runs and its ports, which
# 30-ssh.sh uses too (no side effects when sourced). Tested by freebsd/tests/test-modules-a.sh and tests/sh/test-freebsd-*.sh.

# svc_ports service -> "port/proto" lines for a required service (sshd's port is passed in by the caller)
svc_ports() {
  local p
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
    telnetd) echo 23/tcp ;;     # inetd holds the port of this one, so svc_listen cannot see whose it is
    rsyncd) echo 873/tcp ;;
    isc-dhcpd) echo 67/udp ;;
    nfsd) # NFSv4 needs 2049 alone; NFSv3 asks rpcbind, and mountd on the port its -p names (random without one)
      echo 2049/tcp
      yes_value "$(rc_get nfsv4_server_only 2>/dev/null)" || { echo 111/tcp; echo 111/udp; sed -nE 's/(^|.*[[:space:]])-p[[:space:]]*([0-9]+).*/\2/p' <<<"$(rc_get mountd_flags 2>/dev/null)" | while read -r p; do echo "$p/tcp"; echo "$p/udp"; done; } ;;
    openvpn*) # the server configs name port and protocol; a client config needs no way in
      local f c; c=$(rc_get "$(svc_key "$1")_configfile" 2>/dev/null)
      for f in "$c" "${CP_LOCALETC:-/usr/local/etc}"/openvpn/*.conf "${CP_LOCALETC:-/usr/local/etc}"/openvpn/server/*.conf; do [[ -f $f ]] && awk '
        { sub(/\r$/, "") } /^[ \t]*[#;]/ { next } $1 == "port" || $1 == "lport" { p = $2 } $1 == "proto" { t = $2 } $1 == "server" || $1 == "server-bridge" || $1 == "tls-server" || ($1 == "mode" && $2 == "server") || $1 == "secret" { s = 1 }
        END { if (s) print (p ~ /^[0-9]+$/ ? p : 1194) (t ~ /^tcp/ ? "/tcp" : "/udp") }' "$f"; done | sort -u ;;
    wireguard|wg-quick*) p=$(cat "${CP_LOCALETC:-/usr/local/etc}"/wireguard/*.conf 2>/dev/null | sed -nE 's|^[[:space:]]*[Ll]isten[Pp]ort[[:space:]]*=[[:space:]]*([0-9]+).*|\1/udp|p' | sort -u); [[ -n $p ]] && echo "$p" ;;
    *) ;;
  esac
}

# usual_live SERVICE PORT/proto...: those stock ports, less the TCP ones it does not listen on when it listens on at least one
# of them (a running ngIRCd with no TLS certificate has no 6697). Not listening at all: all of them. UDP ports and ranges stay.
usual_live() {
  local s=$1 p lis hit=0; shift; lis=" $(svc_listen "$s" | tr '\n' ' ') "
  for p; do [[ $p == */tcp && $p != *:* && $lis == *" ${p%/tcp} "* ]] && hit=1; done
  for p; do if (( ! hit )) || [[ $p != */tcp || $p == *:* || $lis == *" ${p%/tcp} "* ]]; then echo "$p"; fi; done
}

# svc_usual SERVICE: the stock ports of services without a line in svc_ports. They are let in whether it runs now or not:
# 50-services.sh starts it later in the run. Databases and caches are not among them.
svc_usual() {
  case $(svc_key "$1") in
    squid) echo 3128/tcp ;; tinyproxy) echo 8888/tcp ;; mosquitto) echo 1883/tcp; echo 8883/tcp ;; tomcat*) echo 8080/tcp ;; jenkins) echo 8180/tcp ;; gitea|grafana*) echo 3000/tcp ;;
    slapd) echo 389/tcp; echo 636/tcp ;; radiusd) echo 1812/udp; echo 1813/udp ;; webmin) echo 10000/tcp ;; minidlna) echo 8200/tcp; echo 1900/udp ;; murmur|mumble_server) echo 64738/tcp; echo 64738/udp ;;
    ngircd|inspircd|ircd*) echo 6667/tcp; echo 6697/tcp ;; prosody|ejabberd) echo 5222/tcp; echo 5269/tcp ;; asterisk) echo 5060/tcp; echo 5060/udp ;; nsd|pdns|pdns_recursor|dnsdist) echo 53/tcp; echo 53/udp ;;
    conserver) echo 782/tcp ;; musicpd|mpd) echo 6600/tcp ;; netatalk) echo 548/tcp ;; saned) echo 6566/tcp ;; uhub) echo 1511/tcp ;; bitlbee) echo 6667/tcp ;; snapserver) echo 1704/tcp; echo 1780/tcp ;; sniproxy) echo 80/tcp; echo 443/tcp ;;
    chronyd) grep -qisE '^[[:space:]]*allow([[:space:]]|$)' "${CP_LOCALETC:-/usr/local/etc}/chrony.conf" && echo 123/udp ;;   # without "allow" it only asks others for the time
    nrpe*) echo 5666/tcp ;; zabbix_agentd) echo 10050/tcp ;; vncserver|x11vnc) echo 5900:5909/tcp ;; tac_plus) echo 49/tcp ;; tincd) echo 655/tcp; echo 655/udp ;;
  esac
}
# svc_pids SERVICE: the processes its rc.d script names, and their children (daemon(8) starts the real program), space separated.
svc_pids() {
  local k p; k=$(svc_key "$1"); svc_exists "$k" || return 0
  p=$(service "$(_svc_rc "$k")" onestatus 2>/dev/null | sed -nE 's/.*pids? ([0-9 ]+).*/\1/p' | tr '\n' ' ')
  [[ -n ${p// /} ]] || return 0
  ps -ax -o pid= -o ppid= 2>/dev/null | awk -v p=" $p " '{ P[NR] = $1; O[NR] = $2 } END { for (n = 0; n < 4; n++) for (i = 1; i <= NR; i++) if (index(p, " " O[i] " ") && !index(p, " " P[i] " ")) p = p P[i] " "; print p }'
}
# svc_socks SERVICE: "PORT/tcp" and "PORT/udp" of those processes beyond loopback, for a service with a program of any name (a
# python script behind an rc.d script). A UDP port above 32767 is a client's socket.
svc_socks() {
  local p; p=$(svc_pids "$1"); [[ -n $p ]] || return 0
  listeners | awk -F'\t' -v p=" $p " 'index(p, " " $4 " ") && $2 !~ /^(127\.|\[?::1\]?:)/ { n = $2; sub(/.*[:.]/, "", n); u = ($1 ~ /^udp/); if (n ~ /^[0-9]+$/ && ($1 ~ /^tcp/ || (u && n + 0 < 32768))) print n (u ? "/udp" : "/tcp") }' | sort -un
}
# svc_listen SERVICE: the TCP ports its daemon listens on beyond loopback, from the open sockets (sockstat cuts names at 10).
svc_listen() {
  local c
  case $(svc_key "$1") in
    apache24) c=httpd ;; mysql-server) c="mysqld mariadbd" ;; samba_server) c="smbd nmbd" ;; postfix) c=master ;; postgresql) c=postgres ;; rsyncd) c=rsync ;; redis) c=redis-server ;; vncserver) c=Xvnc ;;
    *) c=$(svc_key "$1") ;;
  esac
  listeners | awk -F'\t' -v c="$c" 'BEGIN { n = split(c, w, " ") }
    $1 !~ /^tcp/ || $2 ~ /^(127\.|\[?::1\]?:)/ { next }
    { for (i = 1; i <= n; i++) if ($3 == w[i] || (length($3) == 10 && index(w[i], $3) == 1)) { p = $2; sub(/.*[:.]/, "", p); if (p ~ /^[0-9]+$/) print p } }' | sort -un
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

# pf_f2b_anchor: a ruleset on stdin, with the anchor fail2ban's pf action writes its rules into, in front of the first pass rule
# (without it fail2ban blocks nobody). Already there: as it is.
pf_f2b_anchor() {
  awk '{ L[NR] = $0; l = $0; sub(/#.*/, "", l); if (l ~ /^[ \t]*anchor[ \t]+"?f2b\/[*]/) have = 1
      if (!at && !d && !more && l ~ /^[ \t]*pass([ \t]|$)/) at = NR
      more = (l ~ /\\[ \t]*$/); d += gsub(/[{]/, "", l) - gsub(/[}]/, "", l) }
    END { for (i = 1; i <= NR; i++) { if (i == at && !have) print "# cp scripts: added\nanchor \"f2b/*\""; print L[i] }
      if (!at && !have) print "# cp scripts: added\nanchor \"f2b/*\"" }'
}
# pf_anchor_files file -> "NAME FILE" for every 'load anchor "NAME" from "FILE"' line in the ruleset; an anchor's
# pass rules live in FILE, where pf_inbound on pf.conf alone never sees them.
pf_anchor_files() {
  awk '{ sub(/#.*/, "") } /^[ \t]*load[ \t]+anchor[ \t]/ {
    l = $0; sub(/^[ \t]*load[ \t]+anchor[ \t]+/, "", l); n = l; sub(/[ \t].*/, "", n); gsub(/"/, "", n)
    f = l; sub(/^.*[ \t]from[ \t]+/, "", f); gsub(/["\t ]/, "", f); if (n != "" && f != "") print n " " f }' "$1" </dev/null
}

# pf_flat FILE: the ruleset as pf reads it: lines that end in a backslash joined, a { list } over several lines too (not the
# body of an anchor or a table), and the files of include lines in place.
pf_flat() {
  local l f d=${2:-0} re='^[[:space:]]*include[[:space:]]+"?([^"[:space:]]+)"?[[:space:]]*(#.*)?$'
  while IFS= read -r l; do
    if [[ $l =~ $re && -f ${BASH_REMATCH[1]} ]] && (( d < 8 )); then f=${BASH_REMATCH[1]}; echo "# cp scripts: from $f"; pf_flat "$f" $((d+1))
    else printf '%s\n' "$l"; fi
  done < <(awk '{ l = l $0 } l ~ /\\$/ { sub(/\\$/, " ", l); next } { print l; l = "" } END { if (l != "") print l }' "$1" | awk '
    function open(s,   a) { sub(/#.*/, "", s); a = gsub(/[{]/, "", s); return a - gsub(/[}]/, "", s) }
    !d && (open($0) <= 0 || $0 ~ /^[ \t]*((nat-|rdr-|binat-)?anchor|table|altq|queue|ether)([ \t]|$)/) { print; next }
    { d += open($0); s = $0; sub(/[ \t]*#.*/, "", s); l = l (l == "" ? "" : " ") s; if (d <= 0) { print l; l = ""; d = 0 } }
    END { if (d) print l }')
}
# Shared by pf_inbound and pf_edit_text. rule(line) looks at a rule with its macros expanded: 0 = no inbound pass rule (or ICMP),
# 1 = one with the destination ports RP (none: any port; a port after "from" is the client's and limits nothing), 2 = only on
# the machine's own virtual interfaces (jails, tunnels) or from the network a nat line serves, 3 = one that also redirects.
PF_AWK='
  function expand(s,   o, k, n) {
    o = ""
    while (match(s, /\$[A-Za-z_][A-Za-z0-9_]*/) && n++ < 200) {
      k = substr(s, RSTART + 1, RLENGTH - 1)
      if (k in mac) s = substr(s, 1, RSTART - 1) mac[k] substr(s, RSTART + RLENGTH)
      else { o = o substr(s, 1, RSTART + RLENGTH - 1); s = substr(s, RSTART + RLENGTH) }
    }
    return o s
  }
  function macro(l,   k, v) {
    if (l !~ /^[A-Za-z_][A-Za-z0-9_]*[ \t]*=/) return 0
    k = l; sub(/[ \t]*=.*/, "", k); v = l; sub(/^[^=]*=[ \t]*/, "", v); gsub(/"/, "", v); mac[k] = v; return 1
  }
  function clean(l) { sub(/#.*/, "", l); gsub(/^[ \t]+|[ \t]+$/, "", l); return l }
  function tokens(l) { gsub(/[{},=]/, " & ", l); gsub(/^[ \t]+|[ \t]+$/, "", l); N = split(l, t, /[ \t]+/); return N }
  function group(i) { LIST = ""; if (t[i] == "=") i++   # the word or { list } at i, into LIST; returns the next place
    if (t[i] != "{") { if (t[i] == "!") { LIST = "! " t[i+1]; return i + 2 } LIST = t[i]; return i + 1 }
    for (i++; i <= N && t[i] != "}"; i++) if (t[i] != ",") LIST = LIST (LIST == "" ? "" : " ") t[i]
    return i + 1 }
  function virtual(ifs,   w, n, i) { n = split(ifs, w, " "); for (i = 1; i <= n; i++) if (w[i] !~ /^(lo|bridge|epair|tap|tun|wg|gif|gre|vnet|vm-|jail)/) return 0; return n > 0 }
  function natsrc(l,   i) {   # nat line, or a rule with nat-to: the network behind it, noted in NAT and in the list natl
    tokens(l); for (i = 1; i <= N && t[i] != "from"; i++) ;
    if (i < N) { group(i + 1); if (LIST != "any" && LIST !~ /^!/ && !(LIST in NAT)) { NAT[LIST] = 1; natl[++nn] = LIST } }
  }
  function rule(l,   i, src, v) {
    RP = ""; PROTO = "tcp udp"
    if (l !~ /^pass([ \t]|$)/ || l ~ /[ \t]out([ \t]|$)/ || l ~ /proto[ \t]+(icmp|icmp6|ipv6-icmp)/) return 0
    tokens(l); v = 0; src = 0
    for (i = 1; i <= N; ) {
      if (t[i] == "from") { src = 1; i = group(i + 1); if (LIST in NAT) v = 1; continue }
      if (t[i] == "to") src = 0
      if (t[i] == "on") { i = group(i + 1); if (virtual(LIST)) v = 1; continue }
      if (t[i] == "proto") { i = group(i + 1); PROTO = LIST; continue }
      if (t[i] == "port") { i = group(i + 1); if (!src) RP = RP (RP == "" ? "" : " ") LIST; continue }
      i++
    }
    if (l ~ /[ \t]rdr-to[ \t]/) return 3
    return v ? 2 : 1
  }
  function blockall(l,   i) {   # "all" when the line denies every inbound packet, "IFS" when on some interfaces only
    if (l !~ /^block([ \t]|$)/) return ""
    tokens(l); i = 2; LIST = "all"
    if (t[i] ~ /^(drop|return)$/) i++; if (t[i] == "out") return ""; if (t[i] == "in") i++
    if (t[i] == "log") i++; if (t[i] ~ /^[(]/) { while (i <= N && t[i] !~ /[)]$/) i++; i++ }
    if (t[i] == "quick") i++
    if (t[i] == "on") i = group(i + 1)
    if (i > N || (i == N && t[i] == "all") || (i + 3 == N && t[i] t[i+1] t[i+2] t[i+3] == "fromanytoany")) return LIST
    return ""
  }
  function target(l,   n, w, i, p) {   # the port a redirect leads to, "" when it keeps the port of the packet
    p = l; if (!sub(/.*->/, "", p)) sub(/.*[ \t]rdr-to[ \t]/, "", p)
    if (!match(p, /port[ \t]+[^ \t]+/)) { tokens(l); for (i = 1; i <= N; i++) if (t[i] == "port") { group(i + 1); return LIST } return "" }
    p = substr(p, RSTART, RLENGTH); sub(/port[ \t]+/, "", p); return p
  }
  function special(l) { return l ~ /^(nat|rdr|binat|no|nat-anchor|rdr-anchor|binat-anchor|anchor|load|table|altq|queue|match|antispoof|include|ether)([ \t]|$)/ || l ~ /[ \t](nat-to|rdr-to|binat-to|route-to|reply-to)[ \t]/ }
'
# pf_inbound FILE -> analysis lines: "BLOCK" if a default block-in-all rule exists, "ANY" if a pass-in rule has no destination
# port (and is not ICMP), "PORT n" per port a pass-in rule admits (macros expanded; names are left as names).
# Also "BLOCKIF ifs" (that block rule on some interfaces only), "SKIP if" (set skip on a network card: pf filters nothing
# there), "FWD line" (a redirect), "RPORT n" (the port one without "pass" leads to, which needs its own pass rule), and
# "EXTRA" when the file holds more than a rewrite would write again (translation, anchors, tables, rules for jails).
pf_inbound() {
  pf_flat "$1" | awk "$PF_AWK"'
    { $0 = clean($0) } $0 == "" || macro($0) { next }
    {
      l = expand($0); if (special(l)) print "EXTRA"
      if (l ~ /^set[ \t]+skip[ \t]+on[ \t]/) { tokens(l); group(4); n = split(LIST, w, " ")
        for (i = 1; i <= n; i++) if (!virtual(w[i])) print "SKIP " w[i]; else if (w[i] !~ /^lo/) print "EXTRA"
        next }
      if (l ~ /[ \t]nat-to[ \t]/) natsrc(l)
      b = blockall(l); if (b == "all") print "BLOCK"; else if (b != "") print "BLOCKIF " b
      if (l ~ /^nat[ \t]/) { natsrc(l); next }
      if (l ~ /^(rdr|binat)[ \t]/) { print "FWD " l; if (l !~ /^rdr[ \t]+pass/ && (p = target(l)) != "") print "RPORT " p; next }
      r = rule(l); if (!r) next
      if (r == 3) { print "FWD " l; next }
      if (r == 2) { if (l !~ / on[ \t]+lo/) print "EXTRA"; next }
      if (RP == "") { print "ANY"; next }
      n = split(RP, w, " "); for (i = 1; i <= n; i++) print "PORT " w[i]
    }' | sort -u
}
# pf_edit_text FILE "tcp ports" "udp ports" "anchors" "names": the ruleset with translation, anchors, tables and jail rules as they
# are. Only what lets in more than those ports is commented out (and the named anchors), a network card is taken out of
# "set skip", and the default block and missing pass rules are added. names: "ssh=22 http=80" for ports written as names.
pf_edit_text() {
  pf_flat "$1" | awk -v tcp=" $2 " -v udp=" $3 " -v anchors=" $4 " -v names="$5" "$PF_AWK"'
    function num(p) { return (p in nm) ? nm[p] : p }
    function off(i) { return "# disabled by cp scripts: " L[i] }
    function add(proto, ports, have,   n, w, i, o) { n = split(ports, w, " "); o = ""
      for (i = 1; i <= n; i++) if (w[i] != "" && !((proto, w[i]) in ok)) o = o (o == "" ? "" : ", ") w[i]
      if (o != "") print "# cp scripts: added\npass in proto " proto " to port { " o " } keep state" }
    BEGIN { n = split(names, w, " "); for (i = 1; i <= n; i++) { split(w[i], a, "="); nm[a[1]] = a[2] } }
    { L[NR] = $0; l = clean($0); if (l == "" || macro(l)) next
      E[NR] = l = expand(l)
      if (blockall(l) != "") blocked = 1
      if (l ~ /^nat[ \t]/ || l ~ /[ \t]nat-to[ \t]/) natsrc(l)
      if (l ~ /^rdr[ \t]/ && l !~ /^rdr[ \t]+pass/ && (p = target(l)) != "") rport[num(p)] = 1
      if (!first && l ~ /^(pass|block|match|anchor|antispoof)([ \t]|$)/) first = NR }
    END {
      for (i = 1; i <= NR; i++) {
        if (i == first && !blocked) print "# cp scripts: added\nblock in log all"
        l = E[i]; o = L[i]
        if (l ~ /^set[ \t]+skip[ \t]+on[ \t]/) { tokens(l); group(4); n = split(LIST, w, " "); s = ""; bad = 0
          for (j = 1; j <= n; j++) if (virtual(w[j])) s = s " " w[j]; else bad = 1
          if (bad) o = off(i) "\nset skip on {" (s == "" ? " lo0" : s) " }" }
        else if (l ~ /^(load[ \t]+)?anchor[ \t]/ && l !~ /[{]$/) { a1 = l; sub(/^(load[ \t]+)?anchor[ \t]+/, "", a1); sub(/[ \t].*/, "", a1); gsub(/"/, "", a1); if (index(anchors, " " a1 " ")) o = off(i) }
        else if ((r = rule(l)) == 1) { n = split(RP, w, " "); bad = (n == 0)
          for (j = 1; j <= n; j++) { p = num(w[j]); if (!index(tcp udp, " " p " ") && !(p in rport)) bad = 1 }
          if (n == 0) wide = 1
          if (bad) o = off(i)
          else for (j = 1; j <= n; j++) { if (PROTO ~ /tcp/) ok["tcp", num(w[j])] = 1; if (PROTO ~ /udp/) ok["udp", num(w[j])] = 1 } }
        else if (l ~ /^pass([ \t]|$)/ && l !~ /[ \t]in([ \t]|$)/ && l ~ /[ \t]out([ \t]|$)/) out = 1
        print o
      }
      if (!first && !blocked) print "# cp scripts: added\nblock in log all"
      if (!out) print "# cp scripts: added\npass out all keep state"
      if (wide || !blocked) {   # nothing let these in any more: ping and IPv6 neighbours, and the hosts behind nat
        print "# cp scripts: added\npass in inet proto icmp icmp-type { echoreq, unreach } keep state\npass in inet6 proto icmp6 all keep state"
        if (nn) print "# cp scripts: added (the hosts behind nat)"
        for (i = 1; i <= nn; i++) print "pass in from " (natl[i] ~ / / ? "{ " natl[i] " }" : natl[i]) " to any keep state"
      }
      add("tcp", tcp); add("udp", udp)
    }'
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

# ---------- the OpenSSH server (30-ssh.sh and 40-firewall.sh) ----------
# sshd_server: SSHD, CFG and RC (the rc.d name) of the server rc.conf starts: base, or the openssh-portable package's.
sshd_server() {
  SSHD=/usr/sbin/sshd; CFG=/etc/ssh/sshd_config; RC=sshd
  if [[ -x /usr/local/sbin/sshd && -f /usr/local/etc/ssh/sshd_config ]] && svc_enabled openssh; then
    SSHD=/usr/local/sbin/sshd; CFG=/usr/local/etc/ssh/sshd_config; RC=openssh
  fi
}
# ssh_conf_files SSHD_CONFIG: that file, every file it reads with Include (sshd_config(5): globs, paths relative to its
# folder, Includes in included files), and sshd_config.d/*.conf beside it.
ssh_conf_files() {
  local d=${1%/*} f p; local todo=("$1" "${1%/*}"/sshd_config.d/*.conf); local -A seen=()
  while (( ${#todo[@]} )); do
    f=${todo[0]}; todo=("${todo[@]:1}")
    [[ -f $f && -z ${seen[$f]:-} ]] || continue
    seen[$f]=1; echo "$f"
    while IFS= read -r p; do
      [[ -n $p ]] || continue; [[ $p == /* ]] || p=$d/$p
      while IFS= read -r p; do todo+=("$p"); done < <(compgen -G "$p")
    done < <(awk '{ t = $0; sub(/^[ \t]+/, "", t); k = t; sub(/[ \t=].*/, "", k) }
      tolower(k) == "include" { t = substr(t, length(k) + 1); sub(/^[ \t]*=?[ \t]*/, "", t); sub(/[ \t]#.*/, "", t); gsub(/"/, "", t); n = split(t, a, /[ \t]+/); for (i = 1; i <= n; i++) print a[i] }' "$f")
  done
}
# sshd_flags_split FLAGS: sshd(8)'s options, read as getopt does ("-4oPort=22" is -4 and -o). SF_SET: the values of -o,
# SF_FILE: the file of -f, SF_PORTS: the ports of -p, SF_KEEP: every option but -o and -f.
sshd_flags_split() {
  local out a=() i w c opt arg
  SF_SET=(); SF_FILE=""; SF_PORTS=(); SF_KEEP=()
  out=$(xargs printf '%s\n' <<<"$1" 2>/dev/null) || out=$(tr -s ' \t' '\n\n' <<<"$1")
  mapfile -t a < <(sed '/^$/d' <<<"$out")
  for (( i = 0; i < ${#a[@]}; i++ )); do
    w=${a[i]}; [[ $w == -?* ]] || { SF_KEEP+=("$w"); continue; }
    w=${w#-}; opt=""
    while [[ -n $w ]]; do
      c=${w:0:1}; w=${w:1}
      [[ $c == [CEbcfghkopu] ]] || { opt+=$c; continue; }
      arg=$w; w=""; [[ -n $arg ]] || { i=$((i+1)); arg=${a[i]:-}; }
      case $c in
        o) SF_SET+=("$arg") ;; f) SF_FILE=$arg ;;
        *) [[ $c == p ]] && SF_PORTS+=("$arg"); SF_KEEP+=("-$c" "$arg") ;;
      esac
    done
    [[ -n $opt ]] && SF_KEEP+=("-$opt")
  done
  return 0
}
# sshd_ports FLAGS: the ports SSHD listens on with CFG and these rc.conf flags, one per line. sshd -T prints "port 22" even
# when a ListenAddress names another one, so the listen addresses count. When -T fails (no host keys), the files are read.
sshd_ports() {
  local o out args=()
  sshd_flags_split "$1"
  for o in "${SF_PORTS[@]}"; do args+=(-p "$o"); done; for o in "${SF_SET[@]}"; do args+=(-o "$o"); done
  out=$("$SSHD" -T -f "${SF_FILE:-$CFG}" "${args[@]}" 2>/dev/null | awk '
    { k = tolower($1) } k == "port" { p[$2] = 1 } k == "listenaddress" && $2 ~ /:[0-9]+$/ { a = $2; sub(/.*:/, "", a); l[a] = 1; n++ }
    END { if (n) { for (i in l) print i } else for (i in p) print i }' | sort -n)
  [[ -n $out ]] || out=$(printf '%s\n' "${SF_PORTS[@]}" | sed '/^$/d')
  [[ -n $out ]] || out=$(while IFS= read -r o; do awk 'tolower($1) == "match" { exit } { sub(/^[ \t]+/, ""); split($0, a, /[ \t=]+/) } tolower(a[1]) == "port" { print a[2] }' "$o"
    done < <(ssh_conf_files "${SF_FILE:-$CFG}") | sort -nu)
  printf '%s\n' "${out:-22}"
}
