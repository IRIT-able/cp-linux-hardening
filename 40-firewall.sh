#!/usr/bin/env bash
# 40-firewall.sh - UFW. Catalog: "Firewall".
# Ports for required services are allowed BEFORE the firewall is switched on.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "FIREWALL" "$@"

if ! command -v ufw >/dev/null; then
  # Debian's ufw breaks iptables-persistent and netfilter-persistent: apt removes them to install it.
  gone=$(apt_would_remove install ufw | tr '\n' ' '); gone=${gone% }
  if is_apply; then
    apt-get -s install ufw >/dev/null 2>&1 || apt-get update >>"$CP_LOG" 2>&1
    if ! apt_safe install ufw; then report "ufw is not installed, so no firewall was set up: add the rules to the firewall the README asks for by hand"; cp_done; exit 0; fi
    gone=$(apt_would_remove install ufw | tr '\n' ' '); gone=${gone% }
    fix "install ufw${gone:+ (apt removes $gone)}" env DEBIAN_FRONTEND=noninteractive apt-get install -y ufw || { cp_done; exit 1; }
    [[ -n $gone ]] && end_warn "installing ufw removed $gone: rules saved by it no longer load at start. If the README names it, put it in REQUIRED_PACKAGES"
  else
    would "install ufw (not installed)${gone:+; apt removes $gone for it}"; cp_done; exit 0
  fi
fi

# ---------- one spelling for rules and ports ----------
# ufw_canon RULE: the spelling "ufw show added" prints (http -> 80/tcp, 443,80/TCP -> 80,443/tcp). Compared as typed,
# a port the config lists by name looked like one nobody needs and was deleted right after it was allowed.
ufw_canon() {
  # "proto tcp from any to any port 5432" and "in 80/tcp" are shown as 5432/tcp and 80/tcp.
  local all='^((in )?proto ([[:alpha:]]+) )?(in )?(from any|to any|from any to any)( proto ([[:alpha:]]+))?$' long='^(in )?(proto ([[:alpha:]]+) )?(from any )?to any port ([^ ]+)( proto ([[:alpha:]]+))?$' short='^in ([^ ]+)$' q
  if [[ $1 =~ $all ]]; then q=${BASH_REMATCH[3]:-${BASH_REMATCH[7]}}; echo "to any${q:+ proto $q}"; return; fi
  if [[ $1 =~ $long ]]; then
    q=${BASH_REMATCH[3]:-${BASH_REMATCH[7]}}; set -- "${BASH_REMATCH[5]}${q:+/$q}"
  elif [[ $1 =~ $short ]]; then set -- "${BASH_REMATCH[1]}"; fi
  local p=${1%/*} pr="" n
  [[ $1 =~ ^[[:alnum:]:,._+-]+(/[[:alpha:]]+)?$ ]] || { echo "$1"; return; }
  [[ $1 == */* ]] && { pr=/${1##*/}; pr=${pr,,}; }
  if [[ $p =~ ^[0-9:,]+$ ]]; then [[ $p == *,* ]] && p=$(tr ',' '\n' <<<"$p" | sort -n | paste -sd, -); echo "$p$pr"; return; fi
  # A name both tcp and udp have in /etc/services means both to ufw.
  n=$(awk -v n="$p" '$1 == n { split($2, a, "/"); port = a[1]; if (a[2] == "tcp") t = 1; if (a[2] == "udp") u = 1 }
    END { if (t && u) print port; else if (t) print port "/tcp"; else if (u) print port "/udp" }' /etc/services 2>/dev/null)
  if [[ -z $n ]]; then echo "$1"; elif [[ -n $pr ]]; then echo "${n%/*}$pr"; else echo "$n"; fi
}
has_words() { case " $1 " in *" from "*|*" to "*|*" on "*|*" out "*|*" in "*|*" proto "*|*" port "*) return 0 ;; esac; return 1; }   # not one port or name
app_ports() { awk -v n="[$1]" '/^\[/ { f = ($0 == n) } f && sub(/^ports=/, "") { print; exit }' /etc/ufw/applications.d/* 2>/dev/null; }
rule_ports() { # rule -> one PORT[:PORT][/proto] per line; nothing for a name no profile explains
  local r=$1 g x pr
  [[ $r =~ ^[0-9:,]+(/[a-z]+)?$ ]] || { has_words "$r" && return; r=$(app_ports "$r"); }
  for g in ${r//|/ }; do pr=""; [[ $g == */* ]] && pr=/${g#*/}; for x in $(tr ',' ' ' <<<"${g%/*}"); do echo "$x$pr"; done; done
}
port_within() { # A B: every port of A is one of B. No protocol in B means all; no protocol in A counts as tcp
  local a=${1%/*} b=${2%/*} pa=tcp
  # Only a port or a range compares: a rule with an address ("from ... to any port 80") is not one.
  [[ $a =~ ^[0-9]+(:[0-9]+)?$ && $b =~ ^[0-9]+(:[0-9]+)?$ ]] || return 1
  [[ $1 == */* ]] && pa=${1#*/}
  [[ $2 == */* && $pa != "${2#*/}" ]] && return 1
  (( ${a%:*} >= ${b%:*} && ${a#*:} <= ${b#*:} ))
}
port_overlap() { # A B: they share a port and a protocol
  local a=${1%/*} b=${2%/*}
  [[ $a =~ ^[0-9]+(:[0-9]+)?$ && $b =~ ^[0-9]+(:[0-9]+)?$ ]] || return 1
  [[ $1 == */* && $2 == */* && ${1#*/} != "${2#*/}" ]] && return 1
  (( ${a%:*} <= ${b#*:} && ${b%:*} <= ${a#*:} ))
}
within_any() { local p=$1 x; shift; for x; do port_within "$p" "$x" && return 0; done; return 1; }
overlap_any() { local p=$1 x; shift; for x; do port_overlap "$p" "$x" && return 0; done; return 1; }

# ---------- the ports of the required services ----------
beyond_loopback() { sed -E '/^(127\.|localhost|\[::1\]|::1|unix:)/d; s/^[0-9]+(\.[0-9]+){3}$/&:80/; s/^.*[]:]//' | grep -E '^[0-9]+$'; }   # listen address -> its port
ssh_ports() {
  local o w=() out p i=0 a=()
  # Options in /etc/default/ssh win over the file; only -p and -o matter here.
  o=$(sed -nE "s/^[[:space:]]*SSHD_OPTS=[\"']?([^\"']*).*/\1/p" /etc/default/ssh 2>/dev/null | tail -1); read -ra w <<<"$o"
  for ((i = 0; i < ${#w[@]}; i++)); do case ${w[i]} in -p|-o) a+=("${w[i]}" "${w[i+1]:-}"); i=$((i+1)) ;; -p*|-o*) a+=("${w[i]}") ;; esac; done
  out=$(sshd -T "${a[@]}" 2>/dev/null) || out=$(sshd -T 2>/dev/null)
  if [[ -n $out ]]; then
    # With "ListenAddress ADDR:2222" sshd -T still prints "port 22"; its listenaddress lines always carry the real port.
    p=$(awk '$1 == "listenaddress" { n = $2; sub(/.*:/, "", n); if (n ~ /^[0-9]+$/) print n }' <<<"$out")
    [[ -n $p ]] || p=$(awk '$1 == "port" { print $2 }' <<<"$out")
  else
    # sshd -T says nothing when /run/sshd is missing (sshd stopped) or the file has an error: read the files.
    p=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '
      { t = $0; sub(/^[ \t]+/, "", t); gsub(/"/, "", t); split(t, a, /[ \t=]+/); k = tolower(a[1]) }
      k == "port" { print a[2] }
      k == "listenaddress" && (a[2] ~ /\]:[0-9]+$/ || a[2] ~ /^[^:]+:[0-9]+$/) { sub(/.*:/, "", a[2]); print a[2] }')
  fi
  { printf '%s\n' "${p:-22}"; svc_listens ssh | sed 's|/tcp$||'; } | grep -E '^[0-9]+$' | sort -un
}
svc_pids() { # service -> the processes of its unit
  local u c; u=$(resolve_unit "$1"); [[ -n $u ]] || return 0
  # postgresql.service only groups the clusters' own units, and has no process.
  [[ $u == postgresql ]] && { cat /var/run/postgresql/*.pid 2>/dev/null | grep -E '^[1-9][0-9]*$'; return 0; }
  c=$(systemctl show -p ControlGroup --value "$u" 2>/dev/null)
  { systemctl show -p MainPID --value "$u" 2>/dev/null
    [[ $c == /?* ]] && cat "/sys/fs/cgroup$c/cgroup.procs" "/sys/fs/cgroup/systemd$c/cgroup.procs" 2>/dev/null; } | grep -E '^[1-9][0-9]*$' | sort -u
}
svc_listens() { # service -> PORT/proto it listens on right now, beyond loopback
  local pids; pids=$(svc_pids "$1" | paste -sd' ' -)
  { [[ -n $pids ]] && ss -H -ltnup 2>/dev/null | awk -v pids=" $pids " '{
      hit = 0; s = $0
      while (match(s, /pid=[0-9]+/)) { if (index(pids, " " substr(s, RSTART + 4, RLENGTH - 4) " ")) hit = 1; s = substr(s, RSTART + RLENGTH) }
      if (!hit || $5 ~ /^127\./ || $5 ~ /^\[(::1|::ffff:127\.[0-9.]+)\]/ || $5 ~ /%lo:/) next
      p = $5; sub(/.*:/, "", p)
      if ($1 == "udp" && p + 0 >= 32768) next   # a client socket, not a service (a number: as text, "5060" sorts after "32768")
      print p "/" $1 }'
    # Ubuntu 24.04: systemd itself listens for ssh.
    if [[ $1 == ssh ]] && systemctl is-active --quiet ssh.socket 2>/dev/null; then
      systemctl show -p Listen --value ssh.socket 2>/dev/null | awk '/Stream/ { print $1 }' | beyond_loopback | sed 's|$|/tcp|'
    fi; } | sort -u
}
web_conf_ports() { # apache2|nginx|lighttpd -> the ports its config names (it may be stopped now)
  case $1 in
    apache2) cat /etc/apache2/ports.conf /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/* 2>/dev/null | awk 'tolower($1) == "listen" { print $2 }' ;;
    nginx) cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null | awk '{ sub(/#.*/, "") } { while (match($0, /(^|[ \t;{])listen[ \t]+[^; \t]+/)) { v = substr($0, RSTART, RLENGTH); sub(/.*[ \t]/, "", v); print v; $0 = substr($0, RSTART + RLENGTH) } }' ;;
    lighttpd) sed -nE 's/^[[:space:]]*server\.port[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' /etc/lighttpd/lighttpd.conf 2>/dev/null ;;
  esac | beyond_loopback | sort -un | sed 's|$|/tcp|'
}
vsftpd_get() { sed -nE "s/^$1=([^[:space:]]*).*/\1/p" /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null | tail -1; }
ftp_passive() { # ftp service -> LOW HIGH of the passive port range its config sets
  case $1 in
    vsftpd) local v; v=$(vsftpd_get pasv_enable); [[ ${v^^} == NO ]] || echo "$(vsftpd_get pasv_min_port) $(vsftpd_get pasv_max_port)" ;;
    proftpd) awk 'tolower($1) == "passiveports" { v = $2 " " $3 } END { print v }' /etc/proftpd/proftpd.conf 2>/dev/null ;;
  esac | grep -E '^[1-9][0-9]* [1-9][0-9]*$'
}
mail_ports() { # the ports where Postfix takes mail from people who sign in (submission 587, smtps 465), when master.cf has them
  postconf -M 2>/dev/null | awk '$2 == "inet" { n = $1; sub(/.*:/, "", n); if (n ~ /^(submission|587)$/) print "587/tcp"; if (n ~ /^(smtps|submissions|465)$/) print "465/tcp" }' | sort -u
}
ports_for() { # required service -> ufw rule(s)
  local k lo hi; k=$(svc_key "$1")
  case $k in
    ssh|x2goserver) ssh_ports | sed 's|$|/tcp|' ;;   # X2Go sessions come in over SSH
    vsftpd|proftpd|pure-ftpd)
      lo=""; [[ $k == vsftpd ]] && lo=$(vsftpd_get listen_port); echo "${lo:-21}/tcp"
      # Passive transfers need the range the config names; one too wide to open unasked is reported below.
      read -r lo hi < <(ftp_passive "$k"); [[ -n ${hi:-} ]] && (( hi >= lo && hi - lo <= 1000 )) && { (( hi == lo )) && echo "$lo/tcp" || echo "$lo:$hi/tcp"; } ;;
    apache2|nginx|lighttpd) echo "80/tcp"; echo "443/tcp" ;;
    smbd) echo "139/tcp"; echo "445/tcp" ;;
    named) echo "53" ;;
    postfix) echo "25/tcp"; mail_ports ;;
    exim4|opensmtpd|smtpd) echo "25/tcp" ;;
    # IMAPS, and POP3S when Dovecot serves POP3: plain IMAP 143 and POP3 110 stay closed unless UFW_ALLOW lists them
    dovecot) echo "993/tcp"; doveconf -h protocols 2>/dev/null | grep -qw pop3 && svc_listens dovecot | grep -x 995/tcp ;;
    cups) echo "631/tcp" ;;
    chrony|chronyd|ntp|ntpd|ntpsec) echo "123/udp" ;;   # a required time server answers NTP clients
    snmpd|snmp) echo "161/udp" ;;   # polled over the network by design; databases and brokers stay in UFW_ALLOW
    *) ;;
  esac
}
# usual_ports SERVICE: the stock ports of services without a line in ports_for. They tell a service's own port from others it
# listens on, and stand in for it while the service is stopped and nobody can see where it listens.
usual_ports() {
  case $(svc_key "$1") in
    xrdp) echo 3389/tcp ;; mysql) echo 3306/tcp ;; postgresql*) echo 5432/tcp ;; redis*) echo 6379/tcp ;; mongod*) echo 27017/tcp ;; memcached) echo 11211 ;;
    squid) echo 3128/tcp ;; tinyproxy) echo 8888/tcp ;; rsync|rsyncd) echo 873/tcp ;; openvpn*) echo 1194 ;; wg-quick*|wireguard) echo 51820/udp ;;
    mosquitto) echo 1883/tcp; echo 8883/tcp ;; tomcat*) echo 8080/tcp; echo 8443/tcp ;; jenkins) echo 8080/tcp ;; gitea|grafana*) echo 3000/tcp ;;
    nfs-server|nfs-kernel-server) echo 2049; echo 111 ;; rpcbind) echo 111 ;; tftpd-hpa|atftpd) echo 69/udp ;; slapd) echo 389/tcp; echo 636/tcp ;;
    dnsmasq) echo 53; echo 67/udp ;; isc-dhcp-server|kea-dhcp4-server) echo 67/udp ;; freeradius) echo 1812/udp; echo 1813/udp ;; rsyslog) echo 514 ;;
    cockpit*) echo 9090/tcp ;; webmin) echo 10000/tcp ;; minidlna) echo 8200/tcp; echo 1900/udp ;; mumble-server|murmur*) echo 64738 ;; influxdb) echo 8086/tcp ;;
    ngircd|inspircd|ircd-hybrid) echo 6667/tcp; echo 6697/tcp ;; prosody|ejabberd) echo 5222/tcp; echo 5269/tcp ;; asterisk) echo 5060 ;;
    snapserver) echo 1704/tcp; echo 1780/tcp ;; nsd|pdns|pdns-recursor|unbound|dnsdist) echo 53 ;;   # not Snapcast's control port 1705, which 50-services.sh keeps to this machine
    nrpe|nagios-nrpe-server) echo 5666/tcp ;; zabbix-agent*) echo 10050/tcp ;; x11vnc|vncserver*|tigervncserver*) echo 5900:5909/tcp ;;
  esac
}

# to_network SERVICE: may its own port be opened? Not a database, cache or message store: programs on this machine use those,
# unless the config says that other machines do.
to_network() {
  case $(svc_key "$1") in
    mysql) [[ ${MYSQL_NETWORK:-no} == [Yy][Ee][Ss] ]] ;;
    postgresql*) [[ ${PG_NETWORK:-no} == [Yy][Ee][Ss] ]] ;;
    memcached) [[ ${MEMCACHED_REMOTE:-no} == [Yy][Ee][Ss] ]] ;;
    redis*|mongod*|influxdb|rabbitmq*|elasticsearch|rpcbind|rsyslog|avahi-daemon|cron|opendkim|opendmarc|*milter*) return 1 ;;   # mail filters: only the local mail server talks to them
  esac
}

# bound_local SERVICE: running, and the toolkit itself keeps it to this machine (127.0.0.1) in a later step, so a rule that opens its port
# to everyone lets nobody in and goes. Its network option opens it again.
bound_local() {
  [[ -n $(svc_pids "$1") ]] || return 0   # a stopped one is not moved now: its rule is only reported
  case $(svc_key "$1") in
    memcached) [[ ${MEMCACHED_FIX:-yes} != [Nn][Oo] && ${MEMCACHED_REMOTE:-no} != [Yy][Ee][Ss] ]] && echo 'MEMCACHED_REMOTE="yes"' ;;
    postgresql*) [[ ${PG_HARDEN:-yes} != [Nn][Oo] && ${PG_NETWORK:-no} != [Yy][Ee][Ss] ]] && echo 'PG_NETWORK="yes"' ;;
    mysql) [[ ${MYSQL_HARDEN:-yes} != [Nn][Oo] && ${MYSQL_NETWORK:-no} != [Yy][Ee][Ss] ]] && echo 'MYSQL_NETWORK="yes"' ;;
  esac
}

# addr_rule PORT/proto: a rule that is there already lets certain addresses in at that port. It says who may use the service,
# so the port is not opened to everyone.
addr_rule() {
  local l ere='^ufw (allow|limit) (in on [^ ]+ )?from ([^ ]+)( port [^ ]+)? to [^ ]+ port ([^ ]+)( proto ([a-z]+))?( comment .*)?$'
  while read -r l; do
    [[ $l =~ $ere && ${BASH_REMATCH[3]} != any ]] || continue
    within_any "$1" $(rule_ports "${BASH_REMATCH[5]}${BASH_REMATCH[7]:+/${BASH_REMATCH[7]}}") && return 0
  done < <(ufw show added 2>/dev/null; for l in "${UFW_ALLOW[@]}"; do l=${l#ufw }; l=${l#allow }; printf 'ufw allow %s\n' "$l"; done)   # the config's too: it adds them later
  return 1
}

section "Ports of required services"
ALLOW_CANON=(); for r in "${UFW_ALLOW[@]}"; do r=${r#ufw }; r=${r#allow }; r=${r#limit }; ALLOW_CANON+=("$(ufw_canon "${r%% comment *}")"); done
RULES=(); SVC_KEEP=(); SVC_KEEP_WHO=()   # SVC_KEEP: ports a required service uses that are not opened unasked; a rule for one stays
svc_keep() { local s=$1 r; shift; for r; do SVC_KEEP+=("$r"); SVC_KEEP_WHO+=("$s"); done; }
for s in "${REQUIRED_SERVICES[@]}"; do
  k=$(svc_key "$s"); up=$(svc_pids "$s")
  mapfile -t std < <(ports_for "$s")
  mapfile -t all < <(case $k in ssh|x2goserver|vsftpd|proftpd|pure-ftpd) ;; *) if [[ -n $up ]]; then svc_listens "$s"; else web_conf_ports "$k"; fi ;; esac)
  more=(); for r in "${all[@]}"; do within_any "$r" "${std[@]}" || more+=("$r"); done
  RULES+=("${std[@]}")
  if (( ${#std[@]} == 0 && ${#more[@]} == 0 )) && [[ -z $up && -n $(usual_ports "$s") && -n $(resolve_unit "$s") ]] && to_network "$s"; then
    # Stopped now; 50-services.sh starts it, and then it must be reachable.
    mapfile -t own < <(usual_ports "$s")
    for r in "${own[@]}"; do addr_rule "$r" || { info "required service '$s' is not running: its usual port $r is allowed"; RULES+=("$r"); }; done
  elif (( ${#std[@]} == 0 && ${#more[@]} == 0 )); then
    report "no known port for required service '$s' - add its port to UFW_ALLOW"
    [[ -n $up ]] || svc_keep "$s" $(usual_ports "$s")
  elif (( ${#std[@]} == 0 )) && ! to_network "$s"; then
    end_warn "required service '$s' listens on ${more[*]}: not opened to other machines - if the README has them use it, add it to UFW_ALLOW"
    # A mail filter answers only the local mail server: once UFW_ALLOW lists the README's ports and leaves its port out,
    # a rule someone added for that port goes. Any other such service keeps its rule (a database the config leaves
    # on every address still serves the machines that rule lets in).
    case $k in opendkim|opendmarc|*milter*) (( ${#ALLOW_CANON[@]} )) || svc_keep "$s" "${more[@]}" ;; *) svc_keep "$s" "${more[@]}" ;; esac
  elif (( ${#std[@]} == 0 )); then
    # The README needs the service, and this is where it answers: its usual port, or all of them when it uses none of those.
    mapfile -t std < <(usual_ports "$s"); own=(); rest=()
    for r in "${more[@]}"; do if within_any "$r" "${std[@]}"; then own+=("$r"); else rest+=("$r"); fi; done
    if (( ! ${#own[@]} )); then
      # No usual port: the ports the config names are the ones the README wants open, else all of them.
      rest=(); for r in "${more[@]}"; do if within_any "$r" "${ALLOW_CANON[@]}"; then own+=("$r"); else rest+=("$r"); fi; done
      (( ${#own[@]} )) || { own=("${more[@]}"); rest=(); }
    fi
    # When the config names the port this service answers on, its other ports (management or web ports beside it)
    # are not wanted: they stay closed and a rule someone added for them goes.
    named=0; for r in "${own[@]}"; do within_any "$r" "${ALLOW_CANON[@]}" && named=1; done
    for r in "${own[@]}"; do
      if addr_rule "$r"; then info "required service '$s' listens on $r: a rule lets certain addresses in, so it is not opened to all"; svc_keep "$s" "$r"
      else info "required service '$s' listens on $r: allowed"; RULES+=("$r"); fi
    done
    if (( ${#rest[@]} )); then
      end_warn "required service '$s' also listens on ${rest[*]}: not opened - add it to UFW_ALLOW if the README needs it"
      (( named )) || svc_keep "$s" "${rest[@]}"
    fi
  elif (( ${#more[@]} && ${#more[@]} == ${#all[@]} )); then
    end_warn "required service '$s' listens on ${more[*]}, not on ${std[*]}: that port is allowed too"; RULES+=("${more[@]}")
  elif (( ${#more[@]} )); then
    end_warn "required service '$s' also listens on ${more[*]}: not opened - add it to UFW_ALLOW if the README needs it"
    # When the config names the port this service answers on (993 for Dovecot), its other ports (143) are not wanted:
    # a rule someone added for them goes, as for a service without a usual port above.
    named=0; for r in "${std[@]}"; do within_any "$r" "${ALLOW_CANON[@]}" && named=1; done
    (( named )) || svc_keep "$s" "${more[@]}"
  fi
  if read -r lo hi < <(ftp_passive "$k") && (( hi - lo > 1000 )); then
    end_warn "'$s' uses $lo-$hi for passive transfers: too wide to open unasked. Narrow it, or add \"$lo:$hi/tcp\" to UFW_ALLOW; a rule that is already there stays"
    svc_keep "$s" "$lo:$hi/tcp"
  fi
done
# UFW_ONLY="yes": the README lists the ports to let in and says nothing else may be reachable. Only UFW_ALLOW is opened; a port
# a required service listens on besides those stays closed (named below), and an allow rule for it goes. Without UFW_ALLOW the
# switch is ignored: it would close every port. Loopback is never touched (ufw lets it through in its own before.rules).
UFW_ONLY_ON=0
if [[ ${UFW_ONLY,,} == yes ]]; then
  if (( ${#UFW_ALLOW[@]} )); then
    UFW_ONLY_ON=1; miss=()
    for r in "${RULES[@]}"; do for x in $(rule_ports "$r"); do within_any "$x" "${ALLOW_CANON[@]}" || in_list "$x" "${miss[@]}" || miss+=("$x"); done; done
    (( ${#miss[@]} )) && end_warn "UFW_ONLY: ports of required services that UFW_ALLOW does not list stay closed: ${miss[*]} - if the README needs one, add it to UFW_ALLOW"
    RULES=(); SVC_KEEP=(); SVC_KEEP_WHO=()
  else report "UFW_ONLY=\"yes\" but UFW_ALLOW is empty: ignored (it would close every port) - write the README's ports into UFW_ALLOW"; fi
fi
REQ_RULES=("${RULES[@]}")
for r in "${UFW_ALLOW[@]}"; do
  r=${r#ufw }; r=${r#allow }; r=${r#limit }; r=${r%% comment *}
  RULES+=("$(ufw_canon "$r")")
done
mapfile -t RULES < <((( ${#RULES[@]} )) && printf '%s\n' "${RULES[@]}" | awk '!s[$0]++')
# UFW_CLOSE: ports the README says must not be reachable even though a required service listens on them (Samba
# without NetBIOS 139, a web server on 443 only). Taken out of the list above; their allow rules are deleted below.
CLOSE=(); for r in "${UFW_CLOSE[@]}"; do CLOSE+=("$(ufw_canon "$r")"); done
CLOSE_PORTS=(); for r in "${CLOSE[@]}"; do while read -r x; do [[ -n $x ]] && CLOSE_PORTS+=("$x"); done < <(rule_ports "$r"); done
closed() { # rule: UFW_CLOSE names it, or every port in it
  local x n=0; in_list "$1" "${CLOSE[@]}" && return 0
  for x in $(rule_ports "$1"); do n=1; within_any "$x" "${CLOSE_PORTS[@]}" || return 1; done
  (( n ))
}
if (( ${#UFW_CLOSE[@]} )); then
  kept=()
  for r in "${RULES[@]}"; do
    # "53" is TCP and UDP: closing one of the two leaves the other open.
    if [[ $r =~ ^[0-9:]+$ ]] && ! { closed "$r/tcp" && closed "$r/udp"; }; then
      if closed "$r/tcp"; then info "not allowed (UFW_CLOSE): $r/tcp"; r=$r/udp; REQ_RULES+=("$r"); elif closed "$r/udp"; then info "not allowed (UFW_CLOSE): $r/udp"; r=$r/tcp; REQ_RULES+=("$r"); fi
    fi
    closed "$r" && info "not allowed (UFW_CLOSE): $r" || kept+=("$r")
  done; RULES=("${kept[@]}")
fi
WANT=(); for r in "${RULES[@]}"; do while read -r x; do [[ -n $x ]] && WANT+=("$x"); done < <(rule_ports "$r"); done
ufw_active() { ufw status 2>/dev/null | grep -q '^Status: active'; }

# ufw's own files. Option UFW_HARDEN. IPv6 left out of ufw leaves every port open over IPv6; a forward policy of ACCEPT
# routes other machines' traffic; logging off hides attempts; an ACCEPT line put into before.rules opens a port that
# "ufw status" never shows.
section "ufw settings (UFW_HARDEN)"
UD=/etc/default/ufw; UFW_CHANGED=0
ufd_get() { sed -nE "s/^[[:space:]]*$1=\"?([^\"#]*)\"?.*/\\1/p" "$UD" 2>/dev/null | tail -1 | tr -d '[:space:]'; }
ufd_set() { backup_file "$UD"; if grep -q "^[[:space:]]*$1=" "$UD"; then sed -E -i "s/^[[:space:]]*$1=.*/$1=$2/" "$UD"; else nl_end "$UD"; echo "$1=$2" >>"$UD"; fi; }
if [[ ${UFW_HARDEN,,} == no ]]; then skip "ufw's own settings left alone (UFW_HARDEN=no)"
elif [[ -f $UD ]]; then
  # ufw writes each rule under a "### tuple ###" line and reads only those back: an ACCEPT line put in between is loaded
  # at start, but "ufw status" and "ufw show added" never list it. Looked at first: any ufw command that writes rules
  # drops such a line.
  for f in user.rules user6.rules; do
    while read -r l; do report "/etc/ufw/$f has a line ufw does not list: $l - the port is open; delete the line if the README does not need it"; done < <(
      awk '/^### tuple ###/ { t = 1; port = $6; next } /^[ \t]*$/ { t = 0; next }
        /^-A[ \t]+ufw6?-user-(input|forward)[ \t]/ && /(-j|--jump)[ \t=]+ACCEPT/ {
          p = "any"; if (match($0, /--(dport|dports|destination-port|destination-ports)[ \t=]+[0-9:,]+/)) { p = substr($0, RSTART, RLENGTH); sub(/.*[ \t=]/, "", p) }
          if (!t || p != port) print }' "/etc/ufw/$f" 2>/dev/null)
  done
  if [[ $(ufd_get IPV6) == [Yy][Ee][Ss] ]]; then ok "ufw also filters IPv6"
  elif [[ -e ${CP_IF_INET6:-/proc/net/if_inet6} ]]; then fix "$UD: IPV6=yes (was $(ufd_get IPV6): every port was open over IPv6)" ufd_set IPV6 yes && UFW_CHANGED=1
  else info "ufw does not filter IPv6, and this machine has no IPv6"; fi
  # as 90-sysctl.sh decides: a required VPN server or container service keeps forwarding unless the config says "off"
  fwd=""; [[ ${ALLOW_IP_FORWARD,,} != off ]] && fwd=$(fwd_service)
  cur=$(ufd_get DEFAULT_FORWARD_POLICY)
  if [[ ${cur^^} != ACCEPT ]]; then ok "forwarded traffic: ${cur:-DROP}"
  elif [[ ${ALLOW_IP_FORWARD,,} == yes ]]; then info "forwarded traffic is accepted (ALLOW_IP_FORWARD=yes)"
  elif [[ -n $fwd ]]; then end_warn "ufw accepts forwarded traffic (DEFAULT_FORWARD_POLICY) and it stays: the README requires $fwd, whose clients may need it - set ALLOW_IP_FORWARD=\"off\" if they only reach this machine itself, \"yes\" if it routes for them"
  else fix "$UD: DEFAULT_FORWARD_POLICY=\"DROP\" (was ACCEPT: this machine would route traffic for others)" ufd_set DEFAULT_FORWARD_POLICY '"DROP"' && UFW_CHANGED=1; fi
  cur=$(ufd_get DEFAULT_OUTPUT_POLICY)
  if [[ ${cur^^} == DROP || ${cur^^} == REJECT ]]; then
    if ! ufw_active && ! ufw show added 2>/dev/null | grep -q '^ufw allow out '; then
      fix "$UD: DEFAULT_OUTPUT_POLICY=\"ACCEPT\" (was $cur: turning ufw on would cut this machine off from its name server and the package mirrors)" ufd_set DEFAULT_OUTPUT_POLICY '"ACCEPT"' && UFW_CHANGED=1
    else end_warn "ufw refuses outgoing traffic (DEFAULT_OUTPUT_POLICY $cur) - does the README ask for that? Name lookups and package installs need rules"; fi
  fi
  if grep -Eiq "^[[:space:]]*LOGLEVEL=[\"']?off" /etc/ufw/ufw.conf 2>/dev/null; then fix "ufw logging low (was off)" ufw logging low
  else ok "ufw logging is on"; fi
  # Lines the package's own copy of the file does not have, that accept a port no rule above asks for.
  ufw_extra() { # FILE PRISTINE -> line numbers and lines
    awk 'NR == FNR { p[$0] = 1; next } !($0 in p) && !/^[ \t]*#/ && /(-j|--jump)[ \t=]+ACCEPT/ { print FNR ":" $0 }' "$2" "$1"
  }
  ufw_extra_off() { # FILE LINE-NUMBER...
    local f=$1 n; shift; backup_file "$f"; for n; do sed -i "${n}s/^/# disabled by cp scripts: /" "$f"; done
  }
  for f in before.rules before6.rules after.rules after6.rules; do
    pr=/usr/share/ufw/iptables/$f; [[ -f $pr ]] || pr=/usr/share/ufw/$f
    [[ -f /etc/ufw/$f && -f $pr ]] || continue
    off=()
    while IFS=: read -r n l; do
      port=$(sed -nE 's/.*--dports?[[:space:]]+([0-9:,]+).*/\1/p' <<<"$l"); proto=$(sed -nE 's/.*-p[[:space:]]+([a-z]+).*/\1/p' <<<"$l")
      if [[ -n $port ]] && { in_list "$port/$proto" "${RULES[@]}" || in_list "$port" "${RULES[@]}"; }; then info "/etc/ufw/$f line $n accepts $port, which the config allows"; continue; fi
      if [[ -n $port ]] && within_any "${port%%,*}/${proto:-tcp}" "${SVC_KEEP[@]}"; then report "/etc/ufw/$f line $n accepts $port, which a required service uses: $l - better a ufw rule"; continue; fi
      # Routing (ALLOW_IP_FORWARD=yes, or a required service that forwards) explains a line of a forward chain; a line of
      # the input chain opens a port of this machine whatever routing is allowed.
      if [[ ( ${ALLOW_IP_FORWARD,,} == yes || -n $fwd ) && $l == *-forward* ]] || [[ -z $port && $l == *" -s "* ]]; then report "/etc/ufw/$f line $n accepts traffic outside the ufw rules: $l"; continue; fi
      report "/etc/ufw/$f line $n opens the firewall behind ufw's back: $l"; off+=("$n")
    done < <(ufw_extra "/etc/ufw/$f" "$pr")
    (( ${#off[@]} )) && fix "/etc/ufw/$f: comment out ${#off[@]} added ACCEPT line(s)" ufw_extra_off "/etc/ufw/$f" "${off[@]}" && UFW_CHANGED=1
  done
  for f in before.init after.init; do [[ -x /etc/ufw/$f ]] && report "/etc/ufw/$f is executable: ufw runs it as root at every start - read it"; done
  st=$(systemctl is-enabled ufw 2>/dev/null | head -1)
  case $st in disabled|masked|masked-runtime)
    ufw_unit_on() { systemctl unmask ufw; systemctl enable ufw; }
    fix "systemctl enable ufw (was $st: the firewall would be off after a restart)" ufw_unit_on ;;
  esac
fi
# Another firewall loading its own rules at boot can undo ufw's.
for u in netfilter-persistent nftables firewalld; do
  [[ $(systemctl is-enabled "$u" 2>/dev/null) == enabled ]] && report "$u is enabled too and loads its own rules at every start - compare them with ufw's"
done

# ufw writes a rule for IPv6 only while IPV6=yes, so the settings above come first, and are loaded, before any rule is added.
(( UFW_CHANGED )) && is_apply && ufw_active && fix "reload ufw with the new settings" ufw reload

section "Allow rules for required services"
# rule_text LINE: "ufw allow 'WWW Full' comment 'x'" -> WWW Full; without the word log, which ufw wants back to delete the rule (rule_log)
rule_text() { local r=${1#ufw * }; r=${r#log }; r=${r#log-all }; r=${r%% comment *}; r=${r#\'}; echo "${r%\'}"; }
rule_log() { local r=${1#ufw * }; case $r in "log "*|"log-all "*) echo "${r%% *}" ;; esac; }
rule_del() { local l v; l=$(rule_log "$1"); v=${1#ufw }; ufw --force delete "${v%% *}" ${l:+"$l"} "$2"; }   # LINE RULE-TEXT
everything() { [[ $1 == "to any" || $1 == "to any proto "[a-z]* ]]; }   # what ufw prints for "from any": every port, for everyone
ufw_rules() { ufw show added 2>/dev/null | grep -E "^ufw ($1) "; }
present=(); KEEP_TEXT=()
load_present() { present=(); while read -r l; do present+=("$(rule_text "$l")"); done < <(ufw_rules "allow|limit"); }
load_present; NOT_SET=""
for r in "${RULES[@]}"; do
  w=("$r"); has_words "$r" && read -ra w <<<"$r"
  if in_list "$r" "${present[@]}"; then
    # Added while IPV6=no it has no IPv6 half: a dry run then still prints the rules it would write.
    if ! ufw_rules allow | grep -qxF "ufw allow $r" || ! ufw --dry-run allow "${w[@]}" 2>/dev/null | grep -q '^### tuple ### allow .* ::/0 '; then ok "rule present: allow $r"; continue; fi
    fix "ufw allow $r (its rule covered IPv4 only)" ufw allow "${w[@]}"; continue
  fi
  if ufw --dry-run allow "${w[@]}" 2>/dev/null | grep -q '^Skipping adding existing rule'; then ok "rule present: allow $r"; continue; fi
  old=("${present[@]}")
  fix "ufw allow $r" ufw allow "${w[@]}" || { in_list "$r" "${REQ_RULES[@]}" && NOT_SET+="$r "; }
  # What ufw made of it (the order of the words can differ) is kept below.
  if is_apply; then load_present; for x in "${present[@]}"; do in_list "$x" "${old[@]}" || KEEP_TEXT+=("$x"); done; fi
done

# The first rule that matches wins: an old "ufw deny 22" stands before the allow rule just added, and turning ufw on brings it
# into force. A plain one for a port in the list goes (the default policy refuses the rest); the others are only reported.
ADDR_WANT=(); for r in "${RULES[@]}"; do has_words "$r" && [[ $r =~ (^| )port\ ([0-9:,]+) ]] && for x in ${BASH_REMATCH[2]//,/ }; do ADDR_WANT+=("$x"); done; done
while read -r line; do
  verb=${line#ufw }; verb=${verb%% *}; r=$(rule_text "$line")
  if everything "$r" && (( ${#WANT[@]} + ${#ADDR_WANT[@]} )); then
    fix "ufw delete $verb $r (it blocks everything, also what the rules after it allow; the default policy refuses the rest)" ufw --force delete "$verb" $r; continue
  fi
  if has_words "$r"; then end_warn "ufw rule that blocks traffic - does it cut off anything the README needs? $line"; continue; fi
  hit=""; for x in $(rule_ports "$r"); do overlap_any "$x" "${WANT[@]}" "${ADDR_WANT[@]}" && hit=$x; done
  if [[ -n $hit ]] || in_list "$r" "${RULES[@]}"; then fix "ufw delete $verb $r (it blocks a port a required service or the config needs)" rule_del "$line" "$r"
  else info "blocked by an own rule: $line"; fi
done < <(ufw_rules "deny|reject")

# Allow rules nothing in the README needs (a planted VNC 5900 was scored): deleted. Only plain "ufw allow PORT[/proto]"
# and "ufw allow NAME" rules are touched; rules with from/to addresses are reported. Option UFW_PRUNE.
# Names without a profile file cannot be turned into ports; these are the ones the services' own packages use.
KEEP=("${RULES[@]}" "${KEEP_TEXT[@]}")
(( UFW_ONLY_ON )) || for s in "${REQUIRED_SERVICES[@]}"; do case $(svc_key "$s") in
  nginx|apache2|lighttpd) KEEP+=("Nginx HTTP" "Nginx HTTPS" "Nginx Full" Apache "Apache Secure" "Apache Full" WWW "WWW Full") ;;
  ssh|x2goserver) within_any 22/tcp "${WANT[@]}" && KEEP+=(OpenSSH) ;;   # a moved SSH port leaves 22 closed
  smbd) { closed 139/tcp || closed 445/tcp; } || KEEP+=(Samba) ;;
esac; done
needed() { # rule: every port in it is wanted, or it is a kept name
  local x n=0; in_list "$1" "${KEEP[@]}" && return 0
  for x in $(rule_ports "$1"); do n=1; within_any "$x" "${WANT[@]}" || return 1; done
  (( n ))
}
has_closed() { local x; closed "$1" && return 0; for x in $(rule_ports "$1"); do overlap_any "$x" "${CLOSE_PORTS[@]}" && return 0; done; return 1; }
while read -r line; do
  verb=${line#ufw }; verb=${verb%% *}; r=$(rule_text "$line")
  if everything "$r" && [[ ${UFW_PRUNE,,} != no ]] && ! in_list "$r" "${KEEP[@]}"; then
    if (( ${#SVC_KEEP[@]} )); then end_warn "this ufw rule opens every port to everyone: $line - left, because $(printf '%s\n' "${SVC_KEEP_WHO[@]}" | sort -u | paste -sd, -) may be reached through it. Add the ports the README needs to UFW_ALLOW, then: ufw delete $verb $r"
    else fix "ufw delete $verb $r (it opens every port to everyone)" ufw --force delete "$verb" $r; fi
    continue
  fi
  if has_words "$r"; then
    [[ ${UFW_PRUNE,,} == no ]] || in_list "$r" "${KEEP[@]}" || report "ufw rule with addresses, check it by hand: $line"; continue
  fi
  if ! in_list "$r" "${RULES[@]}" && has_closed "$r"; then fix "ufw delete $verb $r (UFW_CLOSE: the README says it must stay closed)" rule_del "$line" "$r"; continue; fi
  [[ ${UFW_PRUNE,,} == no ]] && continue
  needed "$r" && continue
  who=""; for i in "${!SVC_KEEP[@]}"; do for x in $(rule_ports "$r"); do port_within "$x" "${SVC_KEEP[i]}" && who=${SVC_KEEP_WHO[i]}; done; done
  # The config lets only certain addresses reach that port (an address rule in UFW_ALLOW): the rule for everyone goes.
  lim=0; for x in $(rule_ports "$r"); do lim=1; within_any "$x" "${ADDR_WANT[@]}" || { lim=0; break; }; done
  if [[ -n $who ]] && (( lim )); then fix "ufw delete $verb $r (the config lets only certain addresses reach that port of '$who')" rule_del "$line" "$r"; continue; fi
  if [[ -n $who ]] && loc=$(bound_local "$who") && [[ -n $loc ]]; then
    fix "ufw delete $verb $r ('$who' is kept to programs on this machine; if the README has other machines use it: $loc)" rule_del "$line" "$r"; continue
  fi
  if [[ -n $who ]]; then report "ufw rule kept, required service '$who' uses that port: $line - delete it if the README does not need it from the network"; continue; fi
  fix "ufw delete $verb $r (not needed by the README / config)" rule_del "$line" "$r"
done < <(ufw_rules "allow|limit")
[[ ${UFW_PRUNE,,} == no ]] || while read -r line; do report "ufw rule for routed traffic, check it by hand: $line"; done < <(ufw_rules "route allow")

section "Firewall state"
if ufw_active; then ok "ufw is active"
elif [[ -n $NOT_SET ]]; then err "ufw is NOT turned on: the rule(s) ${NOT_SET}for a required service could not be added, so it would be cut off. See $CP_LOG, add them, then: ufw enable"
else fix "ufw enable" ufw --force enable; fi

if ufw status verbose 2>/dev/null | grep -q '^Status: active'; then
  def=$(ufw status verbose | awk -F'[:,]' '/^Default:/{print $2}')
  if [[ $def == *deny* || $def == *reject* ]]; then ok "default incoming policy:$def"
  else fix "ufw default deny incoming (was:$def) [Ubuntu default; not in the keys]" ufw default deny incoming; fi
  info "current rules:"; ufw status numbered | sed 's/^/      /' | tee -a "$CP_LOG"
  report "read the rules above: delete any 'ALLOW' the README does not need (ufw delete <number>)"
fi
cp_done
