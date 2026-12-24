#!/usr/bin/env bash
# 40-firewall.sh - UFW. Catalog: "Firewall".
# Ports for required services are allowed BEFORE the firewall is switched on.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"
cp_init "FIREWALL" "$@"

if ! command -v ufw >/dev/null; then
  if is_apply; then
    fix "install ufw" env DEBIAN_FRONTEND=noninteractive apt-get install -y ufw || { cp_done; exit 1; }
  else
    would "install ufw (not installed)"; cp_done; exit 0
  fi
fi

ports_for() { # required service -> ufw rule(s)
  case $(svc_key "$1") in
    ssh) local p; p=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u | tr '\n' ' '); for x in ${p:-22}; do echo "$x/tcp"; done ;;
    vsftpd|proftpd|pure-ftpd) echo "21/tcp" ;;
    apache2|nginx|lighttpd) echo "80/tcp"; echo "443/tcp" ;;
    smbd) echo "139/tcp"; echo "445/tcp" ;;
    named) echo "53" ;;
    postfix|exim4|opensmtpd|smtpd) echo "25/tcp" ;;
    dovecot) echo "993/tcp" ;;   # IMAPS only: plain IMAP 143 and POP3 110 stay closed unless UFW_ALLOW lists them
    cups) echo "631/tcp" ;;
    chrony|chronyd|ntp|ntpd|ntpsec) echo "123/udp" ;;   # a required time server answers NTP clients
    snmpd|snmp) echo "161/udp" ;;   # polled over the network by design; databases and brokers stay in UFW_ALLOW
    *) ;;
  esac
}

section "Allow rules for required services"
RULES=()
for s in "${REQUIRED_SERVICES[@]}"; do
  got=0
  while read -r r; do [[ -n $r ]] && { RULES+=("$r"); got=1; }; done < <(ports_for "$s")
  (( got )) || report "no known port for required service '$s' - add its port to UFW_ALLOW (x2go uses SSH, so needs nothing extra)"
done
RULES+=("${UFW_ALLOW[@]}")
# UFW_CLOSE: ports the README says must not be reachable even though a required service listens on them (Samba
# without NetBIOS 139, a web server on 443 only). Taken out of the list above; their allow rules are deleted below.
ufw_norm() { [[ $1 == */* ]] && echo "${1,,}" || echo "${1,,}/tcp"; }   # "139" -> "139/tcp"
closed() { local c n; n=$(ufw_norm "$1"); for c in "${UFW_CLOSE[@]}"; do [[ $n == "$(ufw_norm "$c")" ]] && return 0; done; return 1; }
if (( ${#UFW_CLOSE[@]} )); then
  kept=(); for r in "${RULES[@]}"; do closed "$r" && info "not allowed (UFW_CLOSE): $r" || kept+=("$r"); done; RULES=("${kept[@]}")
fi
existing=$(ufw show added 2>/dev/null)
for r in "${RULES[@]}"; do
  if grep -Eq "^ufw allow ${r//\//\\/}\$" <<<"$existing"; then ok "rule present: allow $r"
  else fix "ufw allow $r" ufw allow "$r"; fi
done

# Allow rules nothing in the README needs (a planted VNC 5900 was scored): deleted. Only plain "ufw allow PORT[/proto]"
# and "ufw allow NAME" rules are touched; rules with from/to addresses are reported. Option UFW_PRUNE.
if [[ ${UFW_PRUNE,,} != no ]]; then
  KEEP=("${RULES[@]}")
  # Samba's names: only the ports still allowed after UFW_CLOSE.
  for s in "${REQUIRED_SERVICES[@]}"; do case $s in
    nginx|apache2|httpd|lighttpd) KEEP+=(80 http 443/tcp 443 https "Nginx HTTP" "Nginx HTTPS" "Nginx Full" Apache "Apache Secure" "Apache Full" WWW "WWW Full") ;;
    ssh|sshd|openssh-server) sshd_may_use_port 22 && KEEP+=(22 ssh OpenSSH) ;;   # a moved SSH port leaves 22 closed
    vsftpd|proftpd|pure-ftpd) KEEP+=(21 ftp) ;;
    samba|smbd) for x in 139 445; do closed "$x" || KEEP+=("$x"); done; { closed 139 || closed 445; } || KEEP+=(Samba) ;;
  esac; done
  while read -r line; do
    r=${line#ufw allow }
    [[ $r == "$line" ]] && continue
    case $r in *" from "*|*" to "*|*" in on "*|*" out "*) report "ufw rule with addresses, check it by hand: $line"; continue ;; esac
    closed "$r" && { fix "ufw delete allow $r (UFW_CLOSE: the README says it must stay closed)" ufw --force delete allow $r; continue; }
    in_list "$r" "${KEEP[@]}" && continue
    in_list "${r%/tcp}" "${KEEP[@]}" && continue
    in_list "$r/tcp" "${KEEP[@]}" && continue
    fix "ufw delete allow $r (not needed by the README / config)" ufw --force delete allow $r
  done < <(ufw show added 2>/dev/null | grep '^ufw allow ')
fi

# ufw's own files. Option UFW_HARDEN. IPv6 left out of ufw leaves every port open over IPv6; a forward policy of ACCEPT
# routes other machines' traffic; logging off hides attempts; an ACCEPT line put into before.rules opens a port that
# "ufw status" never shows.
section "ufw settings (UFW_HARDEN)"
UD=/etc/default/ufw; UFW_CHANGED=0
ufd_get() { sed -nE "s/^[[:space:]]*$1=\"?([^\"#]*)\"?.*/\\1/p" "$UD" 2>/dev/null | tail -1 | tr -d '[:space:]'; }
ufd_set() { backup_file "$UD"; if grep -q "^[[:space:]]*$1=" "$UD"; then sed -E -i "s/^[[:space:]]*$1=.*/$1=$2/" "$UD"; else nl_end "$UD"; echo "$1=$2" >>"$UD"; fi; }
if [[ ${UFW_HARDEN,,} == no ]]; then skip "ufw's own settings left alone (UFW_HARDEN=no)"
elif [[ -f $UD ]]; then
  if [[ $(ufd_get IPV6) == yes ]]; then ok "ufw also filters IPv6"
  elif [[ -e ${CP_IF_INET6:-/proc/net/if_inet6} ]]; then fix "$UD: IPV6=yes (was $(ufd_get IPV6): every port was open over IPv6)" ufd_set IPV6 yes && UFW_CHANGED=1
  else info "ufw does not filter IPv6, and this machine has no IPv6"; fi
  cur=$(ufd_get DEFAULT_FORWARD_POLICY)
  if [[ ${cur^^} != ACCEPT ]]; then ok "forwarded traffic: ${cur:-DROP}"
  elif [[ ${ALLOW_IP_FORWARD,,} == yes ]]; then info "forwarded traffic is accepted (ALLOW_IP_FORWARD=yes)"
  else fix "$UD: DEFAULT_FORWARD_POLICY=\"DROP\" (was ACCEPT: this machine would route traffic for others)" ufd_set DEFAULT_FORWARD_POLICY '"DROP"' && UFW_CHANGED=1; fi
  if grep -Eq '^[[:space:]]*LOGLEVEL=off' /etc/ufw/ufw.conf 2>/dev/null; then fix "ufw logging low (was off)" ufw logging low
  else ok "ufw logging is on"; fi
  # Lines the package's own copy of the file does not have, that accept a port no rule above asks for.
  ufw_extra() { # FILE PRISTINE -> line numbers and lines
    awk 'NR == FNR { p[$0] = 1; next } !($0 in p) && !/^[ \t]*#/ && /-j[ \t]+ACCEPT/ { print FNR ":" $0 }' "$2" "$1"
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
      if [[ ${ALLOW_IP_FORWARD,,} == yes || ( -z $port && $l == *" -s "* ) ]]; then report "/etc/ufw/$f line $n accepts traffic outside the ufw rules: $l"; continue; fi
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

section "Firewall state"
if ufw status | grep -q '^Status: active'; then ok "ufw is active"
else fix "ufw enable" ufw --force enable; fi

(( UFW_CHANGED )) && is_apply && fix "reload ufw with the new settings" ufw reload
if ufw status verbose 2>/dev/null | grep -q '^Status: active'; then
  def=$(ufw status verbose | awk -F'[:,]' '/^Default:/{print $2}')
  if [[ $def == *deny* || $def == *reject* ]]; then ok "default incoming policy:$def"
  else fix "ufw default deny incoming (was:$def) [Ubuntu default; not in the keys]" ufw default deny incoming; fi
  info "current rules:"; ufw status numbered | sed 's/^/      /' | tee -a "$CP_LOG"
  report "read the rules above: delete any 'ALLOW' the README does not need (ufw delete <number>)"
fi
cp_done
