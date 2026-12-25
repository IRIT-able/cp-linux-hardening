# shellcheck shell=bash
# freebsd/lib/kernel.sh - helpers of 90-sysctl.sh: the value a sysctl has after a boot, programs that cannot run with W^X,
# services that need IP forwarding, and interfaces that take router advertisements. Sourced after lib/common.sh (ldr_get and
# ldr_set for loader.conf are there) and lib/services.sh. No side effects when sourced.

[[ -n "${CP_BSD_KERNEL_LOADED:-}" ]] && return 0
CP_BSD_KERNEL_LOADED=1

# rc.d/sysctl loads /etc/sysctl.conf and then /etc/sysctl.conf.local, so the .local value is the one after a boot.
SYSCTL_F=/etc/sysctl.conf; SYSCTL_LOCAL=/etc/sysctl.conf.local
sysctl_boot_get() { # key -> the value that wins ("" when no file sets it)
  local v l; v=$(kv_eq_get "$SYSCTL_F" "$1"); l=$(kv_eq_get "$SYSCTL_LOCAL" "$1")
  printf '%s\n' "${l:-$v}"
}
sysctl_boot_set() { # key value: sysctl.conf, and the .local file when it sets the key
  kv_eq_set "$SYSCTL_F" "$1" "$2" || return 1
  [[ -n $(kv_eq_get "$SYSCTL_LOCAL" "$1") ]] || return 0
  kv_eq_set "$SYSCTL_LOCAL" "$1" "$2"
}

# wx_needed: why kern.elf64.allow_wx=0 would stop something this machine needs. Java, Node.js, .NET and Mono write machine
# code into memory they also run; the FreeBSD packages carry no "wxneeded" mark, so with W^X they end at their next start.
wx_needed() {
  local p s f re='(^|[^[:alnum:]_])(java|javavm|jre|jdk|openjdk[0-9]*|node|npm|mono|dotnet)([^[:alnum:]_]|$)'
  for p in java node dotnet mono; do pgrep -x "$p" >/dev/null 2>&1 && { echo "$p is running"; return 0; }; done
  for s in "${REQUIRED_SERVICES[@]}" "${REQUIRED_PACKAGES[@]}" "${INSTALL_PACKAGES[@]}"; do
    case ${s,,} in
      tomcat*|jenkins*|elasticsearch*|opensearch*|logstash*|kibana*|kafka*|zookeeper*|cassandra*|solr*|activemq*|neo4j*|wildfly*|keycloak*|nexus*|sonarqube*|\
      unifi*|openfire*|jetty*|minecraft*|openjdk*|java*|node|node[0-9]*|nodejs*|npm*|dotnet*|mono|mono[0-9]*) echo "the required $s runs on Java, Node.js or .NET"; return 0 ;;
    esac
    f=$(svc_script "$(svc_key "$s")" || svc_script "$s") || continue
    [[ $f == /usr/local/* ]] && grep -v '^[[:space:]]*#' "$f" | grep -Eqi "$re" && { echo "the required $s runs on Java, Node.js or .NET ($f)"; return 0; }
  done
  return 1
}

# fwd_service: the required service whose clients' traffic passes through this machine: a VPN server, jails, virtual machines.
fwd_service() {
  local e
  for e in "${REQUIRED_SERVICES[@]}" "${REQUIRED_PACKAGES[@]}"; do
    case ${e,,} in
      jail|jails|ezjail*|iocage*|bastille*|podman*|vm|vm-bhyve*|bhyve*|wireguard*|wg-quick*|strongswan*|ipsec*|mpd5*|ocserv*|xl2tpd*) echo "$e"; return 0 ;;
      openvpn*) grep -Eqs '^[[:space:]]*(server|server-bridge|mode[[:space:]]+server)([[:space:]]|$)' "${CP_LOCALETC:-/usr/local/etc}"/openvpn/*.conf || continue
                echo "$e"; return 0 ;;
    esac
  done
  return 1
}
fwd_on() { # forwarding is on now, or rc.conf switches it on at boot
  local k
  for k in net.inet.ip.forwarding net.inet6.ip6.forwarding; do [[ $(sysctl -n "$k" 2>/dev/null) == 1 ]] && return 0; done
  for k in gateway_enable ipv6_gateway_enable; do yes_value "$(rc_get_for routing "$k")" && return 0; done
  return 1
}

# ra_interfaces: what still takes router advertisements. The sysctl is only the default of new interfaces; the flag of
# each one is set by ifconfig_<if>_ipv6="inet6 accept_rtadv" (the installer writes that line) or ipv6_cpe_wanif.
ra_interfaces() {
  local f
  for f in /etc/rc.conf /etc/rc.conf.local /etc/rc.conf.d/* /etc/rc.conf.d/*/* /usr/local/etc/rc.conf.d/* /usr/local/etc/rc.conf.d/*/*; do
    [[ -f $f ]] && awk -v f="$f" '
      /^[ \t]*#/ { next }
      /^[ \t]*ifconfig_[A-Za-z0-9_]+_ipv6=.*(["\047 \t])accept_rtadv/ || /^[ \t]*ipv6_cpe_wanif=["\047]?[A-Za-z0-9]/ { sub(/^[ \t]+/, ""); print f ": " $0 }' "$f"
  done
  ifconfig 2>/dev/null | awk '/^[A-Za-z]/ { i = $1; sub(/:$/, "", i) } /nd6 options=.*[<,]ACCEPT_RTADV/ { print "running: " i }'
  return 0
}
