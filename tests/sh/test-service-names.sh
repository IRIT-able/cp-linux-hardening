#!/usr/bin/env bash
# A required service is known under every name a README may use: redis for redis-server, nfs-kernel-server for
# nfs-server. It must not be offered as "not required" or disabled under its other name. Helpers of lib/common.sh, then
# 50-services.sh in a container; systemctl is a stand-in that knows the aliases. Run: bash tests/sh/test-service-names.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p "$T/bin" "$T/on" "$T/en" "$T/st"
# ALIAS NAME REAL: the alias of a unit that is gone while the unit is disabled, as systemd does it.
cat >"$T/bin/systemctl" <<S
#!/usr/bin/env bash
T="$T"
real() { case \$1 in redis) echo redis-server ;; nfs-kernel-server) echo nfs-server ;; keydb-main) echo keydb ;; *) echo "\$1" ;; esac; }
there() { case \$1 in redis-server|nfs-server|nfs-kernel-server|nmbd|smbd|rpcbind|keydb|squid) return 0 ;; redis|keydb-main) [[ -e \$T/en/\$(real "\$1") ]] ;; *) return 1 ;; esac; }
a=(); for x in "\$@"; do case \$x in -p) ;; --*) q=1 ;; *) a+=("\${x%.service}") ;; esac; done
c=\${a[0]}; u=\${a[-1]}; r=\$(real "\$u")
case \$c in
  cat) there "\$u" ;;
  show) [[ \$* == *Id* ]] && { if there "\$u"; then echo "\$r.service"; else echo "\$u.service"; fi; }; exit 0 ;;
  is-active) [[ -e \$T/on/\$r ]] && { echo active; exit 0; }; echo inactive; exit 3 ;;
  is-enabled) there "\$u" && [[ -e \$T/en/\$r ]] && { [[ \$u == "\$r" ]] && echo enabled || echo alias; exit 0; }; echo disabled; exit 1 ;;
  disable|mask) [[ -e \$T/en/\$r ]] && echo "\$c \$r" >>"\$T/off"; rm -f "\$T/en/\$r" "\$T/on/\$r" ;;
  enable) there "\$u" || exit 1; : >"\$T/en/\$r"; : >"\$T/on/\$r" ;;
  stop) rm -f "\$T/on/\$r" ;;
  restart|start) there "\$u" && : >"\$T/on/\$r" ;;
esac
S
chmod +x "$T/bin/systemctl"; export PATH="$T/bin:$PATH"
up() { rm -f "$T/off"; for u in redis-server nfs-server nmbd smbd rpcbind keydb squid; do : >"$T/en/$u"; : >"$T/on/$u"; done; }
up
export CP_STATE_DIR="$T/st" CP_TS=qa; . "$REPO/lib/common.sh"; set +eu
prot() { is_protected_service "$1" && echo yes || echo no; }
REQUIRED_SERVICES=(redis nfs-kernel-server samba keydb-main)
for s in redis redis-server nfs nfs-server nfs-kernel-server smbd nmbd rpcbind keydb keydb-main; do eq "$s is protected" yes "$(prot $s)"; done
eq "another program is not" no "$(prot squid)"
eq "unit of redis" redis-server "$(resolve_unit redis)"
eq "unit of nfs-kernel-server" nfs-server "$(resolve_unit nfs-kernel-server)"
eq "unit of an alias no list knows" keydb "$(resolve_unit keydb-main)"
eq "a name without a unit" "" "$(resolve_unit vsftpd)"
DISABLE_SERVICES=(nmbd); eq "nmbd when DISABLE_SERVICES names it" no "$(prot nmbd)"; DISABLE_SERVICES=()
REQUIRED_SERVICES=(redis-server postgres tftp)
for s in redis postgresql tftpd-hpa; do eq "$s is protected by its other name" yes "$(prot $s)"; done
eq "rpcbind without NFS" no "$(prot rpcbind)"; eq "nmbd without Samba" no "$(prot nmbd)"
REQUIRED_SERVICES=(nfs-kernel-server redis postgres)
for p in nfs-kernel-server rpcbind redis-server postgresql postgresql-15; do is_protected_pkg $p; eq "package $p is protected" 0 $?; done
(REQUIRED_SERVICES=(ftp tftp); for p in vsftpd proftpd-core pure-ftpd tftpd-hpa atftpd; do is_protected_pkg $p || exit 1; done); eq "ftp and tftp in general: every such server" 0 $?
is_protected_pkg squid; eq "package squid is not" 1 $?
if (( EUID == 0 )) && [[ $(uname -s) == Linux ]]; then
  mkdir -p "$T/w"; cp -r "$REPO/." "$T/w/"; cp "$REPO/config.conf.example" "$T/w/config.conf"
  printf 'REQUIRED_SERVICES=(redis nfs-kernel-server samba)\nINSTALL_PACKAGES=()\nFORENSICS_DONE="yes"\n' >>"$T/w/config.conf"
  up; (cd "$T/w" && CP_ASSUME_YES=1 bash ./50-services.sh --apply >"$T/out" 2>&1)
  eq "only the service nobody asked for is switched off" "disable squid" "$(grep -E ' (redis|nfs|rpc|smb|nmb|squid)' "$T/off" 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ $//')"
fi
echo "service-names: $pass passed, $fail failed"; (( fail == 0 ))
