#!/usr/bin/env bash
# freebsd/lib/common.sh kld_tunnel_in_use: a tunnel driver in the default KLD_REMOVE is kept (reported) when the
# machine's own setup uses it: if_wg for a required wireguard, wireguard_enable, a config in the WireGuard folder or a
# wg interface in rc.conf; if_gif / if_gre for cloned_interfaces or ifconfig_gifN / ifconfig_greN. Offline (temp rc files).
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd); pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../lib/common.sh
. "$REPO/freebsd/lib/common.sh" >/dev/null 2>&1
T=$(mktemp -d); : >"$T/defaults"; : >"$T/rc.conf"; RC_FILES=("$T/defaults" "$T/rc.conf"); WG_DIR=$T/wg; mkdir -p "$WG_DIR"
rc_d_files() { :; }
REQUIRED_SERVICES=(sshd)
eq "plain server: if_wg not in use" "" "$(kld_tunnel_in_use if_wg)"
eq "plain server: if_gre not in use" "" "$(kld_tunnel_in_use if_gre)"
REQUIRED_SERVICES=(sshd wireguard)
eq "wireguard required" 1 "$(kld_tunnel_in_use if_wg | grep -c 'required service')"
REQUIRED_SERVICES=(sshd)
: >"$WG_DIR/wg0.conf"; eq "a WireGuard config" 1 "$(kld_tunnel_in_use if_wg | grep -c 'WireGuard config')"; rm -f "$WG_DIR/wg0.conf"
printf 'wireguard_enable="YES"\n' >"$T/rc.conf"; eq "wireguard_enable" 1 "$(kld_tunnel_in_use if_wg | grep -c wireguard_enable)"
printf 'cloned_interfaces="lo1 gre0"\n' >"$T/rc.conf"; eq "cloned gre0" 1 "$(kld_tunnel_in_use if_gre | grep -c cloned_interfaces)"
eq "... but not gif" "" "$(kld_tunnel_in_use if_gif)"
printf 'ifconfig_gif1="inet 10.9.0.1 10.9.0.2"\n' >"$T/rc.conf"; eq "ifconfig_gif1" 1 "$(kld_tunnel_in_use if_gif | grep -c 'sets up a gif')"
eq "a plain server: tap, tuntap and bridge go, whatever else is set" "" "$(kld_tunnel_in_use if_tap; kld_tunnel_in_use if_tuntap; kld_tunnel_in_use if_bridge; kld_tunnel_in_use linux64)"
printf 'cloned_interfaces="bridge0 tap3"\n' >"$T/rc.conf"; eq "cloned bridge0 and tap3" "1 1 1" "$(kld_tunnel_in_use if_bridge | grep -c cloned) $(kld_tunnel_in_use if_tap | grep -c cloned) $(kld_tunnel_in_use if_tuntap | grep -c cloned)"
: >"$T/rc.conf"; REQUIRED_SERVICES=(sshd jail); eq "required jails keep their bridges, but not the Linux ABI" "1 0" "$(kld_tunnel_in_use if_bridge | grep -c 'jail is required') $(kld_tunnel_in_use linux64 | grep -c .)"
REQUIRED_SERVICES=(sshd)
eq "the module loop asks kld_tunnel_in_use" 1 "$(grep -c 'kld_tunnel_in_use "$m"' "$REPO/freebsd/100-persistence.sh")"
eq "a failed kldunload makes the fix fail" 1 "$(grep -c 'return \$unl' "$REPO/freebsd/100-persistence.sh")"
rm -rf "$T"
echo "kld-tunnel: $pass passed, $fail failed"; (( fail == 0 ))
