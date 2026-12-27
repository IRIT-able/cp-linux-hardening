#!/usr/bin/env bash
# freebsd/40-firewall.sh with FW_ONLY="yes" on a stand-in FreeBSD (freebsd/tests/standin.bash): only the ports of FW_ALLOW are
# let in; a port a required service would add besides those is not, and it is named. Without the switch the service keeps its
# ports; with an empty FW_ALLOW the switch is ignored. Loopback stays skipped. pf itself is not there.
if (( EUID != 0 )); then echo "freebsd-fw-only: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-fw-only: only in a container"; exit 0; fi
[[ -x /usr/sbin/sshd ]] || { echo "SKIP freebsd-fw-only: no sshd"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; mkdir -p /run/sshd /usr/local/etc/ssh; ssh-keygen -A >/dev/null; F=/etc/pf.conf
bsd_accounts "anna:$(bsd_hash plain-17):1001:1001::0:0:Anna:/home/anna:/bin/sh"; for s in sshd openssh pf pflog ipfw; do printf '#!/bin/sh\n' >/etc/rc.d/$s; done
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/nginx
said() { grep -c -- "$1" "$W/out"; }; tcp() { sed -n 's/^tcp_in = "{ \(.*\) }"/\1/p' $F; }
base() { printf 'sshd_enable="YES"\nnginx_enable="YES"\n' >/etc/rc.conf; echo 'Port 22' >/etc/ssh/sshd_config; rm -f $F; : >"$W/sockets"
  printf 'root nginx 100 3 tcp4 *:80 *:*\nroot nginx 100 4 tcp4 *:443 *:*\n' >>"$W/sockets"; echo 100 >"$W/svc/nginx"
  bsd_config 'AUTHORIZED_ADMINS=(anna)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd nginx)' "$@"; }
base 'FW_ALLOW=("22/tcp" "443/tcp")'; bsd_run 40-firewall apply; eq "without the switch the service's ports are let in" "22, 80, 443" "$(tcp)"
base 'FW_ALLOW=("22/tcp" "443/tcp")' 'FW_ONLY="yes"'; bsd_run 40-firewall apply
eq "only: just the listed ports" "22, 443" "$(tcp)"
eq "only: the service's other port is named" 1 "$(said 'FW_ONLY: ports of required services that FW_ALLOW does not list stay closed: 80/tcp')"
eq "only: loopback stays skipped" 1 "$(grep -c '^set skip on lo0' $F)"
bsd_run 40-firewall apply; eq "only: a second run changes nothing" "" "$(grep '\[CHANGED\] \(write\|edit\)' "$W/out")"
base 'FW_ONLY="yes"'; bsd_run 40-firewall apply; eq "an empty FW_ALLOW: ignored" "22, 80, 443 1" "$(tcp) $(said 'FW_ONLY="yes" but FW_ALLOW is empty')"
rm -rf "$W"; echo "freebsd-fw-only: $pass passed, $fail failed"; (( fail == 0 ))
