#!/usr/bin/env bash
# 90-sysctl.sh: a sysctl file from no package with an early name (or in /usr/lib/sysctl.d) that sets a key to a
# weaker value gets that line commented out and the right value after it; kernel.sysrq follows SYSCTL_SYSRQ. Runs as root in a container
# (tests/run-tests.sh): it writes sysctl files. Values in the running kernel may not change in a container.
if (( EUID != 0 )); then echo "sysctl-files: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /usr/lib/sysctl.d /etc/sysctl.d
printf 'net.ipv4.conf.all.secure_redirects = 1\n# note\n' >/usr/lib/sysctl.d/41-qa-early.conf
printf 'net.ipv4.tcp_syncookies = 0\n' >/etc/sysctl.d/30-qa.conf
printf 'vm.mmap_min_addr = 4096\nvm.mmap_rnd_bits = 18\nvm.mmap_rnd_compat_bits = 8\nnet.ipv4.icmp_ratelimit = 0\nnet.ipv6.conf.all.use_tempaddr = 0\n' >>/etc/sysctl.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'SYSCTL_TCP_TIMESTAMPS="0"\n' >>"$W/config.conf"
# A rootless container cannot read the mmap randomisation keys: a stub answers for them with the x86_64 values a
# real kernel gives root; every other call goes to the real sysctl.
mkdir -p "$W/stub"; RS=$(command -v sysctl)
printf '#!/bin/sh\nif [ "$1" = -n ]; then case "$2" in vm.mmap_rnd_bits) echo 32; exit 0;; vm.mmap_rnd_compat_bits) echo 16; exit 0;; esac; fi\nexec %s "$@"\n' "$RS" >"$W/stub/sysctl"
chmod +x "$W/stub/sysctl"; export PATH="$W/stub:$PATH"
(cd "$W" && bash ./90-sysctl.sh --apply >"$W/out" 2>&1)
eq "early /usr/lib file line commented" 1 "$(grep -c '^# disabled by cp scripts: net.ipv4.conf.all.secure_redirects = 1' /usr/lib/sysctl.d/41-qa-early.conf)"
eq "early /etc file line commented" 1 "$(grep -c '^# disabled by cp scripts: net.ipv4.tcp_syncookies = 0' /etc/sysctl.d/30-qa.conf)"
eq "early /etc file now holds the right value" 1 "$(grep -c '^net.ipv4.tcp_syncookies = 1$' /etc/sysctl.d/30-qa.conf)"
eq "early /usr/lib file now holds the right value" 1 "$(grep -c '^net.ipv4.conf.all.secure_redirects = 0$' /usr/lib/sysctl.d/41-qa-early.conf)"
eq "other lines kept" 1 "$(grep -c '^# note' /usr/lib/sysctl.d/41-qa-early.conf)"
eq "mmap_min_addr written to sysctl.conf" 1 "$(grep -Ec '^[[:space:]]*vm\.mmap_min_addr[[:space:]]*=[[:space:]]*65536' /etc/sysctl.conf)"
for k in route_localnet proxy_arp accept_local; do
  eq "$k written to sysctl.conf" 1 "$(grep -Ec "^[[:space:]]*net\.ipv4\.conf\.all\.${k}[[:space:]]*=[[:space:]]*0" /etc/sysctl.conf)"
done
if [[ $(uname -m) == x86_64 ]]; then
  eq "a lowered mmap_rnd_bits goes to the maximum" 1 "$(grep -Ec '^[[:space:]]*vm\.mmap_rnd_bits[[:space:]]*=[[:space:]]*32' /etc/sysctl.conf)"
  eq "the lowered line is gone" 0 "$(grep -Ec '^[[:space:]]*vm\.mmap_rnd_bits[[:space:]]*=[[:space:]]*18' /etc/sysctl.conf)"
  eq "a lowered mmap_rnd_compat_bits goes to 16" 1 "$(grep -Ec '^[[:space:]]*vm\.mmap_rnd_compat_bits[[:space:]]*=[[:space:]]*16' /etc/sysctl.conf)"
fi
eq "a lowered icmp_ratelimit goes back to 1000" 1 "$(grep -Ec '^[[:space:]]*net\.ipv4\.icmp_ratelimit[[:space:]]*=[[:space:]]*1000' /etc/sysctl.conf)"
if sysctl -n net.ipv6.conf.all.use_tempaddr >/dev/null 2>&1; then
  eq "IPv6 privacy addresses" 1 "$(grep -Ec '^[[:space:]]*net\.ipv6\.conf\.all\.use_tempaddr[[:space:]]*=[[:space:]]*2' /etc/sysctl.conf)"
fi
eq "SYSCTL_TCP_TIMESTAMPS=0 written" 1 "$(grep -Ec '^[[:space:]]*net\.ipv4\.tcp_timestamps[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
eq "sysrq written to sysctl.conf" 1 "$(grep -Ec '^[[:space:]]*kernel\.sysrq[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
sed -i 's/^SYSCTL_SYSRQ=.*/SYSCTL_SYSRQ=""/' "$W/config.conf"; sed -i '/kernel\.sysrq/d' /etc/sysctl.conf
(cd "$W" && bash ./90-sysctl.sh --apply >"$W/out2" 2>&1)
eq "SYSCTL_SYSRQ empty leaves it" 0 "$(grep -Ec '^[[:space:]]*kernel\.sysrq' /etc/sysctl.conf)"
printf 'kernel.sysrq = 1\n' >/etc/sysctl.d/60-qa-sysrq.conf
(cd "$W" && bash ./90-sysctl.sh --apply >"$W/out3" 2>&1)
eq "SYSCTL_SYSRQ empty, a planted 1 (every function): back to 176" yes "$( (( $(cat /etc/sysctl.conf /etc/sysctl.d/60-qa-sysrq.conf | grep -Ec '^[[:space:]]*kernel\.sysrq[[:space:]]*=[[:space:]]*176') >= 1 )) && echo yes)"
eq "... and the planted 1 is gone" 0 "$(grep -Ech '^[[:space:]]*kernel\.sysrq[[:space:]]*=[[:space:]]*1[[:space:]]*$' /etc/sysctl.conf /etc/sysctl.d/60-qa-sysrq.conf | awk "{s+=\$1} END {print s+0}")"
for k in arp_ignore=1 arp_announce=2 drop_gratuitous_arp=1 bootp_relay=0; do
  eq "${k%=*} written for all and default" 2 "$(grep -Ec "^[[:space:]]*net\.ipv4\.conf\.(all|default)\.${k%=*}[[:space:]]*=[[:space:]]*${k#*=}" /etc/sysctl.conf)"
done
eq "IPv4 forwarding 0 for all and default" 2 "$(grep -Ec '^[[:space:]]*net\.ipv4\.conf\.(all|default)\.forwarding[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
if sysctl -n net.ipv6.conf.default.forwarding >/dev/null 2>&1; then
  eq "IPv6 forwarding 0 on new interfaces" 1 "$(grep -Ec '^[[:space:]]*net\.ipv6\.conf\.default\.forwarding[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
fi
if sysctl -n net.ipv6.conf.all.accept_ra >/dev/null 2>&1; then
  eq "accept_ra_pinfo 0 for all and default" 2 "$(grep -Ec '^[[:space:]]*net\.ipv6\.conf\.(all|default)\.accept_ra_pinfo[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
  eq "accept_ra_defrtr 0 for all and default" 2 "$(grep -Ec '^[[:space:]]*net\.ipv6\.conf\.(all|default)\.accept_ra_defrtr[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
  eq "accept_ra 0 for all and default" 2 "$(grep -Ec '^[[:space:]]*net\.ipv6\.conf\.(all|default)\.accept_ra[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
fi
rm -f /etc/sysctl.d/60-qa-sysrq.conf
rm -f /usr/lib/sysctl.d/41-qa-early.conf /etc/sysctl.d/30-qa.conf; rm -rf "$W"
echo "sysctl-files: $pass passed, $fail failed"; (( fail == 0 ))
