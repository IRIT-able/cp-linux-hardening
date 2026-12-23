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
printf 'vm.mmap_min_addr = 4096\n' >>/etc/sysctl.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
(cd "$W" && bash ./90-sysctl.sh --apply >"$W/out" 2>&1)
eq "early /usr/lib file line commented" 1 "$(grep -c '^# disabled by cp scripts: net.ipv4.conf.all.secure_redirects = 1' /usr/lib/sysctl.d/41-qa-early.conf)"
eq "early /etc file line commented" 1 "$(grep -c '^# disabled by cp scripts: net.ipv4.tcp_syncookies = 0' /etc/sysctl.d/30-qa.conf)"
eq "early /etc file now holds the right value" 1 "$(grep -c '^net.ipv4.tcp_syncookies = 1$' /etc/sysctl.d/30-qa.conf)"
eq "early /usr/lib file now holds the right value" 1 "$(grep -c '^net.ipv4.conf.all.secure_redirects = 0$' /usr/lib/sysctl.d/41-qa-early.conf)"
eq "other lines kept" 1 "$(grep -c '^# note' /usr/lib/sysctl.d/41-qa-early.conf)"
eq "mmap_min_addr written to sysctl.conf" 1 "$(grep -Ec '^[[:space:]]*vm\.mmap_min_addr[[:space:]]*=[[:space:]]*65536' /etc/sysctl.conf)"
for k in route_localnet proxy_arp accept_local; do
  eq "$k written to sysctl.conf" 1 "$(grep -Ec "^[[:space:]]*net\.ipv4\.conf\.all\.$k[[:space:]]*=[[:space:]]*0" /etc/sysctl.conf)"
done
eq "sysrq written to sysctl.conf" 1 "$(grep -Ec '^[[:space:]]*kernel\.sysrq[[:space:]]*=[[:space:]]*0' /etc/sysctl.conf)"
sed -i 's/^SYSCTL_SYSRQ=.*/SYSCTL_SYSRQ=""/' "$W/config.conf"; sed -i '/kernel\.sysrq/d' /etc/sysctl.conf
(cd "$W" && bash ./90-sysctl.sh --apply >"$W/out2" 2>&1)
eq "SYSCTL_SYSRQ empty leaves it" 0 "$(grep -Ec '^[[:space:]]*kernel\.sysrq' /etc/sysctl.conf)"
rm -f /usr/lib/sysctl.d/41-qa-early.conf /etc/sysctl.d/30-qa.conf; rm -rf "$W"
echo "sysctl-files: $pass passed, $fail failed"; (( fail == 0 ))
