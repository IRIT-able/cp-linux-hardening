#!/usr/bin/env bash
# Offline: dnsmasq_stream and dnsmasq_progs from lib/common.sh. Run: bash tests/sh/test-dnsmasq.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for fn in dnsmasq_stream dnsmasq_progs; do
  eval "$(awk -v f="$fn" '$0 ~ "^" f "\\(\\)" {on=1} on {print} on && /^}/ {exit}' "$REPO/lib/common.sh")"
done
cat >"$T/d.conf" <<'C'
# office resolver
interface=eth0
user=root
log-facility=/tmp/.dns.log
enable-tftp
tftp-root=/
dhcp-script=/opt/hooks/after-lease
dhcp-script=/usr/share/dnsmasq/packaged-hook
address=/intranet.lan/10.20.0.5
address=/portal.example-shop.net/203.0.113.44
address=/ads.example.net/0.0.0.0
address=/update.debian.org/10.9.9.9
server=198.51.100.53
server=/corp.lan/10.20.0.1
C
out=$(dnsmasq_stream "$T/d.conf" "/opt/hooks/after-lease " "10.20.0.2")
g() { grep -cxF -- "$1" <<<"$out"; }
eq "user root -> dnsmasq" 1 "$(g 'user=dnsmasq')"
eq "log outside /var/log" 1 "$(g 'log-facility=/var/log/dnsmasq.log')"
eq "unknown script off" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package as root): dhcp-script=/opt/hooks/after-lease$' <<<"$out")"
eq "packaged script kept" 1 "$(g 'dhcp-script=/usr/share/dnsmasq/packaged-hook')"
eq "private answer kept" 1 "$(g 'address=/intranet.lan/10.20.0.5')"
eq "public answer off" 1 "$(grep -c '^# disabled.*address=/portal.example-shop.net/203.0.113.44$' <<<"$out")"
eq "0.0.0.0 block kept" 1 "$(g 'address=/ads.example.net/0.0.0.0')"
eq "well-known site off" 1 "$(grep -c '^# disabled.*address=/update.debian.org/' <<<"$out")"
eq "tftp-root / left without option" 1 "$(g 'tftp-root=/')"
eq "server left without option" 1 "$(g 'server=198.51.100.53')"
eq "other lines kept" 1 "$(g 'interface=eth0')"
DNSMASQ_TFTP_ROOT=/srv/boot; DNSMASQ_SERVERS=(10.20.0.1 10.20.0.9)
out=$(dnsmasq_stream "$T/d.conf" "" "")
eq "tftp-root from option" 1 "$(g 'tftp-root=/srv/boot')"
eq "servers from option" "server=10.20.0.1|server=10.20.0.9|server=/corp.lan/10.20.0.1" "$(grep '^server=' <<<"$out" | paste -sd'|' -)"
eq "progs listed" "/opt/hooks/after-lease|/usr/share/dnsmasq/packaged-hook" "$(dnsmasq_progs "$T/d.conf" | paste -sd'|' -)"
eq "clean file unchanged" "" "$(printf 'user=dnsmasq\nport=53\n' >"$T/ok.conf"; DNSMASQ_TFTP_ROOT= DNSMASQ_SERVERS=(); diff <(dnsmasq_stream "$T/ok.conf" "" "") "$T/ok.conf")"
DNSMASQ_TFTP_ROOT="" DNSMASQ_SERVERS=()
printf '%s\n' 'user="root"' 'group=root' 'log-facility="/tmp/.dns.log" # quiet' 'conf-script=/opt/hooks/more -x' 'conf-script=/usr/share/dnsmasq/packaged' >"$T/q.conf"
eq "a conf-script is a program too" "/opt/hooks/more|/usr/share/dnsmasq/packaged" "$(dnsmasq_progs "$T/q.conf" | paste -sd'|' -)"
eq "quotes, root's group, settings from an unknown program" "user=dnsmasq|log-facility=/var/log/dnsmasq.log|conf-script=/usr/share/dnsmasq/packaged" "$(dnsmasq_stream "$T/q.conf" "/opt/hooks/more " "" | grep -v '^#' | paste -sd'|' -)"
printf 'user=0\n' >"$T/q.conf"; eq "a number for root, another account" "user=dnsmasq user=nobody" "$(dnsmasq_stream "$T/q.conf" "" "") $(dnsmasq_stream "$T/q.conf" "" "" nobody)"
echo "dnsmasq: $pass passed, $fail failed"; (( fail == 0 ))
