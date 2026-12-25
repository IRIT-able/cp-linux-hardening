#!/usr/bin/env bash
# Offline: squid helpers (squid_open_lines, squid_helper_programs, squid_fix_stream).
# Run: bash tests/sh/test-squid.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat > "$T/squid.conf" <<'C'
acl localnet src 10.0.0.0/8
acl SSL_ports port 443
http_access deny !Safe_ports
http_access allow localhost
http_access allow all
# http_access allow all
url_rewrite_program /opt/tidegate/rewrite --fast
external_acl_type who ttl=60 %LOGIN /usr/lib/squid/ext_unix_group_acl
http_port 3128
C
eq "open line" "5" "$(squid_open_lines "$T/squid.conf" | cut -d: -f1)"
eq "helpers" $'7\t/opt/tidegate/rewrite\n8\t/usr/lib/squid/ext_unix_group_acl' "$(squid_helper_programs "$T/squid.conf")"
out=$(squid_fix_stream "$T/squid.conf" "5 7")
eq "allow all becomes allow localnet" "1" "$(grep -c '^http_access allow localnet' <<<"$out")"
eq "allow all commented" "1" "$(grep -c '^# disabled by cp scripts: http_access allow all' <<<"$out")"
eq "rewrite commented" "1" "$(grep -c '^# disabled by cp scripts: url_rewrite_program' <<<"$out")"
eq "packaged helper kept" "1" "$(grep -c '^external_acl_type' <<<"$out")"
eq "port kept" "http_port 3128" "$(grep '^http_port' <<<"$out")"
eq "localnet before the rest" "5" "$(grep -n '^http_access allow localnet' <<<"$out" | cut -d: -f1)"
{ sed 1d "$T/squid.conf"; echo 'acl localnet src 10.0.0.0/8'; echo 'acl localnet src 192.168.0.0/16'; } >"$T/late.conf"
out=$(squid_fix_stream "$T/late.conf" "4")
eq "the acl moves above the line that uses it" "4 5 6" "$(grep -nE '^(acl localnet|http_access allow localnet)' <<<"$out" | cut -d: -f1 | paste -sd' ')"
grep -v '^acl localnet' "$T/squid.conf" > "$T/s2.conf"
eq "no localnet acl: only commented" "0" "$(squid_fix_stream "$T/s2.conf" "4" | grep -c 'allow localnet')"
echo "$pass passed, $fail failed"; (( fail == 0 ))
