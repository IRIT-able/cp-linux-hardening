#!/usr/bin/env bash
# Offline: hosts_bad_lines. Run: bash tests/sh/test-hosts.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
printf '%s\n' '127.0.0.1	localhost' '127.0.1.1	shop' '::1     localhost ip6-localhost' 'ff02::1 ip6-allnodes' \
  '# 203.0.113.9 commented.example' '192.168.1.20	nas.lan' '203.0.113.50	trade.ridge.example' \
  '10.0.0.5	security.ubuntu.com' '0.0.0.0	ads.tracker.example' '198.51.100.7	myself' > "$T/hosts"
eq "bad line numbers" "7 8" "$(hosts_bad_lines "$T/hosts" "198.51.100.7" | cut -f1 | tr '\n' ' ' | sed 's/ $//')"
eq "reason public" "public address" "$(hosts_bad_lines "$T/hosts" "" | awk -F'\t' '$1==7{print $2}')"
eq "reason known" "well-known site" "$(hosts_bad_lines "$T/hosts" "" | awk -F'\t' '$1==8{print $2}')"
eq "own address only when not given" "7 8 10" "$(hosts_bad_lines "$T/hosts" "" | cut -f1 | tr '\n' ' ' | sed 's/ $//')"
echo "$pass passed, $fail failed"; (( fail == 0 ))
