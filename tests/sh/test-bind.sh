#!/usr/bin/env bash
# Offline: BIND helpers (bind_zone_blocks, bind_zone_public, bind_comment_range, bind_opts_user_fix).
# Run: bash tests/sh/test-bind.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat > "$T/named.conf.local" <<'C'
// local zones
zone "quay.lan" {
    type master;
    file "/etc/bind/db.quay.lan";
};
// zone "old.lan" { type master; file "/etc/bind/db.old"; };
zone "tollbooth-pay.example" { type master; file "/etc/bind/db.tollbooth"; };
zone "upstream.example" { type forward; forwarders { 10.1.1.1; }; };
C
eq "zone blocks" $'2\t5\tquay.lan\tmaster\t/etc/bind/db.quay.lan\n7\t7\ttollbooth-pay.example\tmaster\t/etc/bind/db.tollbooth\n8\t8\tupstream.example\tforward\t' "$(bind_zone_blocks "$T/named.conf.local")"
printf '$TTL 300\n@ IN SOA ns1 host ( 1 3600 600 86400 300 )\n@ IN NS ns1\nns1 IN A 10.20.0.2\nwww IN A 192.168.4.10\n' >"$T/db.lan"
printf '$TTL 300\n@ IN NS ns1.elsewhere.example.\n@ IN A 203.0.113.77\nwww IN A 203.0.113.77\n; old IN A 198.51.100.1\n' >"$T/db.out"
eq "local zone has no public address" "" "$(bind_zone_public "$T/db.lan")"
eq "outside zone's public address" "203.0.113.77" "$(bind_zone_public "$T/db.out")"
out=$(bind_comment_range "$T/named.conf.local" 2 5)
eq "range commented" "4" "$(grep -c '^// disabled by cp scripts: ' <<<"$out")"
eq "other zones untouched" "1" "$(grep -c '^zone "tollbooth-pay.example"' <<<"$out")"
eq "root to bind" 'OPTIONS="-u bind -4"' "$(bind_opts_user_fix 'OPTIONS="-u root -4"')"
eq "user added" 'OPTIONS="-u bind -4"' "$(bind_opts_user_fix 'OPTIONS="-4"')"
echo "$pass passed, $fail failed"; (( fail == 0 ))
