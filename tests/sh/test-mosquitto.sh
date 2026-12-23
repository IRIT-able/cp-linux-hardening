#!/usr/bin/env bash
# Offline: Mosquitto helpers (mqtt_bridges, mqtt_outside, mqtt_set_stream).
# Run: bash tests/sh/test-mosquitto.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat > "$T/m.conf" <<'C'
listener 1883
allow_anonymous true
password_file /etc/mosquitto/quay.passwd
# connection old-bridge
connection harbour-sync
address 172.16.9.40:1883
topic # out 0
connection offsite
address 203.0.113.90:1883
topic tides/# out 1
C
eq "bridges" $'5\t7\tharbour-sync\t172.16.9.40:1883\n8\t10\toffsite\t203.0.113.90:1883' "$(mqtt_bridges "$T/m.conf")"
mqtt_outside 172.16.9.40:1883 && r=yes || r=no; eq "private bridge" no "$r"
mqtt_outside 203.0.113.90:1883 && r=yes || r=no; eq "outside bridge" yes "$r"
mqtt_outside mqtt.offsite.example && r=yes || r=no; eq "named outside host" yes "$r"
out=$(mqtt_set_stream "$T/m.conf" allow_anonymous false)
eq "set in place" "allow_anonymous false" "$(sed -n 2p <<<"$out")"
eq "no duplicate" "1" "$(grep -c '^allow_anonymous' <<<"$out")"
eq "appended when missing" "allow_zero_length_clientid false" "$(mqtt_set_stream "$T/m.conf" allow_zero_length_clientid false | tail -1)"
echo "$pass passed, $fail failed"; (( fail == 0 ))
