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
# password files without an account
printf 'password_file /etc/mosquitto/none\npassword_file "%s/empty"\npassword_file %s/ok\n# password_file /x\n' "$T" "$T" >"$T/p.conf"; printf '# nobody yet\n\n' >"$T/empty"; printf 'alice:$7$101$abc\n' >"$T/ok"
eq "password files without an account" "$T/empty /etc/mosquitto/none" "$(mqtt_empty_pwfiles "$T/p.conf" | sort -r | paste -sd' ')"
if (( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] && [[ ! -d /etc/mosquitto ]]; then
  W=$T/repo; mkdir -p "$W/stub" "$W/state" /etc/mosquitto; cp -r "$REPO/." "$W/"; { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(mosquitto)\n'; } >"$W/config.conf"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"
  M=/etc/mosquitto/mosquitto.conf; run() { printf '%s\n' "$@" >$M; (cd "$W" && yes | PATH=$W/stub:$PATH CP_STATE_DIR=$W/state CP_TS=qa timeout 300 bash ./110-apps-desktop.sh --apply >"$W/out" 2>&1); grep '^allow_anonymous' $M | paste -sd' '; }
  eq "an empty password file: clients still get in, and it is said" "allow_anonymous true 1" "$(run 'listener 1883' 'allow_anonymous true' "password_file $T/empty") $(grep -c "there is no account in $T/empty" "$W/out" | sed 's/[2-9]/1/')"
  eq "with an account: no anonymous clients" "allow_anonymous false" "$(run 'listener 1883' 'allow_anonymous true' "password_file $T/ok")"
  eq "each listener by its own file" "allow_anonymous true allow_anonymous false" "$(run 'per_listener_settings true' 'listener 1883' 'allow_anonymous true' "password_file $T/empty" 'listener 1884' 'allow_anonymous true' "password_file $T/ok")"
  rm -rf /etc/mosquitto
fi
echo "$pass passed, $fail failed"; (( fail == 0 ))
