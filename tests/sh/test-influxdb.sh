#!/usr/bin/env bash
# influx_conf_stream (lib/common.sh), used by 50-services.sh and freebsd/110-apps-desktop.sh: InfluxDB 1.x asks clients
# to log in, has no profiler and no Flux, logs every request and checks subscription certificates. With influxd
# installed, "influxd config -config" must still read the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^ini_set_stream() {/,/^}/p;/^influx_conf_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat >"$T/influxd.conf" <<'CONF'
reporting-disabled = true
[meta]
  dir = "/var/db/influxdb/meta"
[http]
  enabled = true
  bind-address = ":8086"
  auth-enabled = false
  log-enabled = false
  access-log-path = "/var/log/influxdb/access.log"
  pprof-enabled = true
  flux-enabled = true
[[graphite]]
  enabled = false
[subscriber]
  enabled = true
  insecure-skip-verify = true
CONF
get() { awk -v s="$1" -v k="$2" '/^[ \t]*\[/ {c=$0; gsub(/^[ \t]*\[+|\]+[ \t]*$/,"",c)} c==s {kk=$0; sub(/[ \t]*=.*/,"",kk); gsub(/^[ \t]+/,"",kk); if (kk==k) {v=$0; sub(/^[^=]*=[ \t]*/,"",v); print v}}' "$3" | tail -1; }
influx_conf_stream "$T/influxd.conf" >"$T/o"
eq "clients log in" true "$(get http auth-enabled "$T/o")"
eq "no profiler" false "$(get http pprof-enabled "$T/o")"
eq "no Flux" false "$(get http flux-enabled "$T/o")"
eq "requests logged" true "$(get http log-enabled "$T/o")"
eq "subscriptions check certificates" false "$(get subscriber insecure-skip-verify "$T/o")"
eq "port and access log kept" ':8086" "/var/log/influxdb/access.log"' "$(get http bind-address "$T/o" | tr -d '"')\" $(get http access-log-path "$T/o")"
eq "the graphite table is untouched" "1 false" "$(grep -c '^\[\[graphite\]\]$' "$T/o") $(awk '/^\[\[graphite\]\]/{p=1;next} /^\[/{p=0} p && /enabled/ {sub(/.*= */,""); print}' "$T/o")"
eq "INFLUXDB_AUTH=no leaves auth alone" false "$(INFLUXDB_AUTH=no influx_conf_stream "$T/influxd.conf" >"$T/o2"; get http auth-enabled "$T/o2")"
influx_conf_stream "$T/o" >"$T/o3"; eq "a hardened file is unchanged" 1 "$(cmp -s "$T/o" "$T/o3" && echo 1)"
if command -v influxd >/dev/null; then
  eq "influxd reads the result" 0 "$(influxd config -config "$T/o" >/dev/null 2>&1; echo $?)"
fi
# The section with a stand-in "influx": authentication only goes on when there is an admin user.
if (( EUID == 0 )) && [[ ! -e /etc/influxdb ]]; then
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nAUDITD_INSTALL="no"\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR" "$W/stub" /etc/influxdb; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
  printf '#!/bin/sh\ncat %s/users\n' "$W" >"$W/stub/influx"; chmod +x "$W/stub/"*; export PATH="$W/stub:$PATH"
  go() { cat "$T/influxd.conf" >/etc/influxdb/influxdb.conf; printf "$1" >"$W/users"; (cd "$W" && CP_TS=$2 bash ./50-services.sh --apply >"$W/out" 2>&1 </dev/null); get http auth-enabled /etc/influxdb/influxdb.conf; }
  eq "no users: authentication stays off, the rest is fixed" "false false" "$(go 'user admin\n---- -----\n' i1) $(get http pprof-enabled /etc/influxdb/influxdb.conf)"
  eq "... and the end summary says so" 1 "$(grep -c 'no admin user' "$CP_STATE_DIR/cp-warn-i1.txt")"
  eq "a user without admin rights is not enough" false "$(go 'user admin\n---- -----\nana false\n' i2)"
  eq "no answer: left" false "$(go 'Failed to connect: connection refused\n' i3)"
  eq "an admin user: authentication on" true "$(go 'user admin\n---- -----\nana false\nroot true\n' i4)"
  rm -rf /etc/influxdb
fi
echo "influxdb: $pass passed, $fail failed"; (( fail == 0 ))
