#!/usr/bin/env bash
# rabbitmq_stream (lib/common.sh) on a rabbitmq.conf (new key = value format).
# Run: bash tests/sh/test-rabbitmq.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^rabbitmq_stream() {/,/^}$/p; /^rabbitmq_erl_stream() {/p' "$REPO/lib/common.sh")"
eq "the old config form: guest back in loopback_users" '[{rabbit, [{loopback_users, [<<"guest">>]}, {tcp_listeners, [5672]}]}].' "$(printf '[{rabbit, [{loopback_users, []}, {tcp_listeners, [5672]}]}].\n' >"$T/c"; rabbitmq_erl_stream "$T/c")"
cat >"$T/rq.conf" <<'C'
# broker settings
listeners.tcp.default = 5672
loopback_users.guest = false
management.tcp.port = 15672
management.tcp.ip = 0.0.0.0
management.cors.allow_origins.1 = *
load_definitions = /etc/rabbitmq/extra-defs.json
log.connection.level = none
log.file.level = info
C
out=$(rabbitmq_stream "$T/rq.conf" no $'/etc/rabbitmq/extra-defs.json\n')
eq "guest only from this machine" 1 "$(grep -c '^loopback_users.guest = true$' <<<"$out")"
eq "management on loopback" 1 "$(grep -c '^management.tcp.ip = 127.0.0.1$' <<<"$out")"
eq "CORS origin commented out" 1 "$(grep -c '^# management.cors.allow_origins.1' <<<"$out")"
eq "unknown definitions file commented out" 1 "$(grep -c '^# load_definitions' <<<"$out")"
eq "connections logged" 1 "$(grep -c '^log.connection.level = info$' <<<"$out")"
eq "other lines kept" "listeners.tcp.default = 5672|management.tcp.port = 15672|log.file.level = info" "$(grep -E '^(listeners|management.tcp.port|log.file)' <<<"$out" | paste -sd'|')"
mkdir "$T/bin"; printf '#!/bin/bash\nfor a; do [[ $a == *$'"'\\n'"'* && $p == -v ]] && { echo "awk: newline in string" >&2; exit 2; }; p=$a; done\nexec %s "$@"\n' "$(command -v awk)" >"$T/bin/awk"; chmod 755 "$T/bin/awk"
eq "several definitions files, with an awk that takes no line end in -v" 1 "$(PATH=$T/bin:$PATH rabbitmq_stream "$T/rq.conf" no $'/srv/other.json\n/etc/rabbitmq/extra-defs.json\n' | grep -c '^# load_definitions')"
out=$(rabbitmq_stream "$T/rq.conf" yes "")
eq "RABBITMQ_MGMT_REMOTE=yes keeps every address" 1 "$(grep -c '^management.tcp.ip = 0.0.0.0$' <<<"$out")"
eq "a packaged definitions file is kept" 1 "$(grep -c '^load_definitions = ' <<<"$out")"
printf 'loopback_users = none\n' >"$T/b.conf"
eq "loopback_users = none commented out" "# loopback_users = none" "$(rabbitmq_stream "$T/b.conf" no "")"
printf 'loopback_users.guest = true\nmanagement.tcp.ip = 10.2.0.5\nlog.connection.level = warning\n' >"$T/ok.conf"
eq "safe values left as they are" "" "$(diff <(rabbitmq_stream "$T/ok.conf" no "") "$T/ok.conf")"
echo "rabbitmq: $pass passed, $fail failed"; (( fail == 0 ))
