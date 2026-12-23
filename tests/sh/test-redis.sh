#!/usr/bin/env bash
# Offline: Redis helpers (redis_conf_get, redis_conf_set_stream, redis_todo).
# Run: bash tests/sh/test-redis.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat > "$T/r.conf" <<'C'
# bind 127.0.0.1 -::1
bind 0.0.0.0
protected-mode no
port 6379
requirepass "tide42"
enable-debug-command yes
# enable-module-command no
C
eq "get bind" "0.0.0.0" "$(redis_conf_get "$T/r.conf" bind)"
eq "get quoted password" "tide42" "$(redis_conf_get "$T/r.conf" requirepass)"
todo=$(redis_todo "$T/r.conf" 16 | cut -f1 | tr '\n' ' ')
eq "todo list" "bind protected-mode requirepass enable-debug-command " "$todo"
out=$(redis_conf_set_stream "$T/r.conf" bind "127.0.0.1 -::1")
eq "bind replaced in place" "bind 127.0.0.1 -::1" "$(sed -n 2p <<<"$out")"
eq "comment kept" "# bind 127.0.0.1 -::1" "$(sed -n 1p <<<"$out")"
eq "appended when missing" "enable-module-command no" "$(redis_conf_set_stream "$T/r.conf" enable-module-command no | tail -1)"
printf 'bind 127.0.0.1 -::1\nprotected-mode yes\nrequirepass Q7wq2Lm9Zr4Kp8Xt\n' >"$T/ok.conf"
eq "hardened file needs nothing" "" "$(redis_todo "$T/ok.conf" 16)"
echo "$pass passed, $fail failed"; (( fail == 0 ))
