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
# The bind value written must start every Redis: 6.0 (Ubuntu 22.04, Mint 21) does not know the "-" prefix of 6.2+.
eq "bind value has no - prefix" "127.0.0.1" "$(redis_todo "$T/r.conf" 16 | awk -F'\t' '$1 == "bind" { print $2 }')"
printf 'bind 127.0.0.1 ::1\nprotected-mode yes\nrequirepass Q7wq2Lm9Zr4Kp8Xt\n' >"$T/ok2.conf"
eq "loopback with ::1 needs nothing" "" "$(redis_todo "$T/ok2.conf" 16)"
# ACL users: with an aclfile (or user lines) they decide the logins; the weak ones are named.
printf 'port 6379\naclfile %s\n' "$T/u.acl" >"$T/acl.conf"
printf 'user default on >Lantern-Tide-0042 ~* +@all\nuser shop on nopass ~cache:* +get\nuser office on ~* allcommands\nuser old off nopass ~* +@all\nuser desk on >x resetpass\n' >"$T/u.acl"
eq "aclfile in effect" "$T/u.acl yes" "$(redis_aclfile "$T/acl.conf") $(redis_acl_in_use "$T/acl.conf" && echo yes)"
eq "weak ACL users" "default: every command (allcommands or +@all)|shop: nopass (no password asked)|office: no password|office: every command (allcommands or +@all)|desk: no password" "$(redis_acl_weak "$T/acl.conf" | paste -sd'|')"
eq "no aclfile, no user lines: requirepass decides" "no" "$(redis_acl_in_use "$T/r.conf" && echo yes || echo no)"
printf 'requirepass Q7wq2Lm9Zr4Kp8Xt\nuser default on nopass ~* +@all\n' >"$T/def.conf"
eq "only a default nopass line (commented out by the step): requirepass decides" "no" "$(redis_acl_in_use "$T/def.conf" && echo yes || echo no)"
printf 'user office on >Copper-Gate-9137 ~* +get\n' >"$T/inc.conf"; printf 'include %s\n' "$T/inc.conf" >"$T/main.conf"
eq "user lines in an included file; the default user left out with no requirepass is named" "yes|default: not among the ACL users and requirepass is unset, so on with no password" "$(redis_acl_in_use "$T/main.conf" && echo yes)|$(redis_acl_weak "$T/main.conf")"
# redis_answers: PONG and a refused login mean it runs; a refused connection means it is down.
mkdir -p "$T/bin"; for a in PONG "NOAUTH Authentication required." "WRONGPASS invalid username-password pair" "-NOPERM this user has no permissions" "Could not connect to Redis at 127.0.0.1:6379: Connection refused"; do
  printf '#!/bin/sh\necho "%s"\n' "$a" >"$T/bin/redis-cli"; chmod 755 "$T/bin/redis-cli"
  r=$(PATH="$T/bin:$PATH" redis_answers 6379 "" && echo up || echo down); eq "redis_answers: $a" "$([[ $a == Could* ]] && echo down || echo up)" "$r"
done
# With a real redis-server: the written value starts it (skipped when none is installed).
if command -v redis-server >/dev/null && command -v redis-cli >/dev/null; then
  v=$(redis_todo "$T/r.conf" 16 | awk -F'\t' '$1 == "bind" { print $2 }')
  printf 'bind %s\nport 6391\ndaemonize yes\npidfile %s\ndir %s\nlogfile %s\n' "$v" "$T/r.pid" "$T" "$T/r.log" >"$T/real.conf"
  redis-server "$T/real.conf" >/dev/null 2>&1; sleep 1
  eq "real redis starts with the written bind" "PONG" "$(redis-cli -p 6391 ping 2>/dev/null)"
  redis-cli -p 6391 shutdown nosave >/dev/null 2>&1
fi
echo "$pass passed, $fail failed"; (( fail == 0 ))
