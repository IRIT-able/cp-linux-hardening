#!/usr/bin/env bash
# Offline: Redis helpers (redis_conf_get, redis_conf_set_stream, redis_todo, and the include lines, ACL users and the check
# after the restart: redis_conf_lines, redis_includes_out, redis_set_eff, redis_plan, redis_live_check).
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
# Include lines: Redis reads an included file at the place of the line, and a later line wins.
I=$T/inc; mkdir -p "$I/d"; MODE=audit
printf 'bind 127.0.0.1\nprotected-mode yes\nrequirepass Q7wq2Lm9Zr4Kp8Xt\nenable-debug-command no\ninclude %s/end.conf\n' "$I" >"$I/main.conf"
printf 'protected-mode no\nenable-debug-command yes\nmaxmemory 64mb\n' >"$I/end.conf"
eq "include at the end: its values win" "no yes" "$(redis_eff_get "$I/main.conf" protected-mode) $(redis_eff_get "$I/main.conf" enable-debug-command)"
eq "include at the end: the todo sees what Redis runs with" "protected-mode enable-debug-command " "$(redis_todo "$I/main.conf" 16 | cut -f1 | tr '\n' ' ')"
redis_includes_out "$I/main.conf" >/dev/null
eq "include at the end: planned out, its winning lines named" "1|include	$I/main.conf:5|yes" "${#REDIS_INC[@]}|$(cut -f1,2 <<<"${REDIS_INC[0]:-}")|$([[ ${REDIS_INC[0]:-} == *'protected-mode no; enable-debug-command yes'* ]] && echo yes)"
eq "include at the end: judged without it, nothing else to do" "" "$(redis_todo "$I/main.conf" 16)"
REDIS_SKIP=(); cp "$I/main.conf" "$I/main.bak"; redis_change_conf "$I/main.conf" "${REDIS_INC[0]}"
eq "include at the end: commented out, the rest as it was" "# disabled by cp scripts: include $I/end.conf|4|yes" "$(sed -n 5p "$I/main.conf")|$(cmp -s <(head -4 "$I/main.conf") <(head -4 "$I/main.bak") && echo 4)|$(redis_eff_get "$I/main.conf" protected-mode)"
# kept: the value goes into the file Redis reads last for that key, or after the last include
cp "$I/main.bak" "$I/main.conf"; redis_set_eff "$I/main.conf" protected-mode yes; redis_set_eff "$I/main.conf" enable-module-command no
eq "kept include: the safe value in the file read last, a new key after the last include" "protected-mode yes|enable-module-command no|yes" "$(sed -n 1p "$I/end.conf")|$(tail -1 "$I/main.conf")|$(redis_eff_get "$I/main.conf" protected-mode)"
eq "kept include: the README keeps the file, so it is not planned out" "0" "$(README_FILE=("$I/README.txt"); printf 'The office settings in %s/end.conf stay.\n' "$I" >"$I/README.txt"; redis_includes_out "$I/main.conf" >/dev/null 2>&1; echo "${#REDIS_INC[@]}")"
# an include in the middle that a later line of the main file overrides: left
printf 'protected-mode no\nenable-debug-command yes\nmaxmemory 64mb\n' >"$I/mid.conf"
printf 'bind 127.0.0.1\ninclude %s/mid.conf\nprotected-mode yes\nenable-debug-command no\nrequirepass Q7wq2Lm9Zr4Kp8Xt\n' "$I" >"$I/m2.conf"
redis_includes_out "$I/m2.conf" >/dev/null
eq "include in the middle, overridden: left, nothing to do" "0|yes||" "${#REDIS_INC[@]}|$(redis_eff_get "$I/m2.conf" protected-mode)|$(redis_todo "$I/m2.conf" 16)|${REDIS_SKIP[*]}"
# a pattern: its files in sorted order
printf 'bind 127.0.0.1\n' >"$I/d/10-net.conf"; printf 'bind 0.0.0.0\n' >"$I/d/20-net.conf"
printf 'bind 127.0.0.1\nprotected-mode yes\nrequirepass Q7wq2Lm9Zr4Kp8Xt\ninclude "%s/d/*.conf"\n' "$I" >"$I/m3.conf"
eq "pattern include: the files read in order, the last bind wins" "$I/d/10-net.conf $I/d/20-net.conf|0.0.0.0" "$(redis_conf_files "$I/m3.conf" | tail -n +2 | paste -sd' ')|$(redis_eff_get "$I/m3.conf" bind)"
redis_includes_out "$I/m3.conf" >/dev/null
eq "pattern include: planned out" "$I/m3.conf:4" "$(cut -f2 <<<"${REDIS_INC[0]:-}")"
# a loop ends (Redis could not start with it) and the include that leads into it is planned out
printf 'include %s/loop.conf\nprotected-mode yes\n' "$I" >"$I/m4.conf"; printf 'include %s/m4.conf\ninclude %s/loop.conf\nmaxmemory 1mb\n' "$I" "$I" >"$I/loop.conf"
eq "include loop: read once, the loops named" "2" "$(timeout 20 bash -c '. "$1/lib/common.sh"; set +eu; redis_conf_lines "$2" | grep -c "	loop	"' _ "$REPO" "$I/m4.conf")"
r=$(timeout 60 bash -c '. "$1/lib/common.sh"; set +eu; MODE=audit; redis_includes_out "$2" >/dev/null 2>&1; printf "%s\n" "${REDIS_INC[@]}" | cut -f2' _ "$REPO" "$I/m4.conf")
eq "include loop: the include into it planned out, no hang" "$I/m4.conf:1" "$r"
# a relative include is taken from the folder Redis is in: where it starts, then each dir line
printf 'dir %s\ninclude rel.conf\n' "$I" >"$I/m5.conf"; printf 'protected-mode no\n' >"$I/rel.conf"
eq "relative include after dir" "no" "$(REDIS_CWD=/ redis_eff_get "$I/m5.conf" protected-mode)"
# ACL users: one the README's list leaves out is switched off; one it names, and every one with an empty list, only named
printf 'aclfile %s/u2.acl\n' "$I" >"$I/m6.conf"
printf 'user default on >Lantern-Tide-0042 ~* +@all\nuser guest on nopass ~* +@all\nuser shop on nopass ~cache:* +get\n' >"$I/u2.acl"
REDIS_ACL_USERS=(shop); redis_plan "$I/m6.conf" >/dev/null
eq "unknown ACL user, list given: switched off, the named one and default are not" "acloff	guest" "$(printf '%s\n' "${RTODO[@]}" | grep '^acl' | cut -f1,2 | paste -sd'|')"
redis_change_conf "$I/m6.conf" $'acloff\tguest\tx'
eq "unknown ACL user: its line switched off, the others as they were" "user guest off nopass ~* +@all|user shop on nopass ~cache:* +get|" "$(sed -n 2,3p "$I/u2.acl" | paste -sd'|')|$(redis_acl_weak "$I/m6.conf" | grep guest)"
printf 'user default on >Lantern-Tide-0042 ~* +@all\nuser guest on nopass ~* +@all\n' >"$I/u2.acl"
REDIS_ACL_USERS=(); redis_plan "$I/m6.conf" >/dev/null
eq "unknown ACL user, empty list: only named" "" "$(printf '%s\n' "${RTODO[@]}" | grep '^acloff')"
# after the restart: the running Redis is asked (CONFIG GET); when it refuses, the files it reads
printf '#!/bin/sh\ncase "$*" in *"config get protected-mode") printf "protected-mode\\nno\\n" ;; *"config get"*) echo "NOPERM this user has no permissions" ;; *) echo PONG ;; esac\n' >"$T/bin/redis-cli"; chmod 755 "$T/bin/redis-cli"
eq "live check: the running Redis, else the files" "protected-mode no yes the running Redis (CONFIG GET)|enable-debug-command no no the files Redis reads|enable-module-command no no the files Redis reads" "$(PATH="$T/bin:$PATH" redis_live_check "$I/m2.conf" | tr '\t' ' ' | paste -sd'|')"
eq "live check: an undone change is not asked" "enable-debug-command enable-module-command" "$(PATH="$T/bin:$PATH" redis_live_check "$I/m2.conf" protected-mode | cut -f1 | paste -sd' ')"
# With a real redis-server: the written value starts it (skipped when none is installed).
if command -v redis-server >/dev/null && command -v redis-cli >/dev/null; then
  v=$(redis_todo "$T/r.conf" 16 | awk -F'\t' '$1 == "bind" { print $2 }')
  printf 'bind %s\nport 6391\ndaemonize yes\npidfile %s\ndir %s\nlogfile %s\n' "$v" "$T/r.pid" "$T" "$T/r.log" >"$T/real.conf"
  redis-server "$T/real.conf" >/dev/null 2>&1; sleep 1
  eq "real redis starts with the written bind" "PONG" "$(redis-cli -p 6391 ping 2>/dev/null)"
  redis-cli -p 6391 shutdown nosave >/dev/null 2>&1
fi
echo "$pass passed, $fail failed"; (( fail == 0 ))
