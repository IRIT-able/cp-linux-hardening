#!/usr/bin/env bash
# memcached_args_fix / memcached_conf_stream (lib/common.sh): -u root goes to the service account, -vv is dropped, and the
# README's MEMCACHED_MAX_MEMORY, MEMCACHED_MAX_CONNS, MEMCACHED_MAX_ITEM, MEMCACHED_THREADS, MEMCACHED_REQS_PER_EVENT bring a
# higher value down (a lower one stays). With memcached installed, it must start with the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
listen_stays() { return 1; }   # no port in a config here (lib/common.sh has the real one)
eval "$(sed -n '/^_mc_bytes() {/,/^}$/p; /^_mc_cap() {/,/^}$/p; /^_mc_remote() {/,/^}$/p; /^memcached_args_fix() {/,/^}$/p; /^memcached_conf_stream() {/,/^}$/p' "$REPO/lib/common.sh")"
getent() { [[ $1 == passwd && $2 == memcache ]] && echo "memcache:x:110:110::/nonexistent:/usr/sbin/nologin"; }
eq "no README values: only -u root and -vv change" "-l 127.0.0.1 -m 4096 -c 50000 -u memcache" "$(memcached_args_fix "-l 127.0.0.1 -m 4096 -c 50000 -u root -vv" no)"
eq "a single -v stays" "-l 127.0.0.1 -v" "$(memcached_args_fix "-l 127.0.0.1 -v" no)"
export MEMCACHED_MAX_MEMORY=128 MEMCACHED_MAX_CONNS=512 MEMCACHED_MAX_ITEM=1m MEMCACHED_THREADS=2 MEMCACHED_REQS_PER_EVENT=10
eq "README limits bring higher values down" "-l 127.0.0.1 -m 128 -c 512 -I 1m -t 2 -R 10" "$(memcached_args_fix "-l 127.0.0.1 -m 4096 -c 50000 -I 256m -t 64 -R 900" no)"
eq "lower values stay" "-l 127.0.0.1 -m 32 -c 100 -I 512k -t 1 -R 5" "$(memcached_args_fix "-l 127.0.0.1 -m 32 -c 100 -I 512k -t 1 -R 5" no)"
eq "joined and long forms" "-l 127.0.0.1 -m128 --conn-limit=512 --max-item-size=1m --user=memcache" "$(memcached_args_fix "-l 127.0.0.1 -m9000 --conn-limit=99999 --max-item-size=64m --user=root" no)"
eq "missing limits are not added" "-l 127.0.0.1" "$(memcached_args_fix "-l 127.0.0.1" no)"
printf '# memcached settings\n-d\nlogfile /var/log/memcached.log\n-vv\n-m 4096\n-p 11211\n-u root\n-l 127.0.0.1\n-c 50000\n' >"$T/m.conf"
out=$(memcached_conf_stream "$T/m.conf" no)
eq "conf: -vv line commented with its reason" 1 "$(grep -c '^# -vv   # disabled by cp scripts: it logs every client command' <<<"$out")"
eq "conf: limits and user on their own lines" "-m 128|-u memcache|-c 512" "$(grep -E '^-(m|u|c) ' <<<"$out" | paste -sd'|')"
eq "conf: other lines kept" 5 "$(grep -cE '^(# memcached settings|-d|logfile /var/log/memcached.log|-p 11211|-l 127.0.0.1)$' <<<"$out")"
unset -f getent
if command -v memcached >/dev/null && id memcache >/dev/null 2>&1; then
  a=$(memcached_args_fix "-l 127.0.0.1 -p 11399 -m 4096 -c 50000 -I 64m -t 64 -R 900 -u root -vv" no)
  chown memcache "$T"   # memcached writes its pid file after it has dropped to that account
  memcached $a -d -P "$T/pid" 2>"$T/err"; sleep 1
  eq "memcached starts with the result" yes "$([[ -s $T/pid ]] && kill -0 "$(cat "$T/pid")" 2>/dev/null && echo yes)"
  [[ -s $T/pid ]] && kill "$(cat "$T/pid")" 2>/dev/null
else echo "SKIP real memcached (not installed)"; fi
echo "memcached-limits: $pass passed, $fail failed"; (( fail == 0 ))
