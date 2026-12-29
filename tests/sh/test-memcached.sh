#!/usr/bin/env bash
# memcached_args_fix and memcached_conf_stream (lib/common.sh); with memcached installed, it must start with the result.
# Run: bash tests/sh/test-memcached.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
listen_stays() { return 1; }   # no port in a config here (lib/common.sh has the real one)
eval "$(sed -n '/^_mc_bytes() {/,/^}$/p; /^_mc_cap() {/,/^}$/p; /^_mc_remote() {/,/^}$/p; /^memcached_args_fix() {/,/^}$/p; /^memcached_conf_stream() {/,/^}$/p' "$REPO/lib/common.sh")"
eq "every address, UDP and shutdown fixed" "-l 127.0.0.1 -U 0 -m 64" "$(memcached_args_fix '-l 0.0.0.0 -U 11211 -A -m 64' no)"
eq "no -l: loopback added" "-l 127.0.0.1 -m 64 -U 0" "$(memcached_args_fix '-m 64 -U 0' no)"
eq "--listen= and --enable-shutdown" "-l 127.0.0.1 -c 512" "$(memcached_args_fix '--listen=0.0.0.0 --enable-shutdown -c 512' no)"
eq "a named LAN address is kept" "-l 10.4.0.9 -U 0" "$(memcached_args_fix '-l 10.4.0.9 -U 0' no)"
eq "MEMCACHED_REMOTE=yes keeps every address, still no UDP or -A" "-l 0.0.0.0 -U 0" "$(memcached_args_fix '-l 0.0.0.0 -U 11211 -A' yes)"
eq "empty flags get loopback" "-l 127.0.0.1" "$(memcached_args_fix '' no)"
printf '# memcached default config\n-d\nlogfile /var/log/memcached.log\n-m 64\n-p 11211\n-u memcache\n-l 0.0.0.0\n-U 11211\n-A\n' >"$T/mc.conf"
out=$(memcached_conf_stream "$T/mc.conf" no)
eq "conf: -l loopback" 1 "$(grep -c '^-l 127.0.0.1$' <<<"$out")"
eq "conf: -U 0" 1 "$(grep -c '^-U 0$' <<<"$out")"
eq "conf: -A commented out" 1 "$(grep -c '^# -A' <<<"$out")"
eq "conf: comments and other options kept" 5 "$(grep -cE '^(# memcached default|-d|logfile|-m 64|-u memcache)' <<<"$out")"
printf '# x\n-m 64\n-l 127.0.0.1\n' >"$T/ok.conf"
eq "a hardened file is left as it is" "" "$(diff <(memcached_conf_stream "$T/ok.conf" no) "$T/ok.conf")"
printf -- '-m 64\n-l 127.0.0.1' >"$T/nonl.conf"   # no newline after the last line
eq "a last line without a newline is kept (-l 127.0.0.1)" 1 "$(memcached_conf_stream "$T/nonl.conf" no | grep -cx -- '-l 127.0.0.1')"
printf -- '-m 64\n-l 0.0.0.0' >"$T/nonl2.conf"
eq "a last line without a newline is still fixed (-l 0.0.0.0)" 1 "$(memcached_conf_stream "$T/nonl2.conf" no | grep -cx -- '-l 127.0.0.1')"
eq "an address with a port" "-l 127.0.0.1:11211 -m 32" "$(memcached_args_fix '-l 0.0.0.0:11211 -m 32' no)"
eq "an IPv6 one, in a list" "-l 10.4.0.9,127.0.0.1:11211" "$(memcached_args_fix '--listen=10.4.0.9,[::]:11211' no)"
eq "a star is no file name pattern" "-l 127.0.0.1" "$(cd "$REPO" && memcached_args_fix '-l *' no)"
eq "a unix socket needs no address" "-s /run/mc.sock" "$(memcached_args_fix '-s /run/mc.sock' no)"
printf -- '-m 32 -l 0.0.0.0\n-p 11211 -A\n' >"$T/two.conf"
eq "several options on one line" "-m 32 -l 127.0.0.1|-p 11211" "$(memcached_conf_stream "$T/two.conf" no | paste -sd'|')"
printf -- '-s /run/mc.sock\n' >"$T/sock.conf"; eq "a unix socket file is left" "" "$(memcached_conf_stream "$T/sock.conf" no | diff - "$T/sock.conf")"
if command -v memcached >/dev/null && [[ -f /etc/memcached.conf ]]; then
  eq "stock /etc/memcached.conf is left as it is" "" "$(diff <(memcached_conf_stream /etc/memcached.conf no) /etc/memcached.conf)"
  memcached_conf_stream "$T/mc.conf" no | grep -vE '^(-d|logfile)' | sed 's/^-p 11211/-p 21299/' >"$T/live.conf"
  opts=$(grep -vE '^[[:space:]]*(#|$)' "$T/live.conf" | tr '\n' ' ')
  # shellcheck disable=SC2086
  mkdir -p "$T/run"; chmod 777 "$T/run"; chmod 755 "$T"   # the pid file is written after memcached drops to nobody
  memcached $opts -d -P "$T/run/mc.pid" -u nobody 2>"$T/err"; sleep 1
  eq "real memcached starts with the result" 1 "$( [[ -s $T/run/mc.pid ]] && kill -0 "$(cat "$T/run/mc.pid")" 2>/dev/null && echo 1 || { cat "$T/err"; echo 0; })"
  [[ -s $T/run/mc.pid ]] && kill "$(cat "$T/run/mc.pid")" 2>/dev/null
else echo "SKIP real memcached (not installed)"; fi
echo "memcached: $pass passed, $fail failed"; (( fail == 0 ))
