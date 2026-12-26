#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real BIND, chrony and Unbound: values the program takes, a second
# run without changes, and a value it refuses, which goes back while the others stay and the program runs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
runs() { local i; for i in 1 2 3 4 5 6 7 8; do kill -0 "$(cat "$SD/real/$1" 2>/dev/null)" 2>/dev/null && { echo yes; return; }; sleep 0.5; done; echo "no: $(tail -3 "$SD/hook.log")"; }
APPS_ERR_OK='^/etc/|configuration error|Syntax check|doveconf: Fatal|^ - /etc/|terminating|FATAL'   # what the programs themselves say about a bad value
begin() { # SYSTEM SERVICE 'START COMMAND' [PROCESS]: it runs for real; a restart waits until the old one is gone
  apps_env "$1" ""; svc "$2"; svc_hook "$2" "p=${4:-$2}; pkill -x \$p; for i in {1..30}; do pgrep -x \$p >/dev/null || break; sleep 0.3; done; pkill -9 -x \$p; $3 >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart "$2"; eq "$2 runs before" yes "$(runs "$2")"; }
# good SERVICE FILE... -- ENTRY...: all of them are made, in one go; a second run changes nothing
good() {
  local s=$1 f=(); shift; while [[ $1 != -- ]]; do f+=("$1"); shift; done; shift
  apps_conf "REQUIRED_SERVICES=($s)" "README_SETTINGS=($(printf '%q ' "$@"))"; : >"$SD/calls"; app_cycle "${f[@]}"
  eq "$s: every entry made" "" "$(grep -E 'refused|FAILED|\[(REPORT|ERROR)' "$OUT")"; eq "$s: runs with them" yes "$(runs "$s")"
  app_run --audit; eq "$s: the next audit says ok to each" "$#" "$(grep -cE '\[OK\] README, .*: now .* - ok$' "$OUT")"
}
# bad SERVICE ENTRY WORD: it is put back and reported, the program runs
bad() {
  apps_conf "README_SETTINGS=($(printf '%q ' "$2"))"; local n; app_run --apply; n=$(grep -cE '(refused and put back|FAILED): ?.*'"$3|FAILED.*its config test refuses|FAILED.*did not run" "$OUT")
  eq "$1: a value it refuses goes back" 1 "$(( n > 0 ))"; eq "$1: still runs" yes "$(runs "$1")"; }

apps_need named bind9; apps_need chronyd chrony; apps_need unbound unbound
# ---------- BIND ----------
C=/etc/bind/named.conf.options; mkdir -p /run/named; chown bind: /run/named; sed -i 's/listen-on-v6 .*/listen-on-v6 { none; };\n\tlisten-on port 5353 { 127.0.0.1; };/' $C
begin linux named "named -f -u bind"
good named $C -- "bind9 | $C | options/recursion | no" "named | $C | options/allow-query | { localhost; 192.0.2.0/24; }" "named | $C | options/version | \"none\"" "named | $C | options/max-cache-size | 64M" "named | $C | options/allow-transfer | { none; }" "named | $C | logging/category lame-servers | { null; }"
eq "bind: as it reads them" "1 1 1" "$(named-checkconf -p | grep -cE '^\s*recursion no;') $(named-checkconf -p | grep -c '192.0.2.0/24') $(named-checkconf -p | grep -c 'version "none"')"
a=$(md5sum <$C); bad named "named | $C | options/max-cache-size | plenty" max-cache-size; eq "bind: as before" "$a" "$(md5sum <$C)"
apps_conf "README_SETTINGS=('named | $C | options/nonsense | yes' 'named | $C | options/minimal-responses | yes' 'named | $C | + options/allow-query | 198.51.100.7' 'named | $C | - options/allow-query | localhost')"; app_run --apply
eq "bind: one refused, the others made" "0 1 { 192.0.2.0/24; 198.51.100.7; }" "$(grep -c nonsense $C) $(grep -c 'minimal-responses yes;' $C) $(sed -n 's/.*allow-query \(.*\);$/\1/p' $C | sed 's/  */ /g')"
apps_stop
# ---------- chrony ----------
for sys in linux freebsd; do
  C=/etc/chrony/chrony.conf; if [[ $sys == freebsd ]]; then C=/usr/local/etc/chrony.conf; mkdir -p /usr/local/etc; cp "$HW/chrony" $C; else cp $C "$HW/chrony"; fi
  s=chrony; [[ $sys == freebsd ]] && s=chronyd; mkdir -p /run/chrony; chown _chrony: /run/chrony; chmod 750 /run/chrony
  begin $sys $s "chronyd -d -x -f $C" chronyd
  good $s $C -- "$s | $C | maxupdateskew | 5.0" "$s | $C | rtcsync | -" "$s | $C | makestep | 1 3" "$s | $C | + server | 192.0.2.123 iburst" "$s | $C | port | 0" "$s | $C | logdir | /var/log/chrony"
  eq "chrony: the values" "5.0|0|1" "$(app_v maxupdateskew $C)|$(app_v port $C)|$(grep -c '^server 192.0.2.123 iburst' $C)"
  a=$(md5sum <$C); bad $s "$s | $C | makestep | soon" makestep; eq "chrony: as before" "$a" "$(md5sum <$C)"
  apps_conf "README_SETTINGS=('$s | $C | nonsense | 1' '$s | $C | clientloglimit | 1000000')"; app_run --apply; eq "chrony: one refused, one made" "0 1000000" "$(grep -c nonsense $C) $(app_v clientloglimit $C)"
done
apps_stop
# ---------- Unbound ----------
C=/etc/unbound/unbound.conf.d/local.conf; printf 'server:\n    interface: 127.0.0.1\n    port: 5354\n    verbosity: 1\n    auto-trust-anchor-file: ""\n' >$C; rm -f /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf
begin linux unbound "unbound -d -c /etc/unbound/unbound.conf"
# the package may set it in a file that is read later
R=(); [[ -f ${C%/*}/remote-control.conf ]] && R=("unbound | ${C%/*}/remote-control.conf | remote-control/control-enable | no")
good unbound $C -- "unbound | $C | server/num-threads | 2" "unbound | $C | server/hide-version | yes" "unbound | $C | + server/access-control | 192.0.2.0/24 allow" "unbound | $C | server/verbosity | <=1" "unbound | $C | remote-control/control-enable | no" "${R[@]}"
eq "unbound: as it reads them" "2 yes" "$(unbound-checkconf -o num-threads) $(unbound-checkconf -o hide-version)"
a=$(md5sum <$C); bad unbound "unbound | $C | server/num-threads | two" num-threads; eq "unbound: as before" "$a" "$(md5sum <$C)"
apps_end
