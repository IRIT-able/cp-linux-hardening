#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real programs of docs/readme-settings.md that have no test of their own: values the program takes, a second
# run without changes, and a value it refuses, which goes back while the others stay and the program runs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
ONLY_TEST=""; runs() { local i; [[ -n $ONLY_TEST ]] && { echo yes; return; }; for i in 1 2 3 4 5 6 7 8; do kill -0 "$(cat "$SD/real/$1" 2>/dev/null)" 2>/dev/null && { echo yes; return; }; sleep 0.5; done; echo "no: $(tail -3 "$SD/hook.log")"; }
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
# quick SERVICE "PROCESS, or -" 'START' FILE GOOD-ENTRY BAD-ENTRY WORD: one value it takes, one it refuses. Without a process only its
# config test is asked (the program needs hardware or a network the container has not).
quick() {
  if [[ $2 == - ]]; then apps_env linux ""; svc "$1"; ONLY_TEST=1; else ONLY_TEST=""; begin linux "$1" "$3" "$2"; fi
  good "$1" "$4" -- "$5"; local a; a=$(md5sum <"$4"); bad "$1" "$6" "$7"; eq "$1: as before" "$a" "$(md5sum <"$4")"; }
inst() { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" >"$HW/apt" 2>&1 </dev/null; hash -r; }
PATH=$PATH:/usr/sbin:/sbin; apt-get update -qq >/dev/null 2>&1
want() { local c=$1; shift; command -v "$c" >/dev/null || inst "$@"; command -v "$c" >/dev/null || { echo "SKIP $c could not be installed"; return 1; }; }
if want exim4 exim4-daemon-light; then C=/etc/exim4/update-exim4.conf.conf; M=/etc/exim4/exim4.conf.localmacros; printf 'MAIN_LOG_SELECTOR = +tls_cipher\n' >$M
  quick exim4 - "" $M "exim4 | $M | MESSAGE_SIZE_LIMIT | 20M" "exim4 | $M | MAIN_LOG_SELECTOR | +nothing" MAIN_LOG
  good exim4 $C -- "exim4 | $C | dc_eximconfig_configtype | local"; eq "exim: quoted as the others" "dc_eximconfig_configtype='local'" "$(grep configtype= $C)"; fi
if want dnsmasq dnsmasq-base; then C=/etc/dnsmasq.conf; [[ -s $C ]] || printf '#port=5353\n#cache-size=150\ndomain-needed\n' >$C; mkdir -p /etc/dnsmasq.d; quick dnsmasq - "" $C "dnsmasq | $C | cache-size | 1000" "dnsmasq | $C | cache-size | lots" cache-size
  apps_conf "README_SETTINGS=('dnsmasq | $C | bogus-priv | -' 'dnsmasq | $C | + server | 192.0.2.53' 'dnsmasq | $C | + server | 192.0.2.54')"; app_run --apply; eq "dnsmasq: a key alone, two servers" "bogus-priv|server=192.0.2.53|server=192.0.2.54" "$(grep -E '^(bogus|server)' $C | sort | paste -sd'|' -)"; fi
if want lighttpd lighttpd; then C=/etc/lighttpd/lighttpd.conf; quick lighttpd - "" $C "lighttpd | $C | server.max-connections | 200" "lighttpd | $C | server.port | \"x" server.port; fi
if want dhcpd isc-dhcp-server; then C=/etc/dhcp/dhcpd.conf; quick isc-dhcp-server - "" $C "isc-dhcp-server | $C | default-lease-time | 900" "isc-dhcp-server | $C | max-lease-time | soon" max-lease-time; fi
if want keepalived keepalived; then C=/etc/keepalived/keepalived.conf; printf 'global_defs {\n    router_id one\n}\n' >$C
  quick keepalived - "" $C "keepalived | $C | global_defs/vrrp_garp_master_repeat | 3" "keepalived | $C | global_defs/no_such_word | 1" no_such_word; fi
if want conserver conserver-server; then C=/etc/conserver/conserver.cf; printf 'config * {\n\tdefaultaccess rejected;\n}\ndefault * {\n\tlogfile /var/log/conserver/&.log;\n\trw *;\n}\nconsole one {\n\ttype exec;\n\texec /bin/true;\n\tmaster localhost;\n}\naccess * {\n\ttrusted 127.0.0.1;\n}\n' >$C
  quick conserver-server - "" $C "conserver-server | $C | config */defaultaccess | allowed" "conserver-server | $C | config */defaultaccess | perhaps" defaultaccess; fi
if want nsd nsd; then C=/etc/nsd/nsd.conf; printf 'server:\n    ip-address: 127.0.0.1\n    port: 5355\n\nremote-control:\n    control-enable: no\n' >$C; quick nsd - "" $C "nsd | $C | server/tcp-count | 40" "nsd | $C | server/tcp-count | many" tcp-count; fi
if want tor tor; then C=/etc/tor/torrc; quick tor - "" $C "tor | $C | CircuitBuildTimeout | 30" "tor | $C | SafeLogging | perhaps" SafeLogging; fi
if want monit monit; then C=/etc/monit/monitrc; quick monit - "" $C "monit | $C | set daemon | 60" "monit | $C | set daemon | sometimes" daemon; fi
if want ngircd ngircd; then C=/etc/ngircd/ngircd.conf; quick ngircd - "" $C "ngircd | $C | [Limits]MaxConnections | <=100" "ngircd | $C | [Global]ServerGID | no-such-group-x" ServerGID; fi
F=$(ls /etc/php/*/fpm/pool.d/www.conf 2>/dev/null | head -1); [[ -n $F ]] || { inst php-fpm; F=$(ls /etc/php/*/fpm/pool.d/www.conf 2>/dev/null | head -1); }
if [[ -n $F ]]; then V=${F#/etc/php/}; V=${V%%/*}; quick php$V-fpm - "" "$F" "php$V-fpm | $F | [www]pm.max_children | 10" "php$V-fpm | $F | [www]pm | whatever" pm; fi
if want logrotate logrotate; then C=/etc/logrotate.d/apt; [[ -f $C ]] || printf '/var/log/apt/term.log {\n  rotate 12\n  monthly\n}\n' >$C; apps_env linux ""; apps_conf "README_SETTINGS=('- | $C | /var/log/apt/term.log | x' '- | $C | </var/log/apt/term.log>/rotate | 6')"; app_run --apply
  eq "logrotate: no service, a block named by a path" 1 "$(sed -n '/term.log/,/}/p' $C | grep -cE '^ *rotate 6$')"; eq "logrotate: reads it" 0 "$(logrotate -d $C >/dev/null 2>&1; echo $?)"; fi
apps_end
