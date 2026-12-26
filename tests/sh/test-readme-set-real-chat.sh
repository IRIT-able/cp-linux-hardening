#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real ProFTPD and Prosody: values the program takes, a second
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

apps_need proftpd proftpd-core; apps_need prosody prosody
# ---------- ProFTPD ----------
C=/etc/proftpd/proftpd.conf; mkdir -p /run/proftpd; sed -i -E 's/^Port\s.*/Port 2121/; s/^UseIPv6.*/UseIPv6 off/' $C; id proftpd >/dev/null 2>&1 || useradd -r proftpd
printf '<Limit LOGIN>\n  AllowAll\n</Limit>\n' >>$C
begin linux proftpd "proftpd -n -c $C"
good proftpd $C -- "proftpd | $C | MaxInstances | 20" "proftpd | $C | TimeoutIdle | <=300" "proftpd | $C | ServerIdent | on \"ready\"" "proftpd | $C | DefaultRoot | ~" "proftpd | $C | Port | 2122" "proftpd | $C | - Limit LOGIN/AllowAll" "proftpd | $C | Limit LOGIN/DenyGroup | nogroup"
eq "proftpd: values and new port" "20|300|~|1" "$(app_v MaxInstances $C)|$(app_v TimeoutIdle $C)|$(app_v DefaultRoot $C)|$(ss -Hlnt | grep -c ':2122 ')"
eq "proftpd: inside the block" "<Limit LOGIN>|  DenyGroup nogroup|# disabled by cp scripts:   AllowAll|</Limit>" "$(sed -n '/^<Limit LOGIN>/,/^<.Limit>/p' $C | paste -sd'|')"
a=$(md5sum <$C); bad proftpd "proftpd | $C | RootLogin | maybe" RootLogin; eq "proftpd: as before" "$a" "$(md5sum <$C)"
apps_conf "README_SETTINGS=('proftpd | $C | NoSuchDirective | 1' 'proftpd | $C | RequireValidShell | on')"; app_run --apply; eq "proftpd: one refused, one made" "0 on" "$(grep -c NoSuch $C) $(app_v RequireValidShell $C)"
apps_stop
# ---------- Prosody ----------
C=/etc/prosody/prosody.cfg.lua; mkdir -p /run/prosody; chown prosody: /run/prosody
begin linux prosody "exec runuser -u prosody -- prosody -F" "lua5.[0-9]"
eq "prosody: the stock file is read" 1 "$(( $(bash -c ". $REPO/lib/apps-edit.sh; . $REPO/lib/readme-set.sh; _app_x lua all $C modules_enabled | wc -c") > 50 ))"
good prosody $C -- "prosody | $C | c2s_require_encryption | true" "prosody | $C | authentication | internal_hashed" "prosody | $C | limits/c2s/rate | 3kb/s" "prosody | $C | + modules_enabled | limits" "prosody | $C | VirtualHost \"localhost\"/enabled | true" "prosody | $C | archive_expires_after | 2w" "prosody | $C | - modules_enabled | time"
val() { grep -vE '^[[:space:]]*--' $C | sed -n "s/^[[:space:]]*$1 = //p" | head -1; }
eq "prosody: values" 'true|"internal_hashed"|"3kb/s";|"2w"' "$(val c2s_require_encryption)|$(val authentication)|$(val rate)|$(val archive_expires_after | sed 's/ *--.*//')"
eq "prosody: the list" "1 0" "$(grep -cE '^[[:space:]]*"limits";' $C) $(grep -cE '^[[:space:]]*"time";' $C)"
eq "prosody: it reads the file" 0 "$(prosodyctl check config 2>&1 | grep -ciE "couldn't load|syntax error|unexpected|expected near")"
a=$(md5sum <$C); bad prosody "prosody | $C | pidfile | { \"x\" .. }" pidfile; eq "prosody: as before" "$a" "$(md5sum <$C)"
apps_conf "README_SETTINGS=('prosody | $C | admins | { \"x\" .. }' 'prosody | $C | https_ports | { }')"; app_run --apply; eq "prosody: one refused, one made" "0 { }" "$(grep -c '"x" \.\.' $C) $(val https_ports)"
apps_end
