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
if want sshd openssh-server; then C=/etc/ssh/sshd_config; sed -i 's/^#*Port .*/Port 2222/' $C; printf '\nMatch User nobody-x\n\tX11Forwarding no\n' >>$C; mkdir -p /run/sshd; ssh-keygen -A >/dev/null
  quick ssh sshd "/usr/sbin/sshd -D" $C "ssh | $C | MaxAuthTries | <=3" "ssh | $C | ClientAliveInterval | often" ClientAliveInterval
  eq "sshd: above the Match block" "maxauthtries 3" "$(sshd -T 2>/dev/null | grep -i '^maxauthtries')"; fi
if want smbd samba; then C=/etc/samba/smb.conf; quick smbd smbd "setsid smbd --foreground --no-process-group" $C "smbd | $C | [global]max connections | 25" "smbd | $C | [global]max conections | 25" conections
  eq "samba: as it reads it" "max connections = 25" "$(testparm -s 2>/dev/null | grep -i 'max connections' | sed 's/^\s*//')"; fi
if want squid squid; then C=/etc/squid/squid.conf; quick squid - "" $C "squid | $C | request_body_max_size | 4 MB" "squid | $C | maximum_object_size | big" maximum_object_size; fi
if want vsftpd vsftpd; then C=/etc/vsftpd.conf; mkdir -p /var/run/vsftpd/empty; quick vsftpd vsftpd "vsftpd $C" $C "vsftpd | $C | max_clients | 40" "vsftpd | $C | anonymous_enable | perhaps" anonymous_enable; fi
if want redis-server redis-server; then C=/etc/redis/redis.conf; sed -i 's/^daemonize yes/daemonize no/; s/^port .*/port 6399/' $C
  quick redis-server redis-server "redis-server $C" $C "redis | $C | maxclients | 100" "redis-server | $C | timeout | soon" timeout; fi
if want mosquitto mosquitto; then C=/etc/mosquitto/mosquitto.conf; mkdir -p /run/mosquitto /var/log/mosquitto; chown mosquitto: /run/mosquitto /var/log/mosquitto; quick mosquitto mosquitto "mosquitto -c $C" $C "mosquitto | $C | max_connections | 40" "mosquitto | $C | max_conections | 40" max_conections; fi
if want memcached memcached; then C=/etc/memcached.conf; useradd -r memcache 2>/dev/null
  ONLY_TEST=""; begin linux memcached "memcached \$(grep -vE '^(#|-d|-P|logfile|-l ::1)' $C)"; good memcached $C -- "memcached | $C | -m | 128" "memcached | $C | -c | <=512"; eq "memcached: options in a file" "128 512" "$(app_v -m $C) $(app_v -c $C)"; fi
apps_end
