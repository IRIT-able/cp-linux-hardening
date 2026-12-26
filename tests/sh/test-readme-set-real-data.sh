#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real programs with YAML and JSON settings (docker-registry, Kea): values the program takes, a second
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

apps_need docker-registry docker-registry; apps_need kea-dhcp4 kea-dhcp4-server
command -v curl >/dev/null || apps_need curl curl
# ---------- YAML ----------
C=/etc/docker/registry/config.yml; [[ -s $C ]] || { mkdir -p "${C%/*}"; printf 'version: 0.1\nlog:\n  fields:\n    service: registry\nstorage:\n  filesystem:\n    rootdirectory: /var/lib/docker-registry\nhttp:\n  addr: :5000\n' >$C; }
begin linux docker-registry "docker-registry serve $C"
good docker-registry $C -- "docker-registry | $C | log/level | warn" "docker-registry | $C | http/addr | 127.0.0.1:5001" "docker-registry | $C | storage/delete/enabled | false" "docker-registry | $C | health/storagedriver/threshold | <=3" "docker-registry | $C | mode 640"
eq "yaml: values, and it listens there" "level: warn|1|640" "$(sed -n 's/^ *\(level: .*\)/\1/p' $C)|$(ss -Hlnt | grep -c '127.0.0.1:5001 ')|$(mode $C | cut -d' ' -f1)"
a=$(md5sum <$C); bad docker-registry "docker-registry | $C | log/level | loud" level; eq "yaml: as before" "$a" "$(md5sum <$C)"
apps_conf "README_SETTINGS=('docker-registry | $C | log/level | loud' 'docker-registry | $C | log/formatter | json')"; app_run --apply; eq "yaml: one refused, one made" "0 1" "$(grep -c loud $C) $(grep -c 'formatter: json' $C)"
apps_stop
# ---------- JSON ----------
C=/etc/kea/kea-dhcp4.conf; mkdir -p /run/kea /run/lock/kea /var/lib/kea /var/log/kea; ln -sfn /etc/kea /usr/local/etc/kea 2>/dev/null
begin linux kea-dhcp4-server "kea-dhcp4 -c $C" kea-dhcp4
good kea-dhcp4-server $C -- "kea-dhcp4-server | $C | Dhcp4/valid-lifetime | 600" "kea-dhcp4-server | $C | Dhcp4/lease-database/lfc-interval | <=1800" "kea-dhcp4-server | $C | Dhcp4/decline-probation-period | 3600" "kea-dhcp4-server | $C | Dhcp4/loggers/0/severity | WARN" "kea-dhcp4-server | $C | Dhcp4/authoritative | yes"
eq "json: kea reads it" 0 "$(kea-dhcp4 -t $C >/dev/null 2>&1; echo $?)"; eq "json: values" "1 1 1" "$(grep -c '"valid-lifetime": 600' $C) $(grep -c '"authoritative": true' $C) $(grep -c '"severity": "WARN"' $C)"
a=$(md5sum <$C); bad kea-dhcp4-server "kea-dhcp4-server | $C | Dhcp4/valid-lifetime | soon" valid-lifetime; eq "json: as before" "$a" "$(md5sum <$C)"
apps_conf "README_SETTINGS=('kea-dhcp4-server | $C | Dhcp4/no-such-key | 1' 'kea-dhcp4-server | $C | Dhcp4/renew-timer | 300')"; app_run --apply; eq "json: one refused, one made" "0 1" "$(grep -c no-such-key $C) $(grep -c '"renew-timer": 300' $C)"
apps_end
