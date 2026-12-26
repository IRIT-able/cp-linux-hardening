#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real MariaDB and PostgreSQL: values the program takes, a second
# run without changes, and a value it refuses, which goes back while the others stay and the program runs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
ONLY_TEST=""; runs() { local i; [[ -n $ONLY_TEST ]] && { echo yes; return; }; for i in 1 2 3 4 5 6 7 8; do kill -0 "$(cat "$SD/real/$1" 2>/dev/null)" 2>/dev/null && { echo yes; return; }; sleep 0.5; done; echo "no: $(tail -3 "$SD/hook.log")"; }
APPS_ERR_OK='^/etc/|configuration error|Syntax check|doveconf: Fatal'   # what the programs themselves say about a bad value
begin() { # SYSTEM SERVICE 'START COMMAND' [PROCESS]: it runs for real; a restart waits until the old one is gone
  apps_env "$1" ""; svc "$2"; svc_hook "$2" "p=${4:-$2}; pkill -x \$p; for i in {1..30}; do pgrep -x \$p >/dev/null || break; sleep 0.3; done; pkill -9 -x \$p; $3 >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart "$2"; eq "$2 runs before" yes "$(runs "$2")"; }
# good SERVICE FILE... -- ENTRY...: all of them are made, in one go; a second run changes nothing
good() {
  local s=$1 f=(); shift; while [[ $1 != -- ]]; do f+=("$1"); shift; done; shift
  apps_conf "REQUIRED_SERVICES=($s)" "README_SETTINGS=($(printf '%q ' "$@"))"; app_cycle "${f[@]}"
  eq "$s: every entry made" "" "$(grep -E 'refused|FAILED|\[(REPORT|ERROR)' "$OUT")"; eq "$s: runs with them" yes "$(runs "$s")"
  app_run --audit; eq "$s: the next audit says ok to each" "$#" "$(grep -cE '\[OK\] README, .*: now .* - ok$' "$OUT")"
}
# bad SERVICE ENTRY WORD: it is put back and reported, the program runs
bad() {
  apps_conf "README_SETTINGS=($(printf '%q ' "$2"))"; local n; app_run --apply; n=$(grep -cE '(refused and put back|FAILED): ?.*'"$3|FAILED.*its config test refuses|FAILED.*did not run" "$OUT")
  eq "$1: a value it refuses goes back" 1 "$(( n > 0 ))"; eq "$1: still runs" yes "$(runs "$1")"; }
inst() { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" >"$HW/apt" 2>&1 </dev/null; hash -r; }
PATH=$PATH:/usr/sbin:/sbin; apt-get update -qq >/dev/null 2>&1
want() { local c=$1; shift; command -v "$c" >/dev/null || inst "$@"; command -v "$c" >/dev/null || { echo "SKIP $c could not be installed"; return 1; }; }
if want mariadbd mariadb-server; then C=/etc/mysql/mariadb.conf.d/50-server.cnf; mkdir -p /run/mysqld; chown mysql: /run/mysqld; [[ -d /var/lib/mysql/mysql ]] || mariadb-install-db --user=mysql >/dev/null 2>&1
  begin linux mariadb "mariadbd --user=mysql" mariadbd
  good mariadb $C -- "mariadb | $C | [mysqld]max_connections | <=100" "mysql | $C | [mysqld]skip-name-resolve | -" "mariadb | $C | [mysqld]wait_timeout | 600"
  a=$(md5sum <$C); bad mariadb "mariadb | $C | [mysqld]max_conections | 100" max_conections; eq "mariadb: as before" "$a" "$(md5sum <$C)"; fi
apps_stop
if inst postgresql; C=$(ls /etc/postgresql/*/main/postgresql.conf 2>/dev/null | head -1); [[ -n $C ]]; then V=${C#/etc/postgresql/}; V=${V%%/*}
  printf '[Service]\nType=oneshot\nExecStart=/bin/true\n' >/lib/systemd/system/postgresql.service
  begin linux postgresql@$V-main "exec runuser -u postgres -- /usr/lib/postgresql/$V/bin/postgres -D /var/lib/postgresql/$V/main -c config_file=$C" postgres; svc postgresql
  apps_conf 'REQUIRED_SERVICES=(postgresql)' "README_SETTINGS=('postgresql | $C | max_connections | <=50' 'postgresql | $C | log_connections | on' 'postgresql | $C | statement_timeout | 30s')"
  app_cycle $C; eq "postgresql: values" "50 on 30s" "$(app_v max_connections $C) $(app_v log_connections $C) $(app_v statement_timeout $C)"; eq "postgresql: the cluster was restarted, not the unit that stands for all" 1 "$(svc_calls | grep -c "restart postgresql@$V-main")"
  a=$(md5sum <$C); apps_conf "README_SETTINGS=('postgresql | $C | work_mem | plenty')"; app_run --apply; eq "postgresql: a value it refuses goes back" "$a 1 yes" "$(md5sum <$C) $(grep -cE 'FAILED: README, postgresql.*did not run' "$OUT") $(runs postgresql@$V-main)"
else echo "SKIP postgresql could not be installed"; fi
apps_end
