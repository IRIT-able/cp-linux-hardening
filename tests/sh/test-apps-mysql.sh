#!/usr/bin/env bash
# 110-apps-desktop.sh, MariaDB/MySQL: a client section does not stand in for the server's, skip-grant-tables goes, root keeps an
# account of this machine, and MYSQL_HARDEN / MYSQL_NETWORK are honoured everywhere. The real server when it is installed,
# stand-ins otherwise. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-mysql: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/mysql/{conf.d,mariadb.conf.d}; REAL=0; command -v mariadbd >/dev/null && REAL=1
if (( REAL )); then cat >"$W/stub/systemctl" <<'S'
#!/bin/bash
case "$*" in "restart mariadb"|"start mariadb") mariadb-admin shutdown >/dev/null 2>&1; pkill -x mariadbd; while pgrep -x mariadbd >/dev/null; do sleep .2; done
    mkdir -p /run/mysqld; chown mysql /run/mysqld; (setsid mariadbd --user=mysql >/tmp/qa-maria.log 2>&1 &); for i in $(seq 40); do mariadb-admin ping >/dev/null 2>&1 && exit 0; sleep .25; done; exit 1 ;;
  "is-active --quiet mariadb") pgrep -x mariadbd >/dev/null ;; is-active*) exit 3 ;; esac
S
else
  printf '#!/bin/sh\ncase "$*" in "is-active --quiet mysql") exit 3 ;; esac\nexit 0\n' >"$W/stub/systemctl"
  cat >"$W/stub/mariadb" <<S
#!/bin/bash
q=\${!#}; f=$W/accounts
case \$q in
  *CONCAT*) grep -E "^''@|^'root'@" \$f | grep -v "'root'@'localhost'" ;;
  *COUNT*) grep -cx "'root'@'localhost'" \$f; exit 0 ;;
  RENAME*) a=\${q#RENAME USER }; a=\${a%% TO *}; grep -vxF "\$a" \$f >\$f.n; echo "'root'@'localhost'" >>\$f.n; mv \$f.n \$f ;;
  DROP*) grep -vxF "\${q#DROP USER }" \$f >\$f.n; mv \$f.n \$f ;;
  SHOW*) echo "\$q" ;;
esac
exit 0
S
  cat >"$W/stub/my_print_defaults" <<'S'
#!/bin/sh
cat /etc/mysql/conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf 2>/dev/null | awk '/^\[/{on=($0 ~ /^\[(mysqld|server|mariadb)\]/); next} on && /^[[:space:]]*[a-z]/ {gsub(/[[:space:]]*=[[:space:]]*/,"="); print "--" $0}'
S
fi
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
R='REQUIRED_SERVICES=(mysql)'
# accounts ACCOUNT...: the database has these ones besides its own
accounts() { if (( REAL )); then mariadb -e "DROP USER IF EXISTS ''@'localhost', 'root'@'10.20.0.%', 'root'@'%'" 2>/dev/null; local a; for a; do mariadb -e "CREATE USER $a"; done
             else { echo "'root'@'localhost'"; printf '%s\n' "$@"; } >"$W/accounts"; fi; }
who() { if (( REAL )); then mariadb -N -B -e "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User IN ('','root')"; else cat "$W/accounts"; fi | sort | paste -sd' '; }
printf '[mysql]\nlocal-infile = 1\n' >/etc/mysql/conf.d/mysql.cnf; (( REAL )) && systemctl start mariadb
accounts "''@'localhost'" "'root'@'%'"; run q1 "$R"
eq "local-infile off for the server too" 0 "$(my_print_defaults --mysqld | sed -n 's/^--local[-_]infile=//p' | tail -1)"
(( REAL )) && eq "the running server agrees" 0 "$(mariadb -N -e 'SELECT @@local_infile')"
eq "anonymous and remote root gone" "'root'@'localhost'" "$(who)"
eq "their definitions are in the backup folder" 1 "$(grep -c "^-- 'root'@'%'" "$W/st/cp-backup/q1/database-accounts.sql")"
s=$(cat /etc/mysql/*/*.cnf); run q2 "$R"; eq "second run changes nothing" "$s 0" "$(cat /etc/mysql/*/*.cnf) $(grep -cE 'CHANGED\] .*(MariaDB|database)' "$W/out")"
printf '[mysqld]\nskip-grant-tables\n' >/etc/mysql/mariadb.conf.d/70-site.cnf; (( REAL )) && systemctl restart mariadb; run q3 "$R"
eq "skip-grant-tables gone" "" "$(my_print_defaults --mysqld | grep skip.grant)"
(( REAL )) && eq "another account is not root any more" "" "$(runuser -u nobody -- mariadb -uroot -N -e 'SELECT 42' 2>/dev/null)"
if (( REAL )); then mariadb -e "RENAME USER 'root'@'localhost' TO 'root'@'%'"; else echo "'root'@'%'" >"$W/accounts"; fi; run q4 "$R"
eq "the only root account becomes one of this machine" "'root'@'localhost'" "$(who)"
accounts "'root'@'10.20.0.%'"; run q5 "$R"$'\nMYSQL_HARDEN="no"'; eq "MYSQL_HARDEN=no drops nothing" "'root'@'10.20.0.%' 'root'@'localhost'" "$(who)"
run q6 "$R"$'\nMYSQL_NETWORK="yes"'; eq "MYSQL_NETWORK=yes: root from a named network stays and is named" "'root'@'10.20.0.%' 'root'@'localhost' 1" "$(who) $(grep -c "10.20.0" "$W/st/cp-warn-q6.txt")"
(( REAL )) || printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
printf '[mysqld]\nskip-grant-tables = 0\n' >/etc/mysql/mariadb.conf.d/70-site.cnf; accounts "'root'@'%'"; run q6b "$R"; eq "skip-grant-tables = 0 is off: the accounts are checked" "'root'@'localhost'" "$(who)"
accounts "'root'@'10.20.0.%'"; run q7 'REQUIRED_SERVICES=()'; eq "a database that only runs is checked too" "'root'@'localhost'" "$(who)"
(( REAL )) && { mariadb-admin shutdown; sleep 1; }; rm -f /etc/mysql/mariadb.conf.d/{70-site,99-cp-hardening}.cnf
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-mysql: $pass passed, $fail failed"; (( fail == 0 ))
