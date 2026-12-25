#!/usr/bin/env bash
# 110-apps-desktop.sh, PostgreSQL: settings in conf.d, postgresql.auto.conf and without "=", trust lines with a comment, quotes or
# a netmask, md5 passwords, roles without a password, and a pg_hba.conf that root made. The real server when it is
# installed, stand-ins otherwise. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-postgres: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); chmod 755 "$W"; cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"; REAL=0; command -v pg_ctlcluster >/dev/null && REAL=1
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
if (( ! REAL )); then
  id postgres >/dev/null 2>&1 || useradd -r postgres; mkdir -p /etc/postgresql/15/main/conf.d /var/lib/qa-pg; V=15; A=/var/lib/qa-pg/postgresql.auto.conf
  printf '#!/bin/sh\necho "15 main 5432 online postgres /var/lib/qa-pg /dev/null"\n' >"$W/stub/pg_lsclusters"
  printf '#!/bin/sh\nexit 0\n' >"$W/stub/pg_ctlcluster"; printf '#!/bin/sh\ncat %s/roles\n' "$W" >"$W/stub/psql"
  printf "listen_addresses = 'localhost'\ninclude_dir = 'conf.d'\n" >/etc/postgresql/15/main/postgresql.conf
  printf 'local all postgres peer\nlocal all all peer\nhost all all 127.0.0.1/32 scram-sha-256\n' >/etc/postgresql/15/main/pg_hba.conf
else V=$(ls /etc/postgresql | head -1); A=$(pg_lsclusters -h | awk '{print $6}')/postgresql.auto.conf; pg_ctlcluster "$V" main start; sleep 1; fi
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
D=/etc/postgresql/$V/main; C=$D/postgresql.conf; H=$D/pg_hba.conf; cp -p $C "$W/c"; cp -p $H "$W/h"
sql() { (cd / && runuser -u postgres -- psql -AtXqc "$1"); }
again() { (( REAL )) && { pg_ctlcluster "$V" main restart; sleep 1; }; }
fresh() { cat "$W/c" >$C; cat "$W/h" >$H; rm -f $D/conf.d/*; chown postgres:postgres $H; chmod 640 $H; (( REAL )) || : >$A; }
roles() { if (( REAL )); then sql "$1"; else echo "$2" >"$W/roles"; fi; }
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(postgresql)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
hba() { grep -E '^[^#]*10\.' $H | awk '{print $4, $5, $6}' | paste -sd'|'; }

fresh; roles "SET password_encryption = 'scram-sha-256'; CREATE ROLE shop LOGIN PASSWORD 'pw'" 'scram shop'
printf "listen_addresses = '*'\npassword_encryption = 'md5'\n" >$D/conf.d/20-net.conf
if (( REAL )); then sql "ALTER SYSTEM SET listen_addresses = '*'"; else echo "listen_addresses = '*'" >$A; fi
printf 'host all all 10.20.0.0/16 trust # office\nhost all all 10.21.0.0 255.255.0.0 "trust"\n"host" x\nhostssl all all 10.22.0.0/16 trust clientcert=verify-ca\n' | grep -v '^"' >>$H; again; run q1
eq "conf.d and ALTER SYSTEM" "localhost scram-sha-256 localhost" "$(sed -n "s/^listen_addresses = '\(.*\)'.*/\1/p" $D/conf.d/20-net.conf) $(sed -n "s/^password_encryption = '\(.*\)'.*/\1/p" $D/conf.d/20-net.conf) $(sed -n "s/^listen_addresses = '\(.*\)'.*/\1/p" $A)"
eq "trust with a comment, a netmask and quotes, options" "10.20.0.0/16 scram-sha-256 #|10.21.0.0 255.255.0.0 scram-sha-256|10.22.0.0/16 scram-sha-256 clientcert=verify-ca" "$(hba)"
(( REAL )) && eq "the running server agrees" "localhost scram-sha-256 on" "$(sql 'SHOW listen_addresses') $(sql 'SHOW password_encryption') $(sql 'SHOW log_connections')"
s=$(cat $C $H $A $D/conf.d/*); run q2; eq "second run changes nothing" "$s 0" "$(cat $C $H $A $D/conf.d/*) $(grep -c 'CHANGED\] .*ostgre' "$W/out")"

fresh; echo "listen_addresses '*'" >>$C; again; run q3
eq "a setting without =" "listen_addresses = 'localhost'" "$(grep '^listen_addresses' $C | tail -1)"

fresh; roles "SET password_encryption = 'md5'; CREATE ROLE till LOGIN PASSWORD 'pw'" $'md5 till\nscram shop'; echo 'host all all 10.20.0.0/16 trust' >>$H; sed -Ei 's/^(host +all +all +127\S+ +)\S+/\1trust/' $H; again; run q4
eq "a password stored as md5: md5 takes both kinds" "10.20.0.0/16 md5 " "$(hba)"
eq "and is named at the end of the run" 1 "$(grep -c 'passwords of till are stored as md5' "$W/st/cp-warn-q4.txt")"
(( REAL )) && eq "both roles sign in" "1 1" "$(PGPASSWORD=pw psql -h 127.0.0.1 -U till -d postgres -Atc 'select 1' 2>&1) $(PGPASSWORD=pw psql -h 127.0.0.1 -U shop -d postgres -Atc 'select 1' 2>&1)"

fresh; roles "DROP ROLE till; CREATE ROLE kiosk LOGIN" $'none kiosk\nnone postgres\nscram shop'; printf 'host all all 10.20.0.0/16 trust\n' >>$H; sed -Ei 's/^(host +all +all +127\S+ +)\S+/\1trust/' $H; again; run q5
eq "a role without a password: this machine stays open, the network does not" "trust 10.20.0.0/16 scram-sha-256 " "$(awk '$1 == "host" && $4 ~ /^127/ && $2 == "all" {print $5}' $H) $(hba)"
eq "and is named at the end of the run" 1 "$(grep -c 'no password is set for kiosk' "$W/st/cp-warn-q5.txt")"
(( REAL )) && eq "it still signs in" 1 "$(psql -h 127.0.0.1 -U kiosk -d postgres -Atc 'select 1' 2>&1)"

fresh; cat $H >"$W/h2"; rm $H; cat "$W/h2" >$H; chown root:root $H; chmod 644 $H; run q6
eq "a pg_hba.conf that root made stays readable for the server" "640 postgres 0" "$(stat -c '%a %G' $H) $(runuser -u postgres -- cat $H >/dev/null 2>&1; echo $?)"
(( REAL )) && eq "the server runs" online "$(pg_lsclusters -h | awk '{print $4}')"
printf '#!/bin/sh\ncat "$1" >/tmp/x\n' >/usr/local/bin/qa-wal; fresh; echo "archive_command = '/bin/sh /usr/local/bin/qa-wal %p'" >$D/conf.d/30-wal.conf; run q7
eq "a script behind a shell" 1 "$(grep -c '^# archive_command' $D/conf.d/30-wal.conf)"; rm -f /usr/local/bin/qa-wal
fresh; if (( REAL )); then pg_ctlcluster "$V" main stop; else rm -rf /etc/postgresql /var/lib/qa-pg; fi
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-postgres: $pass passed, $fail failed"; (( fail == 0 ))
