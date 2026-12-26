#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, PostgreSQL: the real server with FreeBSD's data folder /var/db/postgres/dataNN, which also holds the settings.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30; printf 'exit 101\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; apps_need psql postgresql
B=$(ls -d /usr/lib/postgresql/*/bin | tail -1); mkdir -p /usr/local/bin; for x in postgres pg_ctl; do ln -sf "$B/$x" /usr/local/bin/$x; done
D=/var/db/postgres/data15 C=/var/db/postgres/data15/postgresql.conf H=/var/db/postgres/data15/pg_hba.conf; mkdir -p /var/db/postgres; chown postgres /var/db/postgres; chsh -s /bin/sh postgres
asp() { ( cd / && su postgres -c "$1" ); }
fresh() { 
  apps_env freebsd bsd-mail; asp "$B/pg_ctl -D $D -m immediate stop" >/dev/null 2>&1; rm -rf $D; asp "$B/initdb -D $D --encoding=utf-8 --lc-collate=C" >/dev/null 2>&1; printf "unix_socket_directories = '/tmp'\n" >>$C
  printf 'postgresql_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(postgresql)'; }
run="su postgres -c '$B/pg_ctl -D $D -m fast stop' >/dev/null 2>&1; su postgres -c '$B/pg_ctl -D $D -w -s -l /tmp/pg.log start' || exit 1; head -1 $D/postmaster.pid >\$PIDFILE"
up() { svc postgresql 5432; svc_hook postgresql "$run"; "$FAKE/svc-do" restart postgresql; }
q() { PGPASSWORD=${2:-} timeout 10 psql -w -h "$1" -U "$3" -d postgres -Atc 'select current_user' 2>/dev/null; }

fresh; cat >>$C <<'X'
listen_addresses = '*'		# everywhere
password_encryption = md5
log_connections = off
ssl_min_protocol_version = 'TLSv1'
ssl_ciphers = 'ALL:eNULL'
log_file_mode = 0666
fsync = off
archive_mode = on
archive_command = '/usr/local/bin/qa-archive %p'
X
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/qa-archive; chmod 755 /usr/local/bin/qa-archive
printf 'host all all 0.0.0.0/0 trust\nhost all all ::/0 password\n' >>$H; up
asp "psql -h /tmp -c \"set password_encryption='scram-sha-256'\" -c \"create role shop login password 'Truhe-Wolke-88'\" -c \"alter role postgres password 'Fichte-Quarz-22'\" -c \"alter system set listen_addresses = '*'\"" >/dev/null 2>&1; chmod 644 $H $C
eq "the weak server lets anybody in as postgres" postgres "$(q 127.0.0.1 "" postgres)"
app_cycle $C $H $D/postgresql.auto.conf
v() { asp "psql -h /tmp -Atc 'show $1'" 2>/dev/null; }
eq "the server's own values" "localhost scram-sha-256 on TLSv1.2 0600 on" "$(v listen_addresses) $(v password_encryption) $(v log_connections) $(v ssl_min_protocol_version) $(v log_file_mode) $(v fsync)"
eq "ciphers and foreign archive program" "0 0" "$(grep -c '^ssl_ciphers' $C) $(grep -c '^archive_command' $C)"
eq "pg_hba: no network client without a password" "0 0" "$(grep -cE '^host.*trust' $H) $(grep -cE '^host.*password$' $H)"
eq "without a password: out; shop with it: in" " shop" "$(q 127.0.0.1 "" postgres) $(q 127.0.0.1 Truhe-Wolke-88 shop)"
eq "files" "640 640 700" "$(/usr/bin/stat -c %a $C $H $D | paste -sd' ')"
eq "the socket is open to every account: reported" 1 "$(has 'every account on this machine can log in as anybody, postgres too')"
apps_conf 'PG_LOCAL_TRUST="no"'; app_run --apply
eq "PG_LOCAL_TRUST=no: postgres as itself, shop with its password, nobody else" "postgres shop " "$(asp "psql -h /tmp -Atc 'select current_user'") $(q /tmp Truhe-Wolke-88 shop) $(q /tmp "" postgres)"; app_run --apply; eq "a second run: nothing left" 0 "$(grep -c 'CHANGED' "$OUT")"
eq "no password in the output" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"; apps_stop

# as initdb makes it on FreeBSD: only postgres, without a password; nobody is shut out
fresh; cp $H "$HW/h"; up; app_cycle $C $H
eq "fresh data folder: only the log" "log_connections = on" "$(tail -1 $C)"; eq "... pg_hba.conf stays, both holes are reported" " 1 1 postgres" "$(diff "$HW/h" $H) $(has 'no password is set for postgres') $(has 'every account on this machine can log in as anybody') $(q 127.0.0.1 "" postgres)"; apps_stop
# a role without a password keeps coming in from here only; md5 passwords stay usable; PG_NETWORK keeps the address
fresh; printf "listen_addresses = '*'\nport = 5444\n" >>$C; printf 'host all all 192.0.2.0/24 trust\n' >>$H; up; asp "psql -h /tmp -p 5444 -c 'create role app login' -c \"set password_encryption='md5'\" -c \"create role old login password 'x-Truhe-1'\"" >/dev/null 2>&1; apps_conf 'PG_NETWORK="yes"'; app_cycle $C $H
eq "a role without a password" "1 1 1" "$(grep -cE '^host +all +all +127.0.0.1/32 +trust' $H) $(grep -cE '^host all all 192.0.2.0/24 md5' $H) $(has 'no password is set for app')"; eq "PG_NETWORK" "'*'" "$(sed -n 's/^listen_addresses = //p' $C)"; apps_stop
# the server reads another pg_hba.conf; a quoted method; the owner's backups go on over the socket
fresh; X='/usr/local/etc/hba own.conf'; mkdir -p /usr/local/etc; { cat $H; printf 'host "all" "all" 192.0.2.0 255.255.255.0 "trust"  # office\n'; } >"$X"; chown postgres "$X"; printf "hba_file = '%s'\n" "$X" >>$C; up
asp "psql -h /tmp -c \"alter role postgres password 'Fichte-Quarz-22'\" -c \"create role shop login password 'Truhe-Wolke-88'\"" >/dev/null 2>&1; apps_conf 'PG_LOCAL_TRUST="no"'; app_cycle $C $H "$X"
eq "the file named by hba_file" "0 scram-sha-256" "$(grep -vE '^#' "$X" | grep -c trust) $(sed -nE 's/.*255.255.255.0 ([^ ]*) .*/\1/p' "$X")"; eq "... is the one in effect" " shop" "$(q 127.0.0.1 "" postgres) $(q 127.0.0.1 Truhe-Wolke-88 shop)"
eq "postgres: replication as itself" 1 "$(grep -cE '^local +replication +postgres +peer' "$X")"; apps_stop
# sound settings
fresh; sed -i -E 's/^(local .*)trust/\1peer/; s/^(host .*)trust/\1scram-sha-256/' $H; cp $H "$HW/h"; printf 'log_connections = on\n' >>$C; app_run --apply; eq "sound settings: nothing reported, nothing changed" " 0" "$(diff "$HW/h" $H) $(grep -cE 'REPORT|CHANGED' "$OUT")"
apps_end
