#!/usr/bin/env bash
# lib/apps/databases.sh with the real PgBouncer (Debian, Ubuntu) and NATS server (Debian): weak settings are repaired, the
# programs accept them and run, stock files need next to nothing, a login is only switched on when nobody is cut off.
# The other programs of that file have tests of their own: test-app-databases-*.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need pgbouncer pgbouncer
apt-get install -y -qq nats-server >"$HW/apt" 2>&1 </dev/null; hash -r
for u in pgbouncer nats; do id $u >/dev/null 2>&1 || useradd -r -U $u; done
as() { echo "setpriv --reuid=$1 --regid=$1 --init-groups ${*:2}"; }
runs() { ps -o user= -p "$(cat "$SD/pid/$1")" 2>/dev/null | tr -d ' '; }
rm -rf /srv/shop; mkdir -p /srv/shop

# ---------- PgBouncer ----------
cp /etc/pgbouncer/pgbouncer.ini "$HW/pgb"
for sys in linux freebsd; do
  apps_env $sys databases; apps_conf 'REQUIRED_SERVICES=(pgbouncer)'
  if [[ $sys == linux ]]; then P=/etc/pgbouncer/pgbouncer.ini; U=/etc/pgbouncer/userlist.txt; A=postgres; else P=/usr/local/etc/pgbouncer.ini; U=/usr/local/etc/pgbouncer.users; A=pgbouncer; printf 'pgbouncer_enable="YES"\npgbouncer_user="root"\n' >/etc/rc.conf; fi
  L=/var/log/pgbouncer; rm -rf $L /var/run/pgbouncer; mkdir -p $L /var/run/pgbouncer; chown $A: $L /var/run/pgbouncer
  weak() {
    sed -E "s,^auth_type.*,auth_type = $1,; s,^auth_file.*,auth_file = $U,; s,^logfile.*,logfile = $L/p.log,; s,^pidfile.*,pidfile = /var/run/pgbouncer/p.pid,; s,^unix_socket_dir.*,unix_socket_dir = /var/run/pgbouncer," "$HW/pgb" >$P
    printf 'log_connections = 0\nclient_tls_protocols = tlsv1.0,tlsv1.1,tlsv1.2\nclient_tls_ciphers = all\nadmin_users = boss\n' >>$P
    printf '"boss" "Truhe-Wolke-88x"\n"shop" "%s"\n' "$2" >$U; chmod 644 $P $U; chown root:root $P $U; }
  svc_hook pgbouncer "$(as $A pgbouncer $P) & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"
  weak any Kiste-Blatt-31y; svc pgbouncer; "$FAKE/svc-do" restart pgbouncer
  eq "pgbouncer: the weak one runs" 1 "$(ss -H -lnt | grep -c '127.0.0.1:6432 ')"
  app_cycle $P $U /etc/rc.conf
  eq "pgbouncer: a password is needed" md5 "$(app_v auth_type $P)"
  eq "pgbouncer: TLS and log" "secure secure 1" "$(app_v client_tls_protocols $P) $(app_v client_tls_ciphers $P) $(app_v log_connections $P)"
  eq "pgbouncer: settings private" "640 root:$A 640 root:$A" "$(mode $P) $(mode $U)"
  eq "pgbouncer: runs and listens" "$A 1" "$(runs pgbouncer) $(ss -H -lnt | grep -c '127.0.0.1:6432 ')"
  eq "pgbouncer: administrators kept and named" "boss 1" "$(app_v admin_users $P) $(has 'change its settings: boss')"
  [[ $sys == freebsd ]] && eq "pgbouncer: not root in rc.conf" 1 "$(grep -c '^pgbouncer_user="pgbouncer"' /etc/rc.conf)"
  eq "pgbouncer: no password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Truhe|Kiste')"
  # a name without a password, and a program that connects without one
  weak trust ""; app_run --apply; eq "pgbouncer: a name without a password: left and reported" "trust 1 1" "$(app_v auth_type $P) $(has 'nobody needs a password (auth_type = trust)') $(has 'empty or weak passwords')"
  weak trust Kiste-Blatt-31y; echo 'DB=postgres://shop@localhost:6432/shop' >/srv/shop/.env; app_run --apply
  eq "pgbouncer: a program without a password: left and reported" "trust 1" "$(app_v auth_type $P) $(has '/srv/shop/.env connects without a login')"
  apps_conf 'PGBOUNCER_AUTH="yes"'; app_run --apply; eq "pgbouncer: PGBOUNCER_AUTH=yes" md5 "$(app_v auth_type $P)"
  echo 'DB=postgres://shop:secretword@localhost:6432/shop' >/srv/shop/.env; weak trust Kiste-Blatt-31y; apps_conf 'PGBOUNCER_AUTH=""'; app_run --apply; eq "pgbouncer: a program with a password is no obstacle" md5 "$(app_v auth_type $P)"
  printf 'DB_HOST=localhost\nDB_PORT=6432\nDB_USER=shop\n' >/srv/shop/.env; weak trust Kiste-Blatt-31y; app_run --apply; eq "pgbouncer: a port alone, no password: left and reported" "trust 1" "$(app_v auth_type $P) $(has '/srv/shop/.env connects without a login')"
  echo 'DB_PASSWORD=secretword' >>/srv/shop/.env; app_run --apply; eq "pgbouncer: a port with a password is no obstacle" md5 "$(app_v auth_type $P)"
  rm /srv/shop/.env
  weak trust Kiste-Blatt-31y; sed -i 's/^listen_addr.*/listen_addr = 0.0.0.0/' $P; apps_conf 'UFW_ALLOW=("6432/tcp")' 'FW_ALLOW=("6432/tcp")'; app_run --apply; eq "pgbouncer: other machines use it: left and reported" "trust 1" "$(app_v auth_type $P) $(has 'the config opens port 6432 for other machines')"
  apps_conf 'UFW_ALLOW=()' 'FW_ALLOW=()'; app_run --apply; eq "pgbouncer: open, but nobody outside is let in: repaired" md5 "$(app_v auth_type $P)"
  sed -i 's/^listen_addr.*/listen_addr = */' $P; app_run --apply; eq "pgbouncer: open address reported, not changed" "* 1" "$(app_v listen_addr $P) $(has 'PgBouncer listens on *')"
  apps_conf 'DATABASES_LOCAL_ONLY=(pgbouncer)'; app_run --apply; eq "pgbouncer: DATABASES_LOCAL_ONLY" 127.0.0.1 "$(app_v listen_addr $P)"
  weak plain Kiste-Blatt-31y; app_run --apply; eq "pgbouncer: plain -> md5" md5 "$(app_v auth_type $P)"
  "$FAKE/svc-do" stop pgbouncer
done
apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(pgbouncer)'; cp "$HW/pgb" /etc/pgbouncer/pgbouncer.ini; chown postgres: /etc/pgbouncer/*; chmod 640 /etc/pgbouncer/*; : >/etc/pgbouncer/userlist.txt; svc pgbouncer
# Debian's has md5 already; Ubuntu's says trust, with an empty list of names, so nobody can be cut off
app_run --apply; eq "pgbouncer: stock file: nothing but trust to repair" "" "$(diff "$HW/pgb" /etc/pgbouncer/pgbouncer.ini | grep '^[<>]' | grep -vxE '< auth_type = trust|> auth_type = md5')"; eq "pgbouncer: stock file: a password is needed" md5 "$(app_v auth_type /etc/pgbouncer/pgbouncer.ini)"
apps_env linux databases; app_run --audit; eq "not required: not reviewed" 1 "$(has 'PgBouncer is installed but not in REQUIRED_SERVICES')"

# ---------- NATS ----------
if ! command -v nats-server >/dev/null; then echo "SKIP nats-server: not in this system's packages"; apps_end; fi
cp /etc/nats-server.conf "$HW/nats" 2>/dev/null
for sys in linux freebsd; do
  apps_env $sys databases; apps_conf 'REQUIRED_SERVICES=(nats)'
  if [[ $sys == linux ]]; then N=/etc/nats-server.conf; S=nats-server; else N=/usr/local/etc/nats.conf; S=nats; printf '#!/bin/sh\n: ${nats_options="-c /usr/local/etc/nats.conf"}\n' >/usr/local/etc/rc.d/nats; chmod 755 /usr/local/etc/rc.d/nats; printf 'nats_enable="YES"\nnats_options="-c /usr/local/etc/nats.conf -DV"\n' >/etc/rc.conf; fi
  printf '# clients\nlisten: "0.0.0.0:4222"\nhttp_port: 8222   # status\nprof_port = 6060\ndebug: true\ntrace true\nlog_file: "/dev/null"\ncluster {\n  name: c1\n  listen: 127.0.0.1:6222\n  authorization { user: route, password: "route-Kiste-Blatt-31" }\n}\ninclude ./nats-users.conf\n' >$N
  printf 'authorization {\n  users = [\n    {user: boss, password: "boss1"}\n    {user: shop, password: "$2a$11$W2zko751KUvVy59mUTWmpOdWjpEm5qhcCZRd05GjI/sSOT.xtiHyG"} # hash\n  ]\n}\n' >${N%/*}/nats-users.conf
  chmod 644 $N ${N%/*}/nats-users.conf
  svc $S; svc_hook $S "$(as nats nats-server -c $N) & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; "$FAKE/svc-do" restart $S
  eq "nats: the weak one runs" 4 "$(ss -H -lnt | grep -cE ':(4222|8222|6060|6222) ')"
  app_cycle $N ${N%/*}/nats-users.conf /etc/rc.conf
  eq "nats: accepted" 0 "$(nats-server -t -c $N >/dev/null 2>&1; echo $?)"
  eq "nats: status pages only here, no profiling" "1 0 1" "$(ss -H -lnt | grep -c '127.0.0.1:8222 ') $(ss -H -lnt | grep -c ':6060 ') $(grep -c '^http: "127.0.0.1:8222"   # status' $N)"
  eq "nats: no debug, no trace, a log" "false 1 1" "$(app_v debug $N) $(grep -c '^trace false' $N) $(grep -c '^# disabled.*dev/null' $N)"
  eq "nats: clients still come in" "nats 1" "$(runs $S) $(ss -H -lnt | grep -cE '(\*|0.0.0.0):4222 ')"
  eq "nats: weak password reported, the others not" "1 0 0" "$(has "'boss' has a weak password") $(has "'shop' has a weak") $(has "'route' has a weak")"
  eq "nats: a login is there: no warning" 0 "$(has 'without a login')"
  eq "nats: passwords private" "640 root:nats" "$(mode ${N%/*}/nats-users.conf)"
  [[ $sys == freebsd ]] && eq "nats: no debug in rc.conf" 'nats_options="-c /usr/local/etc/nats.conf"' "$(grep ^nats_options /etc/rc.conf)"
  eq "nats: no password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'boss1|route-Kiste')"
  # no login, open: reported. The port the config opens stays open.
  printf 'port: 4222\nhttp: 0.0.0.0:8222\ncluster {\n  authorization { user: route, password: "route-Kiste-Blatt-31" }\n}\n' >$N
  [[ $sys == linux ]] && apps_conf 'UFW_ALLOW=("8222/tcp")' || apps_conf 'FW_ALLOW=("8222/tcp")'
  app_run --apply; eq "nats: no login: reported, monitoring port of the config kept" "1 1 1" "$(has 'can read and send every message without a login') $(has 'status pages on port 8222') $(grep -c '^http: 0.0.0.0:8222' $N)"
  apps_conf 'DATABASES_LOCAL_ONLY=(nats-server)'; app_run --apply; eq "nats: DATABASES_LOCAL_ONLY" "1 1" "$(grep -c '^host: 127.0.0.1' $N) $(ss -H -lnt | grep -c '127.0.0.1:4222 ')"
  # all of it as one JSON object
  apps_conf 'UFW_ALLOW=()' 'FW_ALLOW=()' 'DATABASES_LOCAL_ONLY=()'
  printf '{\n  "port": 4222,\n  "http_port": 8222,\n  "debug": true,\n  "authorization": { "token": "Kiste-Blatt-Truhe-31" }\n}\n' >$N; app_run --apply
  eq "nats: JSON" "0 1 1 0" "$(nats-server -t -c $N >/dev/null 2>&1; echo $?) $(grep -c '"debug": false,' $N) $(ss -H -lnt | grep -c '127.0.0.1:8222 ') $(has 'without a login')"
  apps_conf 'DATABASES_LOCAL_ONLY=(nats-server)'; app_run --apply; eq "nats: JSON, DATABASES_LOCAL_ONLY" 1 "$(ss -H -lnt | grep -c '127.0.0.1:4222 ')"
  "$FAKE/svc-do" stop $S; apps_stop
done
if [[ -s $HW/nats ]]; then
  apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(nats-server)'; cp "$HW/nats" /etc/nats-server.conf; chmod 644 /etc/nats-server.conf; svc nats-server
  app_run --apply; eq "nats: stock file: nothing to do" "0 0 1" "$(diff "$HW/nats" /etc/nats-server.conf | wc -l) $(grep -c 'REPORT' "$OUT") $(has 'NATS: no debug output')"
fi
apps_end
