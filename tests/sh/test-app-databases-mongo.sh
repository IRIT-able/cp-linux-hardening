#!/usr/bin/env bash
# lib/apps/databases.sh with the real MongoDB 7.0 and CouchDB 3 from their makers' package sources (Debian 12, Ubuntu
# 22.04 have neither): weak settings repaired, the login is switched on when there are accounts and nobody is cut off,
# the servers start and refuse strangers afterwards, a second run changes nothing. With FreeBSD's paths too.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
. /etc/os-release
R="debian bookworm main"; [[ $ID == ubuntu ]] && R="ubuntu jammy multiverse"
read -r D C P <<<"$R"
{ apt-get update -qq; apt-get install -y -qq gnupg curl python3
  curl -fsS -m 30 https://pgp.mongodb.com/server-7.0.asc | gpg --batch --dearmor -o /usr/share/keyrings/mongo.gpg &&
    echo "deb [signed-by=/usr/share/keyrings/mongo.gpg] https://repo.mongodb.org/apt/$D $C/mongodb-org/7.0 $P" >/etc/apt/sources.list.d/mongo.list
  curl -fsS -m 30 https://couchdb.apache.org/repo/keys.asc | gpg --batch --dearmor -o /usr/share/keyrings/couch.gpg &&
    echo "deb [signed-by=/usr/share/keyrings/couch.gpg] https://apache.jfrog.io/artifactory/couchdb-deb/ $C main" >/etc/apt/sources.list.d/couch.list
  printf 'couchdb couchdb/%s\n' 'mode select standalone' 'bindaddress string 127.0.0.1' 'cookie string Kiste-Blatt-Truhe-31' 'adminpass password Truhe-Wolke-88x' 'adminpass_again password Truhe-Wolke-88x' | debconf-set-selections
} >"$HW/apt0" 2>&1 </dev/null
as() { echo "setpriv --reuid=$1 --regid=$1 --init-groups ${*:2}"; }
runs() { ps -o user= -p "$(cat "$SD/pid/$1")" 2>/dev/null | tr -d ' '; }

# ---------- MongoDB ----------
apps_need mongod mongodb-org-server
cat >"$HW/m.py" <<'E'
# m.py COMMAND [KEY=TEXT ...]: one database command without a login; prints "ok" or the server's error code
import socket, struct, sys, time
def el(k, v):
    k = k.encode() + b"\0"
    if v == "1": return b"\x10" + k + struct.pack("<i", 1)
    if v.startswith("["): d = el("0", v[1:-1]); d = struct.pack("<i", len(d) + 5) + d + b"\0"; return b"\x04" + k + d
    v = v.encode() + b"\0"; return b"\x02" + k + struct.pack("<i", len(v)) + v
doc = b"".join(el(*a.split("=", 1)) for a in sys.argv[1:]) + el("$db", "admin")
doc = struct.pack("<i", len(doc) + 5) + doc + b"\0"
body = struct.pack("<iii", 1, 0, 2013) + b"\0" * 5 + doc
for i in range(40):   # it may listen a moment before it answers
    try:
        s = socket.create_connection(("127.0.0.1", 27017), 5); s.sendall(struct.pack("<i", len(body) + 4) + body); d = s.recv(65536)
        if d: break
    except OSError: pass
    time.sleep(0.5)
i = d.find(b"\x10code\0"); print(struct.unpack("<i", d[i + 6:i + 10])[0] if i >= 0 else "ok")
E
m() { python3 -I "$HW/m.py" "$@"; }
cp /etc/mongod.conf "$HW/mongod"
for sys in linux freebsd; do
  apps_env $sys databases; apps_conf 'REQUIRED_SERVICES=(mongodb)'
  M=/etc/mongod.conf; DB=/var/lib/mongodb; [[ $sys == freebsd ]] && { M=/usr/local/etc/mongodb.conf; DB=/var/db/mongodb; printf 'mongod_enable="YES"\nmongod_user="root"\n' >/etc/rc.conf; }
  rm -rf $DB; mkdir -p $DB; chown mongodb: $DB
  weak() { sed "s,dbPath:.*,dbPath: $DB,; s/^systemLog:/&\n  quiet: true/; s/logAppend: true/logAppend: false/; s/^#security:/$1/" "$HW/mongod" >$M; printf 'setParameter:\n  enableTestCommands: 1\n' >>$M; chmod 666 $M; }
  # the old one first has to give its data folder and port back
  svc mongod; svc_hook mongod "for i in {1..80}; do pgrep -x mongod >/dev/null || break; sleep 0.5; done; $(as mongodb mongod --config $M) >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in {1..60}; do ss -H -lnt | grep -q ':27017 ' && exit 0; kill -0 \$! || exit 1; sleep 0.5; done; exit 1"
  # nobody has an account: a login would shut everybody out
  weak 'security:\n  authorization: disabled'; "$FAKE/svc-do" restart mongod; eq "mongod: the weak one lets anybody in" ok "$(m listDatabases=1)"
  app_run --apply; eq "mongod: no accounts: left and reported" "disabled 1" "$(app_v authorization $M) $(has 'it has no accounts yet')"
  eq "mongod: the rest is repaired" "false true false" "$(app_v quiet $M) $(app_v logAppend $M) $(app_v enableTestCommands $M)"
  eq "mongod: nobody else changes the settings" "644" "$(/usr/bin/stat -c %a $M)"
  eq "mongod: account made for the test" ok "$(m createUser=boss pwd=Truhe-Wolke-88x 'roles=[root]')"
  # a program without a login
  mkdir -p /srv/shop; echo 'const url = "mongodb://localhost:27017/shop";' >/srv/shop/app.js; app_run --apply
  eq "mongod: a program without a login: left and reported" "disabled 1" "$(app_v authorization $M) $(has '/srv/shop/app.js connects without a login')"
  rm /srv/shop/app.js; echo 'db = MongoClient("localhost", 27017).shop' >/srv/shop/app.py; app_run --apply; eq "mongod: a script with a host name only" "disabled 1" "$(app_v authorization $M) $(has '/srv/shop/app.py connects without a login')"
  rm /srv/shop/app.py; echo 'MONGO_HOST=localhost' >/srv/shop/.env; app_run --apply; eq "mongod: settings with a host name only" "disabled 1" "$(app_v authorization $M) $(has '/srv/shop/.env connects without a login')"
  echo 'MONGO_PASSWORD=pw' >>/srv/shop/.env
  echo 'const url = "mongodb://shop:pw@localhost:27017/shop";' >/srv/shop/app.js
  weak 'security:\n  authorization: disabled\n  transitionToAuth: true'; : >"$SD/calls"; app_cycle $M
  eq "mongod: accounts and nobody cut off: a login" "enabled false" "$(app_v authorization $M) $(app_v transitionToAuth $M)"
  eq "mongod: it runs and refuses strangers" "mongodb 13" "$(runs mongod) $(m listDatabases=1)"
  [[ $sys == freebsd ]] && eq "mongod: not root in rc.conf" 1 "$(grep -c '^mongod_user="mongodb"' /etc/rc.conf)"
  # other spellings: dotted, never written, the old format
  printf 'security.authorization: disabled\nstorage.dbPath: %s\nnet.port: 27017\nnet.bindIp: 0.0.0.0\n' $DB >$M; "$FAKE/svc-do" restart mongod
  apps_conf 'UFW_ALLOW=("27017/tcp")' 'FW_ALLOW=("27017/tcp")'; app_run --apply; eq "mongod: other machines use it: left and reported" "1 1" "$(grep -c '^security.authorization: disabled' $M) $(has 'the config opens port 27017 for other machines')"
  apps_conf 'UFW_ALLOW=()' 'FW_ALLOW=()'; app_run --apply
  eq "mongod: dotted keys" "1 13" "$(grep -c '^security.authorization: enabled' $M) $(m listDatabases=1)"; eq "mongod: open address reported" 1 "$(has 'MongoDB listens on 0.0.0.0 port 27017')"
  apps_conf 'DATABASES_LOCAL_ONLY=(mongod)'; app_run --apply; eq "mongod: DATABASES_LOCAL_ONLY" 1 "$(grep -c '^net.bindIp: 127.0.0.1' $M)"
  weak '#security:'; "$FAKE/svc-do" restart mongod; app_run --apply; eq "mongod: login never set: set" "enabled 13" "$(app_v authorization $M) $(m listDatabases=1)"
  printf 'dbpath = %s\nnoauth = true\nbind_ip = 127.0.0.1\n' $DB >$M; "$FAKE/svc-do" restart mongod; app_run --apply; eq "mongod: old format" "true 0 13" "$(app_v auth $M) $(grep -c "^noauth" $M) $(m listDatabases=1)"
  # a replica set needs a key file first
  weak 'replication:\n  replSetName: rs0'; "$FAKE/svc-do" restart mongod; app_run --apply; eq "mongod: replica set without a key file: reported" "1 0" "$(has 'belongs to a replica set') $(grep -c '^  authorization: enabled' $M)"
  "$FAKE/svc-do" stop mongod; apps_stop; sleep 1
done
rm -rf /srv/shop
apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(mongod)'; cp "$HW/mongod" /etc/mongod.conf; chmod 644 /etc/mongod.conf; svc mongod; app_run --apply
eq "mongod: stock file: unchanged" "" "$(diff "$HW/mongod" /etc/mongod.conf)"

# ---------- CouchDB ----------
apps_need /opt/couchdb/bin/couchdb couchdb
eq "couchdb: the package leaves the administrator's file open" "644" "$(/usr/bin/stat -c %a /opt/couchdb/etc/local.d/10-admins.ini)"
cp -a /opt/couchdb/etc "$HW/couch"
apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(couchdb)'; E=/opt/couchdb/etc
q() { curl -s -m 10 -o /dev/null -w '%{http_code}' "${@:2}" "http://127.0.0.1:5984$1"; }
svc couchdb; svc_hook couchdb "for i in {1..100}; do pgrep -u couchdb beam >/dev/null || break; sleep 0.2; done; export HOME=/opt/couchdb; $(as couchdb /opt/couchdb/bin/couchdb) >>/tmp/couch.log 2>&1 & echo \$! >\$PIDFILE; for i in {1..120}; do curl -s -o /dev/null http://127.0.0.1:5984/_up && exit 0; kill -0 \$! || exit 1; sleep 0.5; done; exit 1"
printf '[couchdb]\ndefault_security = everyone\nusers_db_security_editable = true\n[chttpd_auth]\nusers_db_public = true\nsecret = secret\n[log]\nlevel = none\n[chttpd]\nenable_cors = true\n[cors]\norigins = *\n[ssl]\ntls_versions = [tlsv1, '"'tlsv1.1', 'tlsv1.2'"']\n[admins]\nhelper = helper1\n' >$E/local.d/50-site.ini
# (With "monster", the cookie of old versions, 3.2.2 and later do not start at all.)
sed -i "s/^-setcookie .*/-setcookie couchdb/" $E/vm.args; sed -i 's/^-kernel inet_dist_use_interface.*/-kernel inet_dist_use_interface {0,0,0,0}/' $E/vm.args; chmod 644 $E/vm.args $E/local.d/*; chown couchdb: $E/local.d/*
"$FAKE/svc-do" restart couchdb; eq "couchdb: the weak one runs" 200 "$(q /_up)"; [[ $(q /_up) == 200 ]] || tail -5 /tmp/couch.log | cut -c1-300
app_run --audit; eq "couchdb: weak administrator password: told (it is a hash once CouchDB has started)" "$(grep -c '^helper = helper1' $E/local.d/50-site.ini)" "$(has "administrator 'helper' has a weak password")"
app_cycle $E/local.d/50-site.ini $E/local.d/10-admins.ini $E/vm.args $E/default.ini $E/local.ini
f=$E/local.d/50-site.ini
eq "couchdb: new databases closed, accounts not public, a log" "admin_only false false info" "$(app_v default_security $f) $(app_v users_db_security_editable $f) $(app_v users_db_public $f) $(app_v level $f)"
eq "couchdb: TLS" "['tlsv1.2', 'tlsv1.3']" "$(app_v tls_versions $f)"
eq "couchdb: cookie of its own, node port only here" "1 0 1" "$(grep -c '^-setcookie secret_' $E/vm.args) $(grep -c -- '-setcookie couchdb' $E/vm.args) $(grep -c '^-kernel inet_dist_use_interface {127,0,0,1}' $E/vm.args)"
eq "couchdb: session secret changed and not shown" "24 0" "$(app_v secret $f | tr -d '\n' | wc -c) $(cat "$OUT" "$LOG" | grep -cF -e "$(app_v secret $f)" -e "$(sed -n 's/^-setcookie //p' $E/vm.args)" -e Truhe)"
eq "couchdb: settings private" "640 640 640" "$(for x in $f $E/local.d/10-admins.ini $E/vm.args; do /usr/bin/stat -c %a $x; done | paste -sd' ')"
eq "couchdb: it runs, the administrator still logs in, strangers create nothing" "couchdb 200 201 401" "$(runs couchdb) $(q /_all_dbs -u admin:Truhe-Wolke-88x) $(q /shop -X PUT -u admin:Truhe-Wolke-88x) $(q /other -X PUT)"
eq "couchdb: a new database is closed" 401 "$(q /shop)"
eq "couchdb: web pages from anywhere: reported" 1 "$(has 'web pages from anywhere may use it')"
apps_conf 'COUCHDB_REQUIRE_LOGIN="yes"'; app_run --apply; eq "couchdb: COUCHDB_REQUIRE_LOGIN" "401 200" "$(q /) $(q / -u admin:Truhe-Wolke-88x)"
"$FAKE/svc-do" stop couchdb; apps_stop
# the package's own files: the open administrator file
rm -rf /opt/couchdb/etc; cp -a "$HW/couch" /opt/couchdb/etc; apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(couchdb)'; svc couchdb; app_run --apply
eq "couchdb: stock files: settings unchanged" "" "$(diff -r "$HW/couch" /opt/couchdb/etc | grep '^[<>]')"
# FreeBSD: its paths, the Linux program is not started
apps_env freebsd databases; apps_conf 'REQUIRED_SERVICES=(couchdb3)'; mkdir -p /usr/local/libexec/couchdb3/{bin,etc} /usr/local/etc/couchdb3; touch /usr/local/libexec/couchdb3/bin/couchdb; cp "$HW/couch/default.ini" /usr/local/libexec/couchdb3/etc/
printf '[couchdb]\ndefault_security = everyone\n[admins]\nadmin = admin\n' >/usr/local/etc/couchdb3/local.ini; printf -- '-name couchdb@127.0.0.1\n' >/usr/local/etc/couchdb3/vm.args; chown couchdb: /usr/local/etc/couchdb3/*; svc couchdb3; mv /opt/couchdb /opt/couchdb.off
app_cycle /usr/local/etc/couchdb3/local.ini /usr/local/etc/couchdb3/vm.args
eq "couchdb on FreeBSD" "admin_only 640 couchdb:couchdb 1" "$(app_v default_security /usr/local/etc/couchdb3/local.ini) $(mode /usr/local/etc/couchdb3/local.ini) $(has "administrator 'admin' has a weak password")"
apps_end
