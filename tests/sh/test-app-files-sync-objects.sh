#!/usr/bin/env bash
# lib/apps/files-sync.sh, SFTPGo and MinIO, with the real programs (neither is in Debian or Ubuntu: SFTPGo comes from the apt
# repository of its project, MinIO from Alpine's packages): weak settings are repaired on a stand-in Linux and FreeBSD, both start and answer afterwards.
# A part whose program cannot be fetched is skipped with a message.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need curl curl ca-certificates; apps_need xz xz-utils; apps_need python3 python3; apps_need openssl openssl; apps_need /lib/ld-musl-x86_64.so.1 musl; mkdir -p "$HW/dl"
get() { curl -ksS -m 10 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
jv() { python3 -c 'import json,sys
v = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("/"): v = v[int(k)] if isinstance(v, list) else v[k]
print(json.dumps(v))' "$1" "$2"; }
printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/qa-hook; chmod 755 /usr/local/bin/qa-hook

# ---------- SFTPGo ----------
. /etc/os-release; apps_need gpg gpg; R=https://oss.sftpgo.com/apt
curl -sSf -m 30 $R/gpg.key 2>"$HW/e" | gpg --dearmor >/usr/share/keyrings/sftpgo.gpg 2>/dev/null; echo "deb [signed-by=/usr/share/keyrings/sftpgo.gpg] $R $VERSION_CODENAME main" >/etc/apt/sources.list.d/sftpgo.list
{ apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sftpgo; } >>"$HW/e" 2>&1 </dev/null; rm -f /etc/apt/sources.list.d/sftpgo.list
if [[ -f /etc/sftpgo/sftpgo.json ]] && sftpgo --version >/dev/null 2>>"$HW/e"; then
  cp /etc/sftpgo/sftpgo.json "$HW/dl/sftpgo.json"
  weak_sftpgo() { # settings file, folder of its data
    python3 - "$HW/dl/sftpgo.json" "$1" "$2" <<'P'
import json, sys
c = json.load(open(sys.argv[1])); d = sys.argv[3]
c["common"]["actions"] = {"execute_on": ["upload"], "execute_sync": [], "hook": "/usr/local/bin/qa-hook"}
c["sftpd"]["keyboard_interactive_auth_hook"] = "/usr/local/bin/qa-hook"; c["data_provider"]["create_default_admin"] = True; c["telemetry"]["min_tls_version"] = 10
c["common"]["post_connect_hook"] = "http://127.0.0.1:9/hook"; c["common"]["umask"] = "000"
c["common"].setdefault("event_manager", {})["enabled_commands"] = ["/bin/sh", "/usr/bin/sha256sum", "/usr/local/bin/qa-hook"]
c["sftpd"].update(max_auth_tries=-1, ciphers=["aes256-ctr", "arcfour", "aes128-cbc"], macs=["hmac-sha1"], kex_algorithms=["diffie-hellman-group1-sha1", "curve25519-sha256"])
c["ftpd"]["bindings"][0].update(port=2121, debug=True, min_tls_version=10, passive_connections_security=1, active_connections_security=1)
c["httpd"]["bindings"][0]["min_tls_version"] = 11; c["httpd"]["bindings"][0]["address"] = ""
c["httpd"].update(templates_path="/usr/share/sftpgo/templates", static_files_path="/usr/share/sftpgo/static", openapi_path="/usr/share/sftpgo/openapi")
c["smtp"]["debug"] = 1; c["smtp"]["templates_path"] = "/usr/share/sftpgo/templates"
c["telemetry"].update(bind_port=10000, bind_address="", enable_profiler=True); c["data_provider"]["name"] = d + "/sftpgo.db"; c["data_provider"]["password_hashing"]["bcrypt_options"]["cost"] = 4
json.dump(c, open(sys.argv[2], "w"), indent=2)
P
    chmod 644 "$1"; }
  for sys in linux freebsd; do
    apps_env $sys files-sync; apps_conf 'REQUIRED_SERVICES=(sftpgo)'
    if [[ $sys == linux ]]; then D=/etc/sftpgo C=$D/sftpgo.json; mkdir -p $D/env.d; printf 'SFTPGO_DEFAULT_ADMIN_PASSWORD=qa-Pfirsich-1\nSFTPGO_COMMON__ACTIONS__HOOK=/usr/local/bin/qa-hook\n' >$D/sftpgo.env; mkdir -p /etc/systemd/system/sftpgo.service.d; printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/sftpgo.service.d/override.conf
    else D=/var/db/sftpgo C=/usr/local/etc/sftpgo.json; mkdir -p $D /usr/local/etc; printf 'sftpgo_enable="YES"\nsftpgo_user="root"\n' >/etc/rc.conf; _stand_in pkg 'echo /usr/bin/sha256sum'; fi
    weak_sftpgo $C $D; : >$D/old; chown -R sftpgo $D; [[ $sys == freebsd ]] && chown root $D/old; chown root $C
    svc sftpgo; svc_hook sftpgo "for i in 1 2 3 4 5 6; do ss -H -lnt | grep -q ':8080 ' || break; sleep 0.5; done; SFTPGO_DEFAULT_ADMIN_USERNAME=admin SFTPGO_DEFAULT_ADMIN_PASSWORD=password setpriv --reuid sftpgo --regid sftpgo --clear-groups sftpgo serve --config-dir $D --config-file $C --log-file-path /tmp/sftpgo.log >/tmp/sftpgo.out 2>&1 & echo \$! >\$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10; do ss -H -lnt | grep -q ':8080 ' && break; sleep 0.5; done; kill -0 \$!"
    "$FAKE/svc-do" restart sftpgo; eq "the weak server runs, with profiling pages" 200 "$(get http://127.0.0.1:10000/debug/pprof/)"
    adm() { get -u "admin:$1" http://127.0.0.1:8080/api/v2/token; }; rm -f "$HW/state/cp-state/generated-passwords.txt"
    eq "the well-known password administers it" 200 "$(adm password)"
    app_cycle $C $D/sftpgo.env /etc/rc.conf /etc/systemd/system/sftpgo.service.d/override.conf
    [[ $sys == linux ]] && eq "the package's account again, not root" 0 "$(grep -c '^User=root' /etc/systemd/system/sftpgo.service.d/override.conf)"
    pw=$(sed -n 's/.*SFTPGo admin://p' "$HW/state/cp-state/generated-passwords.txt" 2>/dev/null)
    eq "the administrator has a new password, written down once, not shown" "401 200 24 0" "$(adm password) $(adm "$pw") ${#pw} $(cat "$OUT" "$LOG" | grep -cF -- "${pw:-none}")"
    eq "a program that decides who gets in stays and is reported" '"/usr/local/bin/qa-hook" 1' "$(jv $C sftpd/keyboard_interactive_auth_hook) $(has 'logins are decided by /usr/local/bin/qa-hook')"
    eq "no foreign hook; a web address stays and is reported" '"" "http://127.0.0.1:9/hook" 1' "$(jv $C common/actions/hook) $(jv $C common/post_connect_hook) $(has 'post_connect_hook is http://127.0.0.1:9/hook')"
    eq "no shell for administrators, a program of a package stays" '["/usr/bin/sha256sum"]' "$(jv $C common/event_manager/enabled_commands)"
    eq "SSH" '6 ["aes256-ctr"] [] ["curve25519-sha256"]' "$(jv $C sftpd/max_auth_tries) $(jv $C sftpd/ciphers) $(jv $C sftpd/macs) $(jv $C sftpd/kex_algorithms)"
    eq "FTP, metrics" "12 false 12 0 0" "$(jv $C telemetry/min_tls_version) $(jv $C ftpd/bindings/0/debug) $(jv $C ftpd/bindings/0/min_tls_version) $(jv $C ftpd/bindings/0/passive_connections_security) $(jv $C ftpd/bindings/0/active_connections_security)"
    eq "passwords, debug, umask" '50 50 10 0 false "022"' "$(jv $C data_provider/password_validation/admins/min_entropy) $(jv $C data_provider/password_validation/users/min_entropy) $(jv $C data_provider/password_hashing/bcrypt_options/cost) $(jv $C smtp/debug) $(jv $C telemetry/enable_profiler) $(jv $C common/umask)"
    eq "ports kept, open metrics reported" '2121 8080 10000 1' "$(jv $C ftpd/bindings/0/port) $(jv $C httpd/bindings/0/port) $(jv $C telemetry/bind_port) $(has 'the metrics on port 10000')"
    eq "private" "640 $([[ $sys == linux ]] && echo sftpgo || echo root):sftpgo" "$(mode $C)"; [[ $sys == linux ]] && eq "the file with variables too; one that brings the hook back is told" "640 sftpgo 1" "$(/usr/bin/stat -c '%a %U' $D/sftpgo.env) $(has 'so check them by hand or take them out: SFTPGO_COMMON__ACTIONS__HOOK')"
    [[ $sys == freebsd ]] && eq "not root, its files are its own" "1 sftpgo" "$(grep -c '^sftpgo_user="sftpgo"' /etc/rc.conf) $(/usr/bin/stat -c %U $D/old)"
    eq "it runs: web page, no profiling, health" "200 404 200" "$(get -L http://127.0.0.1:8080/web/admin/login) $(get http://127.0.0.1:10000/debug/pprof/) $(get http://127.0.0.1:10000/healthz)"
    eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -c Pfirsich)"
    # it runs as root again, and a user's folder outside its own belongs to root
    t=$(curl -sS -u "admin:$pw" http://127.0.0.1:8080/api/v2/token | sed 's/.*"access_token":"//; s/".*//'); rm -rf /srv/qaup; mkdir -p /srv/qaup
    curl -sS -o /dev/null -H "Authorization: Bearer $t" -H 'Content-Type: application/json' -d '{"username":"qav","password":"Qa-Birne-4711-lang","status":1,"home_dir":"/srv/qaup","permissions":{"/":["*"]}}' http://127.0.0.1:8080/api/v2/users
    if [[ $sys == linux ]]; then U=/etc/systemd/system/sftpgo.service.d/override.conf; printf '[Service]\nUser=root\n' >$U; else U=/etc/rc.conf; sed -i 's/^sftpgo_user=.*/sftpgo_user="root"/' $U; fi
    app_run --apply; eq "users' folders that belong to root: told, the account stays" "1 1" "$(has 'folders of its users belong to root (/srv/qaup)') $(grep -ciE 'user="?root' $U)"
    chown sftpgo /srv/qaup; app_run --audit; eq "folders that are its own: the account changes" "1" "$(has 'runs as root -> sftpgo')"
    # nobody is administrator yet
    "$FAKE/svc-do" stop sftpgo; apps_stop; sleep 0.5; rm -f $D/sftpgo.db; sed -i 's/"create_default_admin": true/"create_default_admin": false/' $C; "$FAKE/svc-do" restart sftpgo; app_run --audit
    eq "the page for the first administrator is open: reported" 1 "$(has 'there is no administrator yet')"
    # the program's own sample
    cp "$HW/dl/sftpgo.json" $C; chown root:sftpgo $C; chmod 640 $C; app_run --apply
    eq "sample settings: only the password rules are new" 2 "$(diff <(sed -e '$a\' "$HW/dl/sftpgo.json") $C | grep -c '^>')"
    "$FAKE/svc-do" stop sftpgo; apps_stop; sleep 0.5
  done
  apps_env linux files-sync; app_run --audit; eq "not required: not reviewed" 1 "$(has 'SFTPGo is installed but not in REQUIRED_SERVICES')"
else echo "SKIP SFTPGo could not be fetched: $(tail -1 "$HW/e")"; fi

# ---------- MinIO ----------
# The curl of Ubuntu 22.04 signs in a way S3 servers refuse.
cat >"$HW/sign.py" <<'P'
import datetime, hashlib, hmac, sys, urllib.error, urllib.parse, urllib.request
region, name, password, method, url = sys.argv[1:]
u = urllib.parse.urlsplit(url); now = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ"); day = now[:8]
empty = hashlib.sha256(b"").hexdigest(); names = "host;x-amz-content-sha256;x-amz-date"
request = "\n".join([method, u.path or "/", "", "host:" + u.netloc, "x-amz-content-sha256:" + empty, "x-amz-date:" + now, "", names, empty])
scope = "/".join([day, region, "s3", "aws4_request"])
text = "\n".join(["AWS4-HMAC-SHA256", now, scope, hashlib.sha256(request.encode()).hexdigest()])
key = ("AWS4" + password).encode()
for part in (day, region, "s3", "aws4_request"): key = hmac.new(key, part.encode(), hashlib.sha256).digest()
sign = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
head = {"x-amz-content-sha256": empty, "x-amz-date": now, "Authorization": "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (name, scope, names, sign)}
try: print(urllib.request.urlopen(urllib.request.Request(url, method=method, headers=head), timeout=10).status)
except urllib.error.HTTPError as e: print(e.code)
except Exception: print("000")
P
A=https://dl-cdn.alpinelinux.org/alpine/edge/community/x86_64
curl -sSf -m 20 $A/ 2>"$HW/e" | grep -oE 'href="minio-(client-)?0[^"]*\.apk"' | cut -d'"' -f2 | while read -r p; do curl -sSf -m 40 "$A/$p" 2>>"$HW/e" | tar -xz -C "$HW/dl" 2>/dev/null; done
MC=$(ls "$HW"/dl/usr/bin/mc* 2>/dev/null | head -1); export MC_CONFIG_DIR=$HW/mc
if [[ -x $HW/dl/usr/bin/minio ]] && "$HW/dl/usr/bin/minio" --version >/dev/null 2>&1; then
  mv "$HW/dl/usr/bin/minio" /usr/local/bin/minio; id minio-user >/dev/null 2>&1 || useradd -r minio-user; id minio >/dev/null 2>&1 || useradd -r minio
  for sys in linux freebsd; do
    apps_env $sys files-sync; apps_conf 'REQUIRED_SERVICES=(minio)'; rm -rf /srv/qaminio "$HW/state/cp-state/generated-passwords.txt" /etc/rc.conf.d/minio; mkdir -p /srv/qaminio
    if [[ $sys == linux ]]; then U=minio-user F=/etc/default/minio; mkdir -p /etc/systemd/system/minio.service.d; printf '[Service]\nUser=minio-user\nGroup=minio-user\nEnvironmentFile=-/etc/default/minio\nExecStart=/usr/local/bin/minio server $MINIO_OPTS $MINIO_VOLUMES\n' >/lib/systemd/system/minio.service
      printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/minio.service.d/override.conf
      printf 'MINIO_VOLUMES="/srv/qaminio"\nMINIO_OPTS="--address :9000 --console-address :9001"\nMINIO_ROOT_USER=minioadmin\nMINIO_ROOT_PASSWORD=minioadmin\nMINIO_PROMETHEUS_AUTH_TYPE="public"\nMINIO_IDENTITY_TLS_SKIP_VERIFY=on\nMINIO_IDENTITY_LDAP_TLS_SKIP_VERIFY=on\n' >$F; chmod 644 $F
      run='set -a; . /etc/default/minio; set +a; exec minio server $MINIO_OPTS $MINIO_VOLUMES'
    else U=minio F=/etc/rc.conf.d/minio; printf 'minio_enable="YES"\nminio_disks="/srv/qaminio"\nminio_console_address=":9001"\nminio_user="root"\nminio_env="MINIO_PROMETHEUS_AUTH_TYPE=public MINIO_REGION=qa"\n' >/etc/rc.conf
      run='minio_root_user=minioadmin minio_root_password=minioadmin; . /etc/rc.conf; [ -f /etc/rc.conf.d/minio ] && . /etc/rc.conf.d/minio; export MINIO_ROOT_USER=$minio_root_user MINIO_ROOT_PASSWORD=$minio_root_password; exec env $minio_env minio server --address :9000 --console-address :9001 $minio_disks'; fi
    region=$([[ $sys == freebsd ]] && echo qa || echo us-east-1)
    # a signed request, so that the login itself is tested
    signed() { python3 "$HW/sign.py" "$region" "$@"; }   # NAME PASSWORD METHOD URL -> the HTTP status code
    svc minio; svc_hook minio "for i in 1 2 3 4 5 6; do ss -H -lnt | grep -q ':9000 ' || break; sleep 0.5; done; ($run) >/tmp/minio.log 2>&1 & echo \$! >\$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do curl -sf -m 2 -o /dev/null http://127.0.0.1:9000/minio/health/live && break; sleep 0.5; done; kill -0 \$!"
    "$FAKE/svc-do" restart minio
    eq "the weak server takes the well-known password and shows its metrics" "200 200" "$(signed minioadmin minioadmin PUT http://127.0.0.1:9000/qabucket) $(get http://127.0.0.1:9000/minio/v2/metrics/cluster)"
    "$MC" alias set qa http://127.0.0.1:9000 minioadmin minioadmin >/dev/null 2>&1 </dev/null; "$MC" anonymous set download qa/qabucket >/dev/null 2>&1 </dev/null
    eq "strangers list the bucket" 200 "$(get http://127.0.0.1:9000/qabucket/)"
    mkdir -p /root/.aws; printf '[default]\naws_secret_access_key = minioadmin\n' >/root/.aws/credentials
    app_cycle $F /etc/rc.conf /etc/systemd/system/minio.service.d/override.conf
    eq "a client that still has the old password is named" 1 "$(has 'the old default password, give them the new one: /root/.aws/credentials')"
    pw=$(sed -n 's/.*MinIO minioadmin://p' "$HW/state/cp-state/generated-passwords.txt" 2>/dev/null | tail -1)
    eq "a new password, written down, not shown" "24 0" "${#pw} $(cat "$OUT" "$LOG" | grep -cF -- "${pw:-none}")"
    eq "the old password is refused, the new one works, the bucket is there" "403 200" "$(signed minioadmin minioadmin GET http://127.0.0.1:9000/) $(signed minioadmin "$pw" GET http://127.0.0.1:9000/qabucket)"
    eq "metrics need a token" 403 "$(get http://127.0.0.1:9000/minio/v2/metrics/cluster)"
    eq "a bucket open to strangers is reported" 1 "$(has "everyone can list the bucket 'qabucket'")"
    eq "the password's file is private" "640 root:root" "$(mode $F)"
    if [[ $sys == linux ]]; then eq "not root any more" 0 "$(grep -c '^User=root' /etc/systemd/system/minio.service.d/override.conf)"; eq "certificates checked; that of an LDAP server only told" "0 1 1" "$(grep -c '^MINIO_IDENTITY_TLS' $F) $(grep -c '^MINIO_IDENTITY_LDAP_TLS' $F) $(has "the LDAP server's certificate is not checked")"
    else eq "not root any more, other settings kept" 'minio 1' "$(sed -n 's/^minio_user="\(.*\)"/\1/p' /etc/rc.conf) $(grep -c '^minio_env="MINIO_REGION=qa"' /etc/rc.conf)"; eq "no password in the file everyone reads" 0 "$(grep -c "^minio_root_password" /etc/rc.conf)"; fi
    eq "its files are its own" "$U" "$(/usr/bin/stat -c %U /srv/qaminio/.minio.sys)"
    # the README's password, and one that is only weak
    apps_conf 'MINIO_ROOT_PASSWORD="Qa Birne 4711"'; app_run --apply; eq "the config's password works" 200 "$(signed minioadmin 'Qa Birne 4711' GET http://127.0.0.1:9000/qabucket)"; eq "it is not shown" 0 "$(cat "$OUT" "$LOG" | grep -c Birne)"
    "$FAKE/svc-do" stop minio; apps_stop; sleep 0.5
  done
  # a password in the unit itself; a unit that names another settings file and no account
  apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(minio)'; rm -rf /etc/systemd/system/minio.service.d /etc/default/minio; printf '[Service]\nEnvironment="MINIO_ROOT_PASSWORD=qa-Pfirsich-22"\nEnvironmentFile=/etc/minio.env\nExecStart=/usr/local/bin/minio server /srv/qaminio\n' >/etc/systemd/system/minio.service; echo 'MINIO_PROMETHEUS_AUTH_TYPE=public' >/etc/minio.env; svc minio; app_run --apply
  eq "password in the unit, no account: reported; the settings file it names is used" "1 1 0 0" "$(has "password is in /etc/systemd/system/minio.service, which") $(has 'names no account') $(grep -c '^MINIO' /etc/minio.env) $(grep -c ROOT_PASSWORD /etc/minio.env)"; 
  printf '[Service]\nEnvironment="MINIO_ROOT_USER=qaboss"\nEnvironmentFile=/etc/minio.env\nUser=minio-user\nExecStart=/usr/local/bin/minio server /srv/qaminio\n' >/etc/systemd/system/minio.service; echo 'MINIO_ROOT_PASSWORD=minioadmin' >/etc/minio.env; svc minio; app_run --apply
  eq "a name in the unit stays, only the password is new" "0 0 1" "$(grep -c '^MINIO_ROOT_USER' /etc/minio.env) $(grep -c '=minioadmin' /etc/minio.env) $(grep -c 'MinIO qaboss:' "$HW/state/cp-state/generated-passwords.txt")"; rm -f /etc/systemd/system/minio.service /etc/minio.env

  # nothing said about the login: MinIO takes its default one, and does not start with a password but no name
  apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(minio)'; printf 'MINIO_VOLUMES="/srv/qaminio"\nMINIO_OPTS="--address :9000"\n' >/etc/default/minio; rm -f "$HW/state/cp-state/generated-passwords.txt" /root/.aws/credentials; region=us-east-1
  svc minio; svc_hook minio "for i in 1 2 3 4 5 6; do ss -H -lnt | grep -q ':9000 ' || break; sleep 0.5; done; (set -a; . /etc/default/minio; set +a; exec minio server \$MINIO_OPTS \$MINIO_VOLUMES) >/tmp/minio.log 2>&1 & echo \$! >\$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do curl -sf -m 2 -o /dev/null http://127.0.0.1:9000/minio/health/live && break; sleep 0.5; done; kill -0 \$!"
  "$FAKE/svc-do" restart minio; eq "no login in the settings: the default one works" 200 "$(signed minioadmin minioadmin GET http://127.0.0.1:9000/)"
  app_cycle /etc/default/minio; pw=$(sed -n 's/.*MinIO minioadmin://p' "$HW/state/cp-state/generated-passwords.txt" 2>/dev/null | tail -1)
  eq "afterwards only the new one does" "403 200 1" "$(signed minioadmin minioadmin GET http://127.0.0.1:9000/) $(signed minioadmin "$pw" GET http://127.0.0.1:9000/qabucket) $(grep -c '^MINIO_ROOT_USER=' /etc/default/minio)"
  # the login in files of its own (MINIO_ROOT_PASSWORD_FILE), which win over everything else
  F=/etc/default/minio G="$HW/state/cp-state/generated-passwords.txt"; rm -f "$G"; echo qaboss >/etc/qa-mu; echo qa-Pfirsich-22 >/etc/qa-mp; chmod 644 /etc/qa-mp
  printf 'MINIO_VOLUMES="/srv/qaminio"\nMINIO_OPTS="--address :9000"\nMINIO_ROOT_USER_FILE=/etc/qa-mu\nMINIO_ROOT_PASSWORD_FILE=/etc/qa-mp\n' >$F; "$FAKE/svc-do" restart minio; app_run --apply
  eq "a password in a file of its own: no new one, and it is private" "0 0 200 640" "$(grep -c '^MINIO_ROOT_PASSWORD=' $F) $(ls "$G" 2>/dev/null | wc -l) $(signed qaboss qa-Pfirsich-22 GET http://127.0.0.1:9000/) $(/usr/bin/stat -c %a /etc/qa-mp)"
  echo minioadmin >/etc/qa-mp; app_run --apply; eq "the default password in such a file: told" "1 0" "$(has "'qaboss' is well known or weak - write a new one into /etc/qa-mp") $(cat "$OUT" "$LOG" | grep -c minioadmin)"
  # a second settings file, which wins over both
  echo qa-Pfirsich-33 >/etc/qa-mp
  printf 'MINIO_VOLUMES="/srv/qaminio"\nMINIO_OPTS="--address :9000"\nMINIO_ROOT_PASSWORD_FILE=/etc/qa-mp\nMINIO_CONFIG_ENV_FILE=/etc/qa-minio.cfg\n' >$F; printf 'MINIO_ROOT_USER=qaboss\nMINIO_ROOT_PASSWORD=minioadmin\nMINIO_PROMETHEUS_AUTH_TYPE=public\n' >/etc/qa-minio.cfg; "$FAKE/svc-do" restart minio
  eq "before: the default password of the second file works" 200 "$(signed qaboss minioadmin GET http://127.0.0.1:9000/)"; : >"$SD/calls"; app_cycle $F /etc/qa-minio.cfg; pw=$(sed -n 's/.*MinIO qaboss://p' "$G" 2>/dev/null | tail -1)
  eq "it is corrected in the second file" "403 200 403 640 minio-user" "$(signed qaboss minioadmin GET http://127.0.0.1:9000/) $(signed qaboss "$pw" GET http://127.0.0.1:9000/) $(get http://127.0.0.1:9000/minio/v2/metrics/cluster) $(/usr/bin/stat -c '%a %G' /etc/qa-minio.cfg)"
  # monitoring here that has no token
  mkdir -p /etc/prometheus; printf 'scrape_configs:\n  - job_name: files\n    metrics_path: /minio/v2/metrics/cluster\n' >/etc/prometheus/prometheus.yml; echo MINIO_PROMETHEUS_AUTH_TYPE=public >>$F; app_run --apply
  eq "monitoring without a token keeps its metrics, told" "1 1" "$(grep -c '^MINIO_PROM.*public' $F) $(has 'without a token (/etc/prometheus/prometheus.yml)')"; rm -rf /etc/prometheus
  # certificates in root's home: another account would go on without encryption
  mkdir -p /root/.minio/certs; openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=qa -addext subjectAltName=IP:127.0.0.1 -keyout /root/.minio/certs/private.key -out /root/.minio/certs/public.crt 2>/dev/null
  mkdir -p /etc/systemd/system/minio.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/minio.service.d/override.conf; "$FAKE/svc-do" restart minio; app_run --apply
  eq "root's certificates: the account stays, told; no word about missing encryption" "1 1 0 200" "$(grep -c '^User=root' /etc/systemd/system/minio.service.d/override.conf) $(has 'has its certificates in /root/.minio/certs') $(has 'travel unencrypted') $(get https://127.0.0.1:9000/minio/health/live)"
  rm -rf /root/.minio /etc/systemd/system/minio.service.d /etc/qa-m*
  "$FAKE/svc-do" stop minio; apps_stop; sleep 0.5

  # another program knows the default login: only a report
  apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(minio)'; printf 'MINIO_VOLUMES="/srv/qaminio"\nMINIO_ROOT_PASSWORD=minioadmin\n' >/etc/default/minio; mkdir -p /etc/qaapp; echo 'secret_key = minioadmin' >/etc/qaapp/s3.conf; svc minio; app_run --apply
  eq "default password in use elsewhere: reported" "1 1" "$(grep -c '=minioadmin' /etc/default/minio) $(has 'these settings use it: /etc/qaapp/s3.conf')"
else echo "SKIP MinIO could not be fetched: $(tail -1 "$HW/e")"; fi
apps_end
