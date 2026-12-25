#!/usr/bin/env bash
# 50-services.sh: uWSGI app files (uwsgi_ini_stream). uid/gid root become www-data, a raw-protocol TCP socket for other
# machines beside the http-socket and the stats server move to 127.0.0.1, disable-logging (also without a value) goes
# back to false, a pythonpath in /var/tmp and an attach-daemon that looks like a backdoor are commented out. Sockets
# of this machine, shared-socket, packaged programs in every option's syntax and the app's own workers stay. The real
# uWSGI (and nginx, when it is installed) still serves the app with the result, the app folder keeps group write, a
# stopped uWSGI is not started, and an app that does not come back gets its file back through the symlink. Runs as
# root in a container with uwsgi installed (systemctl is a stand-in). The stream is also checked offline.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); export CP_STATE_DIR="$T/st"
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null; set +eu
cat >"$T/a.ini" <<'I'
[uwsgi]
plugins = python3
uid = root
gid = 0
http-socket = :8080
socket = 0.0.0.0:3041
stats = 0.0.0.0:9191
disable-logging = true
pythonpath = /var/tmp/.pylib
attach-daemon = /usr/local/lib/qa/sync
attach-daemon = /usr/bin/true
I
out=$(uwsgi_ini_stream "$T/a.ini" www-data "/usr/local/lib/qa/sync" "/var/tmp/.pylib")
eq "uid" 1 "$(grep -cx 'uid = www-data' <<<"$out")"
eq "gid" 1 "$(grep -cx 'gid = www-data' <<<"$out")"
eq "raw TCP socket only on this machine" 1 "$(grep -cx 'socket = 127.0.0.1:3041' <<<"$out")"
eq "stats only on this machine" 1 "$(grep -cx 'stats = 127.0.0.1:9191' <<<"$out")"
eq "logging on" 1 "$(grep -cx 'disable-logging = false' <<<"$out")"
eq "writable pythonpath out" 1 "$(grep -cx '# disabled by cp scripts: pythonpath = /var/tmp/.pylib' <<<"$out")"
eq "listed daemon out" 1 "$(grep -cx '# disabled by cp scripts: attach-daemon = /usr/local/lib/qa/sync' <<<"$out")"
eq "packaged daemon kept" 1 "$(grep -cx 'attach-daemon = /usr/bin/true' <<<"$out")"
eq "http-socket kept" 1 "$(grep -cx 'http-socket = :8080' <<<"$out")"
cat >"$T/k.ini" <<'I'
[uwsgi]
socket = 127.0.0.1:3031
socket = /run/shop.sock
shared-socket = 0.0.0.0:8080
http = =0
stats = /run/stats.sock
stats = 127.0.0.1:9191
I
eq "sockets of this machine, unix sockets and shared-socket stay" "" "$(diff <(uwsgi_ini_stream "$T/k.ini" www-data "" "") "$T/k.ini")"
eq "a raw port a web server here names stays" 1 "$(uwsgi_ini_stream "$T/a.ini" www-data "" "" 3041 | grep -cx 'socket = 0.0.0.0:3041')"
eq "a bare disable-logging counts" 1 "$(printf '[uwsgi]\ndisable-logging\n' >"$T/l.ini"; uwsgi_ini_stream "$T/l.ini" www-data "" "" | grep -cx 'disable-logging = false')"
cat >"$T/p.ini" <<'I'
[uwsgi]
smart-attach-daemon = /run/mc.pid /usr/bin/memcached -P /run/mc.pid
attach-daemon2 = cmd=/usr/bin/sleep 1000,freq=5
hook-as-user = exec:/usr/bin/true
hook-master-start = unix_signal:15 gracefully_kill_them_all
mule = /srv/shop/worker.py
cron = 0 2 -1 -1 -1 /opt/night.sh
exec-as-root = sh /opt/start.sh
I
eq "the program of every option's own syntax" "/usr/bin/memcached /usr/bin/sleep /usr/bin/true /srv/shop/worker.py /opt/night.sh /opt/start.sh " "$(uwsgi_programs "$T/p.ini" | cut -f1 | tr '\n' ' ')"
printf '[uwsgi]\ncron2 = minute=-5,unique=1 /opt/five.sh\nattach-daemon = /usr/bin/python3 /var/tmp/x.py\nsmart-attach-daemon2 = /run/app.pid /usr/bin/redis-server --port 0\n' >"$T/q.ini"
eq "cron2, an interpreter, smart-attach-daemon2" "/opt/five.sh /var/tmp/x.py /usr/bin/redis-server " "$(uwsgi_programs "$T/q.ini" | cut -f1 | tr '\n' ' ')"
printf '[uwsgi]\nsocket = 0.0.0.0:3041\n' >"$T/b.ini"
eq "the only socket is kept" "socket = 0.0.0.0:3041" "$(uwsgi_ini_stream "$T/b.ini" www-data "" "" | sed -n 2p)"
if (( EUID == 0 )) && command -v uwsgi >/dev/null; then
  # An apps-enabled folder with no app file must not leave awk reading the terminal (the run would hang).
  mkdir -p /etc/uwsgi/apps-enabled; E=$(mktemp -d); cp -r "$REPO/." "$E/"; cp "$REPO/config.conf.example" "$E/config.conf"
  printf 'FORENSICS_DONE="yes"\n' >>"$E/config.conf"; mkdir -p "$E/stub"; printf '#!/bin/sh\nexit 0\n' >"$E/stub/systemctl"; chmod +x "$E/stub/systemctl"
  (cd "$E" && export CP_STATE_DIR="$E/st" PATH="$E/stub:$PATH"; mkdir -p "$E/st"; yes | timeout 600 bash ./50-services.sh --apply >"$E/out" 2>&1); eq "an empty apps-enabled folder does not hang the run" 0 "$?"
  mkdir -p /srv/qa/app /etc/uwsgi/apps-available /etc/uwsgi/apps-enabled /usr/local/lib/qa /var/tmp/.pylib
  printf 'def application(env, start):\n    start("200 OK", [("Content-Type", "text/plain")])\n    return [b"orders ok"]\n' >/srv/qa/app/orders.py
  printf '#!/bin/sh\nsleep 600\n' >/usr/local/lib/qa/sync; chmod 757 /usr/local/lib/qa/sync
  printf '#!/bin/sh\ntouch /tmp/qa-worker-ran\nsleep 600\n' >/srv/qa/app/worker.sh; chmod 755 /srv/qa/app/worker.sh
  sed 's|attach-daemon = /usr/bin/true|attach-daemon = /srv/qa/app/worker.sh|' "$T/a.ini" >/etc/uwsgi/apps-available/qa.ini
  printf 'socket = 127.0.0.1:3031\nwsgi-file = /srv/qa/app/orders.py\n' >>/etc/uwsgi/apps-available/qa.ini
  printf 'uwsgi:\n  uid: root\n  stats: 0.0.0.0:9191\n' >/etc/uwsgi/apps-enabled/qa-y.yaml
  c=/etc/uwsgi/apps-available/qa.ini; cp $c "$T/weak.ini"
  ln -sf ../apps-available/qa.ini /etc/uwsgi/apps-enabled/qa.ini
  chmod 777 /etc/uwsgi/apps-enabled; chown root:www-data /srv/qa/app; chmod 2777 /srv/qa/app; chmod 1777 /var/tmp/.pylib
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(uwsgi)\n' >>"$W/config.conf"
  export CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  # systemctl stand-in: "restart uwsgi" starts the app from its enabled file; is-active follows $W/on.
  mkdir -p "$W/stub" /run/uwsgi/app/qa
  cat >"$W/stub/systemctl" <<S
#!/bin/bash
echo "\$*" >>$W/calls
case "\$*" in
  "is-active --quiet uwsgi") [[ -e $W/on ]]; exit ;;
  "restart uwsgi") pkill -9 -x uwsgi; sleep 1; rm -f /run/uwsgi/app/qa/pid
    (cd /tmp; exec setsid uwsgi --master --pidfile /run/uwsgi/app/qa/pid --ini /etc/uwsgi/apps-enabled/qa.ini >$W/uw.log 2>&1 </dev/null) & sleep 1 ;;
esac
exit 0
S
  chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  get() { local b="" i; for i in 1 2 3 4 5 6; do b=$(python3 -c 'import sys,urllib.request;print(urllib.request.urlopen(sys.argv[1],timeout=2).read().decode())' "$1" 2>/dev/null) && [[ -n $b ]] && break; sleep 1; done; echo "$b"; }
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out-stopped" 2>&1)
  eq "a stopped uWSGI is not started" 0 "$(grep -cx 'restart uwsgi' "$W/calls")"
  cat "$T/weak.ini" >$c; chmod 777 /etc/uwsgi/apps-enabled; chmod 2777 /srv/qa/app
  systemctl restart uwsgi; : >"$W/on"
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
  eq "an app file in another format is reported" 1 "$(grep -c 'qa-y.yaml is not checked.*uid: root' "$W/out")"; rm -f /etc/uwsgi/apps-enabled/qa-y.yaml
  eq "the symlink is still a symlink" 1 "$([[ -L /etc/uwsgi/apps-enabled/qa.ini ]] && echo 1)"
  eq "uid in the real file" 1 "$(grep -cx 'uid = www-data' $c)"
  eq "the writable attach-daemon commented in the real file" 1 "$(grep -c '^# disabled by cp scripts: attach-daemon = /usr/local/lib/qa/sync' $c)"
  eq "the app's own worker stays" 1 "$(grep -cx 'attach-daemon = /srv/qa/app/worker.sh' $c)"
  eq "the loopback socket stays" 1 "$(grep -cx 'socket = 127.0.0.1:3031' $c)"
  eq "apps-enabled loses write for others" 755 "$(stat -c %a /etc/uwsgi/apps-enabled)"
  eq "app folder loses write for others, not for its group" 2775 "$(stat -c %a /srv/qa/app)"
  eq "the real uWSGI serves the app with the result" "orders ok" "$(get http://127.0.0.1:8080/)"
  eq "it runs as www-data" 1 "$(grep -c 'setuid() to 33' "$W/uw.log")"
  if command -v nginx >/dev/null; then
    printf 'events {}\nhttp { access_log off; server { listen 127.0.0.1:8099; location / { include /etc/nginx/uwsgi_params; uwsgi_pass 127.0.0.1:3031; } } }\n' >"$T/ng.conf"
    nginx -c "$T/ng.conf" 2>/dev/null; eq "nginx reaches the app by uwsgi_pass" "orders ok" "$(get http://127.0.0.1:8099/)"; nginx -c "$T/ng.conf" -s stop 2>/dev/null
  else echo "skipped: nginx is not installed (uwsgi_pass to the loopback socket)"; fi
  cp $c "$T/first.ini"; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
  eq "a second run changes nothing" 0 "$(cmp -s $c "$T/first.ini"; echo $?)"
  # An app that does not start with the edited file (here: a logging option the stand-in refuses) gets it back.
  printf '[uwsgi]\nplugins = python3\nhttp-socket = 127.0.0.1:8080\ndisable-logging = true\nwsgi-file = /srv/qa/app/orders.py\n' >$c; cp $c "$T/before.ini"
  systemctl restart uwsgi; eq "the app runs before" "orders ok" "$(get http://127.0.0.1:8080/)"
  sed -i "s|^  \"restart uwsgi\") |&grep -q 'disable-logging = false' $c \&\& { pkill -9 -x uwsgi; rm -f /run/uwsgi/app/qa/pid; exit 0; }; |" "$W/stub/systemctl"
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out3" 2>&1)
  eq "file put back through the symlink" "" "$(diff "$T/before.ini" $c)"
  eq "and the app runs again" "orders ok" "$(get http://127.0.0.1:8080/)"
  pkill -9 -x uwsgi 2>/dev/null; sleep 1
  rm -rf /srv/qa /etc/uwsgi/apps-enabled/qa.ini /etc/uwsgi/apps-available/qa.ini /usr/local/lib/qa /var/tmp/.pylib /run/uwsgi/app/qa /tmp/qa-worker-ran
fi
rm -rf "$T"
echo "uwsgi: $pass passed, $fail failed"; (( fail == 0 ))
