#!/usr/bin/env bash
# 50-services.sh: uWSGI app files (uwsgi_ini_stream). uid/gid root become www-data, a raw-protocol TCP socket beside
# the http-socket goes, the stats server goes, disable-logging true goes back to false, a pythonpath in /var/tmp and an
# attach-daemon from no package are commented out, the settings and app folders lose group/other write, and the real
# uWSGI still serves the app on its HTTP port with the result. Runs as root in a container with uwsgi installed
# (systemctl is a stub). The stream is also checked offline.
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
eq "raw TCP socket out" 1 "$(grep -cx '# disabled by cp scripts: socket = 0.0.0.0:3041' <<<"$out")"
eq "stats out" 1 "$(grep -cx '# disabled by cp scripts: stats = 0.0.0.0:9191' <<<"$out")"
eq "logging on" 1 "$(grep -cx 'disable-logging = false' <<<"$out")"
eq "writable pythonpath out" 1 "$(grep -cx '# disabled by cp scripts: pythonpath = /var/tmp/.pylib' <<<"$out")"
eq "unknown daemon out" 1 "$(grep -cx '# disabled by cp scripts: attach-daemon = /usr/local/lib/qa/sync' <<<"$out")"
eq "packaged daemon kept" 1 "$(grep -cx 'attach-daemon = /usr/bin/true' <<<"$out")"
eq "http-socket kept" 1 "$(grep -cx 'http-socket = :8080' <<<"$out")"
printf '[uwsgi]\nsocket = 0.0.0.0:3041\n' >"$T/b.ini"
eq "the only socket is kept" "socket = 0.0.0.0:3041" "$(uwsgi_ini_stream "$T/b.ini" www-data "" "" | sed -n 2p)"
if (( EUID == 0 )) && command -v uwsgi >/dev/null; then
  # An apps-enabled folder with no app file must not leave awk reading the terminal (the run would hang).
  mkdir -p /etc/uwsgi/apps-enabled; E=$(mktemp -d); cp -r "$REPO/." "$E/"; cp "$REPO/config.conf.example" "$E/config.conf"
  printf 'FORENSICS_DONE="yes"\n' >>"$E/config.conf"; mkdir -p "$E/stub"; printf '#!/bin/sh\nexit 0\n' >"$E/stub/systemctl"; chmod +x "$E/stub/systemctl"
  (cd "$E" && export CP_STATE_DIR="$E/st" PATH="$E/stub:$PATH"; mkdir -p "$E/st"; yes | timeout 600 bash ./50-services.sh --apply >"$E/out" 2>&1); eq "an empty apps-enabled folder does not hang the run" 0 "$?"
  mkdir -p /srv/qa/app /etc/uwsgi/apps-available /etc/uwsgi/apps-enabled /usr/local/lib/qa /var/tmp/.pylib
  printf 'def application(env, start):\n    start("200 OK", [("Content-Type", "text/plain")])\n    return [b"orders ok"]\n' >/srv/qa/app/orders.py
  printf '#!/bin/sh\nsleep 600\n' >/usr/local/lib/qa/sync; chmod 755 /usr/local/lib/qa/sync
  sed 's|attach-daemon = /usr/bin/true||' "$T/a.ini" >/etc/uwsgi/apps-available/qa.ini
  printf 'wsgi-file = /srv/qa/app/orders.py\n' >>/etc/uwsgi/apps-available/qa.ini
  ln -sf ../apps-available/qa.ini /etc/uwsgi/apps-enabled/qa.ini
  chmod 777 /etc/uwsgi/apps-enabled; chmod 775 /srv/qa/app; chmod 1777 /var/tmp/.pylib
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(uwsgi)\n' >>"$W/config.conf"
  export CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
  c=/etc/uwsgi/apps-available/qa.ini
  eq "the symlink is still a symlink" 1 "$([[ -L /etc/uwsgi/apps-enabled/qa.ini ]] && echo 1)"
  eq "uid in the real file" 1 "$(grep -cx 'uid = www-data' $c)"
  eq "attach-daemon commented in the real file" 1 "$(grep -c '^# disabled by cp scripts: attach-daemon = /usr/local/lib/qa/sync' $c)"
  eq "apps-enabled loses write for others" 755 "$(stat -c %a /etc/uwsgi/apps-enabled)"
  eq "app folder loses group write" 755 "$(stat -c %a /srv/qa/app)"
  (cd /tmp && timeout 20 uwsgi --ini /etc/uwsgi/apps-enabled/qa.ini >"$T/uw.log" 2>&1 &)
  body=""; for _ in 1 2 3 4 5 6 7 8 9 10; do body=$(python3 -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8080/",timeout=2).read().decode())' 2>/dev/null) && [[ -n $body ]] && break; sleep 1; done
  eq "the real uWSGI serves the app with the result" "orders ok" "$body"
  eq "it runs as www-data" 1 "$(grep -c 'setuid() to 33' "$T/uw.log")"
  pkill -f 'uwsgi --ini /etc/uwsgi/apps-enabled/qa.ini' 2>/dev/null; sleep 1
  rm -rf /srv/qa /etc/uwsgi/apps-enabled/qa.ini /etc/uwsgi/apps-available/qa.ini /usr/local/lib/qa /var/tmp/.pylib
fi
rm -rf "$T"
echo "uwsgi: $pass passed, $fail failed"; (( fail == 0 ))
