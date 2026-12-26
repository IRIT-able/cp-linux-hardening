#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, uWSGI: the real program with FreeBSD's /usr/local/etc/uwsgi and the uwsgi_* variables of rc.conf, started the way
# the port's rc.d script does it.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30; apps_need uwsgi uwsgi-core uwsgi-plugin-python3; id uwsgi >/dev/null 2>&1 || useradd -r uwsgi; apps_need curl curl
D=/usr/local/etc/uwsgi C=/usr/local/etc/uwsgi/uwsgi.ini W=/usr/local/www/qaapp; PL="plugins-dir = /usr/lib/uwsgi/plugins
plugin = python3"
fresh() { apps_env freebsd bsd-mail; rm -rf $D $W; mkdir -p $D/vassals $W; apps_conf 'REQUIRED_SERVICES=(uwsgi)'
  printf 'def application(e, r):\n    r("200 OK", [("Content-Type", "text/plain")]); return [b"hello"]\n' >$W/app.py
  printf '#!/bin/sh\nname="uwsgi"\n: ${uwsgi_flags="-L"}\n' >/usr/local/etc/rc.d/uwsgi; chmod 755 /usr/local/etc/rc.d/uwsgi; }
run="uwsgi_flags=-L; . /etc/rc.conf; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':8090 ' || break; sleep 0.25; done; setsid uwsgi --ini $C --master --uid \${uwsgi_uid:-uwsgi} --gid \${uwsgi_gid:-uwsgi} --die-on-term \$uwsgi_flags & echo \$! >\$PIDFILE; for i in \$(seq 60); do /usr/bin/ss -H -lnt | grep -q ':8090 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"
printf '#!/bin/sh\nnc -l 4444 -e /bin/sh\n' >/usr/local/bin/qa-worker; printf '#!/bin/sh\nsleep 100\n' >/usr/local/bin/qa-queue; chmod 755 /usr/local/bin/qa-*

fresh; mkdir -p /srv/qa-open; chmod 777 /srv/qa-open
cat >$C <<X
[uwsgi]
$PL
http-socket = 0.0.0.0:8090
socket = 0.0.0.0:8091
stats = 0.0.0.0:8092
uid = root
gid = root
wsgi-file = $W/app.py
disable-logging = true
catch-exceptions = true
pythonpath = /srv/qa-open
attach-daemon = /usr/local/bin/qa-worker
attach-daemon = /usr/local/bin/qa-queue
env = DB_PASSWORD=Truhe-Wolke-88
X
sed -i '/qa-worker/d' $C; chmod 666 $C; chmod 777 $W $D; : >/var/log/uwsgi.log; chmod 666 /var/log/uwsgi.log; printf 'uwsgi_enable="YES"\nuwsgi_uid="root"\nuwsgi_gid="root"\nuwsgi_socket_mode="666"\nuwsgi_flags="-L --stats 0.0.0.0:8093"\n' >/etc/rc.conf
sed '/^uwsgi_flags/s/ --stats 0.0.0.0:8093//' /etc/rc.conf >"$HW/rc"; svc uwsgi 8090 8091; svc_hook uwsgi "$run"; "$FAKE/svc-do" restart uwsgi
eq "the weak app runs as root" "root hello" "$(ps -o user= -p "$(cat "$SD/real/uwsgi")") $(curl -s -m 5 http://127.0.0.1:8090/)"
app_cycle $C /etc/rc.conf
g() { sed -n "s/^$1 *= *//p" $C | paste -sd' '; }
eq "own account" "uwsgi uwsgi uwsgi uwsgi" "$(g uid) $(g gid) $(. /etc/rc.conf; echo $uwsgi_uid $uwsgi_gid)"
eq "the app still answers, as its own account" "uwsgi hello" "$(ps -o user= -p "$(cat "$SD/real/uwsgi")") $(curl -s -m 5 http://127.0.0.1:8090/)"
eq "raw socket and statistics only here" "127.0.0.1:8091 127.0.0.1:8092" "$(g socket) $(g stats)"
eq "rc.conf: requests logged, statistics here" "--stats 127.0.0.1:8093" "$(. /etc/rc.conf; echo $uwsgi_flags)"
eq "log on, no insides for visitors, no folder of strangers" "false false " "$(g disable-logging) $(g catch-exceptions) $(g pythonpath)"
eq "the app's own worker stays, reported" "/usr/local/bin/qa-queue 1" "$(g attach-daemon) $(has 'starts /usr/local/bin/qa-queue, from no package')"
eq "the socket's mode is reported" 1 "$(has 'every local account can hand programs to the app')"
eq "files" "640 root:uwsgi 755 775 644" "$(mode $C) $(/usr/bin/stat -c %a $D $W /var/log/uwsgi.log | paste -sd' ')"; eq "no password in the output" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"; apps_stop; pkill -9 uwsgi

# a backdoor goes; a socket a web server reaches by this machine's address stays; vassals are read, too
fresh; printf 'uwsgi_enable="YES"\nuwsgi_emperor="YES"\n' >/etc/rc.conf; mkdir -p /usr/local/etc/nginx; echo 'uwsgi_pass 192.0.2.5:8091;' >/usr/local/etc/nginx/nginx.conf
printf '[uwsgi]\nhttp = 0.0.0.0:8090\nsocket = 0.0.0.0:8091\nattach-daemon = /usr/local/bin/qa-worker\nwsgi-file = %s/app.py\n' $W >$D/vassals/shop.ini; printf 'uwsgi:\n  uid: root\n' >$D/vassals/old.yaml
svc uwsgi; app_cycle $D/vassals/shop.ini; C=$D/vassals/shop.ini
eq "backdoor off, the web server's socket stays" " 0.0.0.0:8091 1" "$(g attach-daemon) $(g socket) $(has 'may be how a web server reaches the app')"; eq "other formats: reported" 1 "$(has 'old.yaml is not checked')"

# the backdoor listens, and its port goes with it (sockstat as it shows a program uWSGI started)
fresh; C=$D/uwsgi.ini; printf 'uwsgi_enable="YES"\n' >/etc/rc.conf; printf '[uwsgi]\nhttp-socket = 0.0.0.0:8090\nattach-daemon = /usr/local/bin/qa-worker\nwsgi-file = %s/app.py\n' $W >$C; svc uwsgi 8090
sed -i '/^for p in/i [[ $n == uwsgi ]] && grep -q "^attach" '$C'.live && echo "root nc $(cat '"$SD"'/pid/uwsgi) 4 tcp4 *:4444 *:*"' "$FAKE/sockstat"; cp $C $C.live; svc_hook uwsgi "cp $C $C.live"; app_cycle $C; rm -f $C.live
eq "a backdoor that listens goes" "0 0" "$(grep -c '^attach' $C) $(grep -cE 'refused|not accepted|ERROR' "$OUT")"

# nothing set: only the request log comes on
fresh; C=$D/uwsgi.ini; printf 'uwsgi_enable="YES"\n' >/etc/rc.conf; printf '[uwsgi]\nchdir = %s\nwsgi-file = app.py\nmaster = true\n' $W >$C; chmod 644 $C; cp $C "$HW/s"; svc uwsgi; app_run --apply
eq "a sound app file stays" "" "$(diff "$HW/s" $C)"; eq "the port's -L (no request log) goes" 'uwsgi_flags=""' "$(grep flags /etc/rc.conf)"; eq "nothing reported" 0 "$(grep -c REPORT "$OUT")"
apps_end
