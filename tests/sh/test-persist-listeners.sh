#!/usr/bin/env bash
# 100-persistence.sh --apply on programs that listen: a required service's application, a unit with PERSIST_UNIT_FIX=no and a snap
# stay; "python3 -m http.server --directory /" from a cron line takes no cron file and no other process with it; a script a
# cron job started is still removed with its line. Runs as root in a container (systemctl and the cgroup files are stand-ins).
if (( EUID != 0 )); then echo "persist-listeners: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v ss >/dev/null && command -v python3 >/dev/null || { echo "persist-listeners: ss or python3 not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
ex() { [[ -e $1 ]] && echo there || echo gone; }
alive() { kill -0 "$1" 2>/dev/null && [[ $(awk '{print $3}' "/proc/$1/stat") != Z ]] && echo alive || echo dead; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; mkdir -p "$W/cg" "$W/frag" "$W/stub" "$W/state"
printf 'FORENSICS_DONE="yes"\nTROJAN_FIX="no"\nREQUIRED_SERVICES=(qaweb cron)\n' >>"$W/config.conf"
sed -i "s#\"/proc/\$pid/cgroup\"#\"$W/cg/\$pid\"#" "$W/100-persistence.sh"; eq "the cgroup file is a stand-in" 1 "$(grep -c "$W/cg" "$W/100-persistence.sh")"
printf '#!/bin/sh\n[ "$1" = show ] && exec cat "%s/frag/$5" 2>/dev/null\nexit 0\n' "$W" >"$W/stub/systemctl"; printf '#!/bin/sh\necho "$@" >>%s/pkill\n' "$W" >"$W/stub/pkill"; chmod 755 "$W"/stub/*
U=/etc/systemd/system; mkdir -p $U /opt/qaweb /opt/qakiosk /opt/qabad /opt/qaold /lib/systemd/system
for d in qaweb qakiosk qabad qaold; do printf 'import socketserver,http.server,sys\nhttp.server.ThreadingHTTPServer(("0.0.0.0",int(sys.argv[1])),http.server.SimpleHTTPRequestHandler).serve_forever()\n' >/opt/$d/app.py; done
start() { "${@:4}" >/dev/null 2>&1 & eval "$1=$!"; echo "0::/system.slice/$2" >"$W/cg/$!"; echo "$3" >"$W/frag/$2"; }   # VAR unit unit-file command...
C=/lib/systemd/system/cron.service; [[ -f $C ]] || printf '[Service]\nExecStart=/usr/sbin/cron -f\n' >$C
dpkg -S $C >/dev/null 2>&1 || echo $C >>/var/lib/dpkg/info/base-files.list
for u in qaweb:qaweb qakiosk:qakiosk qaold:qaold; do printf '[Service]\nExecStart=/usr/bin/python3 /opt/%s/app.py\n' "${u#*:}" >$U/${u%:*}.service; done
printf '[Service]\nExecStart=/usr/bin/snap run qachat.server\n' >$U/snap.qachat.server.service
start P1 qaweb.service $U/qaweb.service /usr/bin/python3 /opt/qaweb/app.py 18081
start P2 snap.qachat.server.service $U/snap.qachat.server.service /usr/bin/python3 -c 'import http.server as h; h.ThreadingHTTPServer(("0.0.0.0",18082),h.SimpleHTTPRequestHandler).serve_forever()'
start P3 cron.service $C /usr/bin/python3 -m http.server 18083 --directory /
start P4 cron.service $C /usr/bin/python3 -u /opt/qabad/app.py 18084
start P5 qaold.service $U/qaold.service /usr/bin/python3 /opt/qaold/app.py 18085
start P6 cron.service $C /usr/bin/python3 -c 'import time; time.sleep(300)' /opt/qabad/app.py-notes
echo '@reboot root python3 -m http.server 18083 --directory /' >/etc/cron.d/qa-share; echo '15 2 * * * root /usr/bin/tar -cf /var/b.tar /srv/data' >/etc/cron.d/qa-nightly
echo '0 2 * * * root /usr/bin/python3 /opt/qaweb/app.py --cleanup' >/etc/cron.d/qaweb
printf '@reboot root /usr/bin/python3 -u /opt/qabad/app.py 18084\n5 5 * * * root /usr/bin/tar -cf /srv/a.tar /opt/qabad/app.py-notes\n' >/etc/cron.d/qa-bad
[[ -f /etc/crontab ]] || echo '17 * * * * root cd / && run-parts --report /etc/cron.hourly' >/etc/crontab; cp /etc/crontab "$W/crontab"
export CP_STATE_DIR="$W/state" CP_TS=qa PATH="$W/stub:$PATH"
run() { (cd "$W" && CP_ASSUME_YES=1 bash ./100-persistence.sh --apply >"$W/$1" 2>&1 </dev/null); }
sleep 1; run out; sleep 1
eq "a required service's application, its process and its job stay" "there alive 1" "$(ex /opt/qaweb/app.py) $(alive $P1) $(grep -c '^0 2' /etc/cron.d/qaweb)"
eq "... and that is reported" 1 "$(grep -c 'REPORT.*part of qaweb.service, a required service' "$W/out")"
eq "a snap's unit stays" "there alive" "$(ex $U/snap.qachat.server.service) $(alive $P2)"
eq "a server without a script file takes no cron line with it" "|1|1" "$(diff /etc/crontab "$W/crontab")|$(grep -c '^15 2' /etc/cron.d/qa-nightly)|$(grep -c '^@reboot' /etc/cron.d/qa-share)"
eq "... it is reported" 1 "$(grep -c "REPORT.*pid $P3) runs no script file" "$W/out")"
eq "no process is killed by a part of its command line" "gone alive" "$(ex "$W/pkill") $(alive $P6)"
eq "a script cron started goes with its line, the next line stays" "gone dead 0 1" "$(ex /opt/qabad/app.py) $(alive $P4) $(grep -c '^@reboot' /etc/cron.d/qa-bad) $(grep -c '^5 5' /etc/cron.d/qa-bad)"
eq "a unit from no package that listens goes" gone "$(ex $U/qaold.service)"
kill $P5 2>/dev/null
echo 'PERSIST_UNIT_FIX="no"' >>"$W/config.conf"; start P7 qakiosk.service $U/qakiosk.service /usr/bin/python3 /opt/qakiosk/app.py 18086; sleep 1; run out2
eq "PERSIST_UNIT_FIX=no: unit, script and process stay" "there there alive" "$(ex $U/qakiosk.service) $(ex /opt/qakiosk/app.py) $(alive $P7)"
# listener_script: the script operand only
eval "$(sed -n '/^listener_script() {/,/^}/p' "$REPO/100-persistence.sh")"; printf 'x\n' >/opt/qaweb/a.jar
ls_of() { local n=$1; shift; (exec -a "$n" bash -c 'read -r -t 20 _ < <(sleep 20)' "$@") & local p=$!; sleep .3; tr '\0' '\n' <"/proc/$p/cmdline" | sed '2,3d' | tr '\n' '\0' >"$W/cl"; kill $p 2>/dev/null; (eval "$(declare -f listener_script | sed "s#\"/proc/\$1/cmdline\"#\"$W/cl\"#")"; listener_script 0 "$n"); }
eq "java with a class path" "" "$(ls_of java -classpath /opt/qaweb/a.jar:/opt/qaweb/b.jar -Dx=1 org.example.Main start)"
eq "java -jar" /opt/qaweb/a.jar "$(ls_of java -Xmx1g -jar /opt/qaweb/a.jar)"
eq "php -S -t folder" "" "$(ls_of php -S 0.0.0.0:80 -t /opt/qaweb)"
eq "php -S with a router script" /opt/qaweb/app.py "$(ls_of php -S 0.0.0.0:80 -t /opt /opt/qaweb/app.py)"
eq "python -c with a path after it" "" "$(ls_of python3 -c 'x' /opt/qaweb/app.py)"
eq "perl with an include folder" /opt/qaweb/app.py "$(ls_of perl -I /opt -w /opt/qaweb/app.py)"
eq "bash script" /opt/qaweb/app.py "$(ls_of bash /opt/qaweb/app.py)"
kill $P1 $P2 $P3 $P6 $P7 2>/dev/null
(( fail )) && grep -hE 'CHANGED|ERROR|listens|qa' "$W/out" "$W/out2" | cut -c1-240 | head -60
echo "persist-listeners: $pass passed, $fail failed"; (( fail == 0 ))
