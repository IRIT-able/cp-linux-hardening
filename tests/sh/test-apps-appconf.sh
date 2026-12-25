#!/usr/bin/env bash
# 110-apps-desktop.sh, APP_CONF_FILES: the account that runs the app can still read its settings once others cannot, a Python
# settings file still loads, a copy is kept, and a file whose reader nobody knows stays readable and is named. Runs as root in
# a container.
if (( EUID != 0 )); then echo "apps-appconf: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nAPP_CONF_FILES=(%s)\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
for u in qatide qashop; do id $u >/dev/null 2>&1 || useradd -r $u; done
U=/etc/systemd/system; mkdir -p $U /etc/qatide /opt/qashop /srv/qaweb /srv/qaold /etc/qaroot
printf 'port = 8090\ndebug = yes\n' >/etc/qatide/app.conf
printf '[Service]\nUser=qatide\nExecStart=/opt/qatide -c /etc/qatide/app.conf\n' >$U/qatide.service
printf 'DEBUG = True\nTESTING: bool = False\nSESSION_COOKIE_SECURE = False\nCSRF_COOKIE_SECURE = 0\nprint("ok", DEBUG)\n' >/srv/qaweb/settings.py
printf '#!/bin/sh\nexec python3 /srv/qaweb/settings.py\n' >/opt/qashop/run; chmod 755 /opt/qashop/run
printf '[Service]\nUser=qashop\nExecStart=/opt/qashop/run\n' >$U/qashop.service
printf 'debug = 1\n' >/srv/qaold/old.conf; printf 'debug = false\n' >/etc/qaroot/a.conf; printf '[Service]\nExecStart=/bin/cat /etc/qaroot/a.conf\n' >$U/qaroot.service
chmod 666 /etc/qatide/app.conf; chmod 644 /srv/qaweb/settings.py /srv/qaold/old.conf /etc/qaroot/a.conf
L="/etc/qatide/app.conf /srv/qaweb/settings.py /srv/qaold/old.conf /etc/qaroot/a.conf"; run q1 "$L"
mode() { stat -c '%a %U:%G' "$1"; }
eq "the unit's account reads the file" "debug = no" "$(runuser -u qatide -- tail -1 /etc/qatide/app.conf 2>&1)"
eq "others do not, the group does not write" "640 root:qatide" "$(mode /etc/qatide/app.conf)"
eq "found through the program the unit starts" "640 root:qashop" "$(mode /srv/qaweb/settings.py)"
eq "Python words stay Python words" "DEBUG = False|SESSION_COOKIE_SECURE = True|CSRF_COOKIE_SECURE = 1" "$(grep -E '^(DEBUG|SESS|CSRF)' /srv/qaweb/settings.py | paste -sd'|')"
command -v python3 >/dev/null && eq "the settings still load" "ok False" "$(python3 /srv/qaweb/settings.py 2>&1)"
eq "a unit that runs as root" "640 root:root" "$(mode /etc/qaroot/a.conf)"
eq "nobody knows who reads it: still readable, debug off" "644 root:root debug = 0" "$(mode /srv/qaold/old.conf) $(cat /srv/qaold/old.conf)"
eq "and named at the end of the run" "1" "$(grep -c '/srv/qaold/old.conf can be read by every user' "$W/st/cp-warn-q1.txt")"
eq "a copy of each file as it was" "debug = yes DEBUG = True" "$(tail -1 "$W/st/cp-backup/q1/etc/qatide/app.conf") $(head -1 "$W/st/cp-backup/q1/srv/qaweb/settings.py")"
s=$(cat $L; stat -c '%a %G' $L); run q2 "$L"; eq "second run changes nothing" "$s 0" "$(cat $L; stat -c '%a %G' $L) $(grep -cE 'CHANGED\] (/etc|/srv)/qa' "$W/out")"
rm -rf /etc/qatide /opt/qashop /srv/qaweb /srv/qaold /etc/qaroot $U/qa{tide,shop,root}.service
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-appconf: $pass passed, $fail failed"; (( fail == 0 ))
