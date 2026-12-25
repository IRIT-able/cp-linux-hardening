#!/usr/bin/env bash
# Offline: app_conf_fix_stream (APP_CONF_FILES): debug off, secure cookies, admin pages local, listen/port untouched.
# Run: bash tests/sh/test-app-conf.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat > "$T/app.conf" <<'C'
# tide desk settings
listen = 127.0.0.1:8090
debug = true
secret_key = 9f2c
session_cookie_secure = false
cookie_httponly: no
admin_allow = 0.0.0.0/0
admin_hosts = "*"
log_level = debug
port = 8090
C
out=$(app_conf_fix_stream "$T/app.conf")
eq "debug off" "debug = false" "$(grep '^debug' <<<"$out")"
eq "secure cookie" "session_cookie_secure = true" "$(grep '^session_cookie_secure' <<<"$out")"
eq "httponly with a colon" "cookie_httponly: true" "$(grep '^cookie_httponly' <<<"$out")"
eq "admin allow local" "admin_allow = 127.0.0.1" "$(grep '^admin_allow' <<<"$out")"
eq "quoted admin hosts stay quoted" 'admin_hosts = "127.0.0.1"' "$(grep '^admin_hosts' <<<"$out")"
eq "listen untouched" "listen = 127.0.0.1:8090" "$(grep '^listen' <<<"$out")"
eq "log level is not the debug switch" "log_level = debug" "$(grep '^log_level' <<<"$out")"
eq "comment and secret kept" "2" "$(grep -cE '^(# tide|secret_key = 9f2c)' <<<"$out")"
printf 'debug = true   # turn off\r\nadmin_hosts = "*" ; all\napp.debug: on\t\nmotd = a # b\r\nport = 1 # x \n' >"$T/c.conf"
eq "comment behind the value and CR stay" "$(printf 'debug = false   # turn off\r\nadmin_hosts = "127.0.0.1" ; all\napp.debug: false\t\nmotd = a # b\r\nport = 1 # x \n' | od -c)" "$(app_conf_fix_stream "$T/c.conf" | od -c)"
mkdir -p "$T/units"; export APP_UNIT_DIRS="$T/units"
printf '[Service]\nExecStart=/usr/bin/qa-app --config %s\n' "$T/app.conf" >"$T/units/qa.service"   # runs as root: nobody else needs it
chmod 644 "$T/app.conf"; app_conf_apply "$T/app.conf"
eq "mode no wider than 640" "640" "$(stat -c %a "$T/app.conf" 2>/dev/null || stat -f %Lp "$T/app.conf")"
eq "file rewritten" "debug = false" "$(grep '^debug' "$T/app.conf")"
# Who reads the file decides whether others can be shut out. Needs root and accounts: a container.
if (( EUID == 0 )) && command -v useradd >/dev/null && command -v runuser >/dev/null; then
  MODE=apply; mkdir -p "$CP_STATE_DIR/cp-backup" /srv/qashop/etc; rm -f "$T/units/"*
  useradd -r qaapp; useradd -r qarun; useradd -r qatwo
  st() { stat -c '%a %U:%G' "$1"; }
  can() { runuser -u "$1" -- test -r "$2" && echo reads || echo no; }
  f=/etc/qaapp.conf; printf 'debug = true\n' >$f; chmod 666 $f; app_conf_apply $f >/dev/null
  eq "an account with the app's name gets the group" "640 root:qaapp reads" "$(st $f) $(can qaapp $f)"
  eq "the file as it was is in the backup folder" "debug = true" "$(cat "$CP_BACKUP$f")"
  s=/srv/qashop/etc/shop.ini; new() { printf 'debug = off\n' >$s; chown root:root $s; chmod 644 $s; rm -rf "$T/units/"*; }
  new; printf '[Service]\nUser=qarun\nExecStart=/usr/bin/python3 /srv/qashop/app.py\n' >"$T/units/web.service"
  printf '[Service]\nExecStart=/usr/bin/tar czf /var/backups/s.tgz /srv/qashop\n' >"$T/units/nightly.service"; app_conf_apply $s >/dev/null
  eq "the account of the unit that runs from the app's folder" "640 root:qarun reads" "$(st $s) $(can qarun $s)"
  app_conf_apply $s; eq "a second run changes nothing" "0 640 root:qarun" "$? $(st $s)"
  new; printf '[Service]\nWorkingDirectory=/srv/qashop\nExecStart=/usr/bin/x\n' >"$T/units/a.service"; mkdir -p "$T/units/a.service.d"
  printf '[Service]\nUser=qatwo\n' >"$T/units/a.service.d/u.conf"; app_conf_apply $s >/dev/null; eq "User= of a drop-in" "640 root:qatwo" "$(st $s)"
  new; printf '[Service]\nExecStart=/usr/bin/tar czf /var/backups/s.tgz /srv/qashop\n' >"$T/units/nightly.service"; app_conf_apply $s >"$T/o"; rc=$?
  eq "nobody known: others keep reading, and it is said" "1 644 root:root 1" "$rc $(st $s) $(grep -c 'stays readable by everyone' "$T/o")"
  new; for u in qarun qatwo; do printf '[Service]\nUser=%s\nWorkingDirectory=/srv/qashop\n' $u >"$T/units/$u.service"; done; app_conf_apply $s >/dev/null
  eq "two accounts: others keep reading" "644 root:root reads reads" "$(st $s) $(can qarun $s) $(can qatwo $s)"
  new; chown qarun $s; printf '[Service]\nUser=qarun\nWorkingDirectory=/srv/qashop\n' >"$T/units/a.service"; app_conf_apply $s >/dev/null; eq "the owner needs no group" "640 qarun:root" "$(st $s)"
  new; printf '[Service]\nDynamicUser=yes\nWorkingDirectory=/srv/qashop\n' >"$T/units/a.service"; app_conf_apply $s >/dev/null; eq "DynamicUser: others keep reading" "644 root:root" "$(st $s)"
  # Cases where root or a person's folder says nothing about the account that reads the file.
  useradd -m qaperson; id www-data >/dev/null 2>&1 || useradd -r www-data
  w=/var/www/qashop/app.ini; mkdir -p ${w%/*}; echo 'debug = true' >$w; chown -R qaperson:qaperson ${w%/*}; chmod 644 $w; app_conf_apply $w >/dev/null
  eq "a web folder a person looks after: the web server reads it" "640 qaperson:www-data reads" "$(st $w) $(can www-data $w)"
  new; printf '[Service]\nUser=qarun\nWorkingDirectory=/srv/qashop\n' >/srv/qashop/shop-web.service; ln -s /srv/qashop/shop-web.service "$T/units/"; chown qatwo /srv/qashop; app_conf_apply $s >/dev/null
  eq "a unit that is linked in" "640 root:qarun reads" "$(st $s) $(can qarun $s)"
  for c in '/usr/sbin/runuser -u qarun -- /srv/qashop/run' '/bin/su qarun -c /srv/qashop/run' '/srv/qashop/run --user=qarun' '/usr/bin/start-stop-daemon --start --chuid qarun --exec /srv/qashop/run'; do
    new; printf '[Service]\nExecStart=%s\n' "$c" >"$T/units/a.service"; app_conf_apply $s >/dev/null; eq "started by root as somebody else: ${c%% *}" "644 reads" "$(stat -c %a $s) $(can qarun $s)"; done
  new; printf '[Service]\nExecStart=/usr/bin/python3 -u /srv/qashop/app.py\n' >"$T/units/a.service"; app_conf_apply $s >/dev/null; eq "python3 -u is no account" "640 root:root" "$(st $s)"
  new; printf '[Service]\nExecStart=/usr/bin/rsync -a /srv/qashop /var/backups\n' >"$T/units/a.service"; chown root /srv/qashop; app_conf_apply $s >/dev/null; eq "a nightly rsync is not the app" "644 root:root" "$(st $s)"
  new; rm -f /srv/qashop/shop-web.service; chown qaperson /srv/qashop; app_conf_apply $s >/dev/null; eq "a person's folder, nothing else known" "644 root:root" "$(st $s)"
  if command -v setsid >/dev/null; then
    printf '#!/bin/sh\nsleep 60\n' >/srv/qashop/run; chmod 755 /srv/qashop/run; chown root /srv/qashop
    new; printf '[Service]\nExecStart=/srv/qashop/start.sh\n' >"$T/units/a.service"
    setsid runuser -u qarun -- /srv/qashop/run >/dev/null 2>&1 & sleep 1
    app_conf_apply $s >/dev/null; eq "the account it runs as right now" "640 root:qarun reads" "$(st $s) $(can qarun $s)"
    pkill -u qarun >/dev/null; sleep 1
  fi
  rm -rf /var/www/qashop; userdel -r qaperson 2>/dev/null
  rm -rf /srv/qashop $f; userdel qaapp; userdel qarun; userdel qatwo
fi
echo "$pass passed, $fail failed"; (( fail == 0 ))
