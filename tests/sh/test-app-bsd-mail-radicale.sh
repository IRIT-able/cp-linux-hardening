#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, Radicale: the real server with FreeBSD's settings file and data folder. Passwords are asked afterwards, a user
# still gets in, a stranger does not; the port's sample file (every key a comment) changes in one key that the log needs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30; apps_need radicale radicale; apps_need curl curl; id radicale >/dev/null 2>&1 || useradd -r radicale
D=/usr/local/etc/radicale C=/usr/local/etc/radicale/config V=/usr/local/share/radicale/collections
fresh() { apps_env freebsd bsd-mail; rm -rf $D /usr/local/share/radicale; mkdir -p $D $V/collection-root/alice; chown -R radicale: /usr/local/share/radicale; printf 'radicale_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(radicale)'; }
run=". /etc/rc.conf; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':5232 ' || break; sleep 0.25; done; setsid su -s /bin/sh \${radicale_user:-radicale} -c 'exec radicale -C $C' & echo \$! >\$PIDFILE; for i in \$(seq 60); do /usr/bin/ss -H -lnt | grep -q ':5232 ' && exit 0; sleep 0.25; done; exit 1"
code() { curl -s -m 10 -o /dev/null -w '%{http_code}' -X PROPFIND "$@"; }

fresh; printf 'alice:Truhe-Wolke-88\n' >$D/users; printf 'radicale_user="root"\n' >>/etc/rc.conf;
cat >$C <<X
[server]
hosts = 127.0.0.1:5232
max_connections = 100000
timeout = 86400
[auth]
type = none
delay = 0
[rights]
type = authenticated
[storage]
filesystem_folder = $V
hook = /usr/local/bin/qa-hook %(user)s
[logging]
level = debug
mask_passwords = False
[headers]
Access-Control-Allow-Origin = *
X
chmod 666 $C $D/users; chmod 777 $V; svc radicale 5232; svc_hook radicale "$run"; "$FAKE/svc-do" restart radicale
eq "the weak server lets everyone in" 207 "$(code http://127.0.0.1:5232/alice/)"
app_cycle $C $D/users /etc/rc.conf
eq "passwords, rights, limits" "htpasswd owner_only 8 30 1 warning" "$(echo $(radicale() { awk -v s="$1" -v k="$2" '/^\[/ { c = $0 } c == "[" s "]" && $1 == k { v = $3 } END { print v }' $C; }; radicale auth type; radicale rights type; radicale server max_connections; radicale server timeout; radicale auth delay; radicale logging level))"
eq "no command, no other sites, passwords masked" "0 0 1" "$(grep -c '^hook' $C) $(grep -c '^Access-Control' $C) $(grep -c '^mask_passwords = True' $C)"
eq "own account" 'radicale_user="radicale"' "$(grep radicale_user /etc/rc.conf)"
eq "files" "640 root:radicale 644 750" "$(mode $D/users) $(/usr/bin/stat -c %a $C $V | paste -sd' ')"
eq "a user gets in, a stranger and a wrong password do not" "207 401 401" "$(code -u alice:Truhe-Wolke-88 http://127.0.0.1:5232/alice/) $(code http://127.0.0.1:5232/alice/) $(code -u alice:wrong http://127.0.0.1:5232/alice/)"
eq "passwords kept as typed: reported" 1 "$(has 'are stored as they are typed')"; eq "no password in the output" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"; pkill -f 'radicale -C'; apps_stop

# nobody has a password: only reported; the README's rights and no web page
fresh; printf '[server]\nhosts = 0.0.0.0:5232\n[auth]\ntype = none\n[rights]\ntype = authenticated\n[logging]\n' >$C; apps_conf 'RADICALE_RIGHTS="owner_write"' 'RADICALE_WEB="none"'; svc radicale; app_cycle $C
eq "no password file: reported, not locked" "1 1" "$(grep -c '^type = none' <(sed '/^\[web\]/,$d' $C)) $(has 'no password is asked')"; eq "... and no encryption" 1 "$(has 'passwords cross the network unencrypted')"
eq "RADICALE_RIGHTS, RADICALE_WEB" "1 1" "$(grep -c '^type = owner_write' $C) $(grep -c '^\[web\]' $C)"

# the sample file: every key is a comment
fresh; sed -nE 's/^#+ ?//; /^\[/ { p; b }; s/^/#/; p' /etc/radicale/config >$C; cp $C "$HW/s"; svc radicale; app_run --apply
eq "sample file: only the log's own key" "mask_passwords = True" "$(diff "$HW/s" $C | sed -n 's/^[<>] //p' | paste -sd' ')"
apps_conf 'RADICALE_FIX="no"'; printf '[auth]\ntype = none\n' >$C; printf 'alice:x\n' >$D/users; a=$(_state $C $D/users); app_run --apply; eq "RADICALE_FIX=no" "$a" "$(_state $C $D/users)"
apps_end
