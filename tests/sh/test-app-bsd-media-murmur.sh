#!/usr/bin/env bash
# lib/apps/bsd-media.sh, Murmur: a weak mumble-server.ini on the stand-in FreeBSD is repaired, the real server starts with it as
# its own account and warns about nothing; the older port's file; the package's own file.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need murmurd mumble-server
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
D=/usr/local/etc/mumble; C=$D/mumble-server.ini; A=mumble-server
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D /usr/local/etc/murmur.ini /var/db/$A; mkdir -p $D /var/db/$A /var/run/$A /var/log/$A; chown $A:$A /var/db/$A /var/run/$A /var/log/$A; apps_conf 'REQUIRED_SERVICES=(mumble)'; }
stock() { sed -e "s,^database=.*,database=/var/db/$A/$A.sqlite,; s,^[;#]*pidfile=.*,pidfile=/var/run/$A/$A.pid,; s,^[;#]*logfile=.*,logfile=/var/log/$A/$A.log,; s,^uname=.*,;uname=," /etc/mumble-server.ini; }   # as the port does it
top() { awk '/^[ \t]*\[/ { exit } { print }' "$C" | grep -vE '^[[:space:]]*([#;]|$)' | grep -i -- "^$1=" | cut -d= -f2-; }
bsd; { printf 'serverpassword=Kiln-Voice-2027\nusers=900\nmessageburst=400\nallowping=true\nice="tcp -h 0.0.0.0 -p 6502"\nregisterName=Everybody\nautobanAttempts=0\nuname=root\nsendversion=true\ntextmessagelength=0\nimagemessagelength=0\nlogdays=-1\nlegacypasswordhash=true\nsslCiphers=ALL:NULL\n'
  stock | grep -vE '^(serverpassword|users|messageburst|allowping|ice|icesecretwrite|logfile|sslCiphers)='; } | sed 's,^\[Ice\],logfile=/dev/null\n&,' >$C
chmod 644 $C; chmod 755 $D /var/db/$A; printf 'mumble_server_enable="YES"\nmumble_server_user="root"\n' >/etc/rc.conf; apps_conf 'MURMUR_USERS="40"'; echo x >/var/db/$A/made-by-root
svc mumble_server; svc_hook mumble_server "chown -R $A /var/log/$A /var/db/$A; setpriv --reuid=$A --regid=$A --clear-groups murmurd -fg -ini $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart mumble_server
app_cycle $C /etc/rc.conf
eq "limits of the README and the program" "40 5 5000 131072 31" "$(top users) $(top messageburst) $(top textmessagelength) $(top imagemessagelength) $(top logdays)"
eq "no ping, no version, no public list" "false false " "$(top allowping) $(top sendversion) $(top registerName)"
eq "control interface local, with a secret" '"tcp -h 127.0.0.1 -p 6502" 1' "$(top ice) $(top icesecretwrite | grep -cE '^[A-Za-z0-9]{20,}$')"
eq "the secret is in the password file and not on the screen" "1 0" "$(grep -c "$(top icesecretwrite)" "$HW/state/cp-state/generated-passwords.txt") $(grep -c "$(top icesecretwrite)" "$OUT")"
eq "ban on, strong hash, own account, a log, ciphers" "10 false $A /var/log/$A/$A.log " "$(top autobanAttempts) $(top legacypasswordhash) $(top uname) $(top logfile) $(top sslCiphers)"
eq "rc.conf: own account, data too" "mumble_server_user=\"$A\" $A" "$(tail -1 /etc/rc.conf) $(/usr/bin/stat -c %U /var/db/$A/made-by-root)"
eq "server password kept, not shown" "Kiln-Voice-2027 0" "$(top serverpassword) $(cat "$OUT" "$LOG" | grep -c Kiln-Voice)"
eq "closed" "640 root:$A 750 $A:$A" "$(mode $C) $(mode /var/db/$A)"
eq "it runs, as its own account" $A "$(ps -o user= -p "$(cat "$SD/real/mumble_server")" | cut -c1-13)"
eq "it takes every setting" 0 "$(grep -ciE 'invalid|failed to parse|unknown|not understood' /var/log/$A/$A.log "$SD/hook.log" | awk -F: '{ n += $2 } END { print n + 0 }')"

# the file of the port: what it does not say yet, nothing else
bsd; stock >$C; chown root:$A $C; chmod 640 $C; cp $C "$HW/stock"; svc mumble_server; app_run --apply
eq "stock file: few lines" "allowping=false sendversion=false" "$(diff "$HW/stock" $C | grep '^>' | grep -vE 'icesecretwrite|ice=' | cut -c3- | sort | paste -sd' ')"
cp $C "$HW/once"; app_run --apply; eq "a second run changes nothing" "" "$(diff "$HW/once" $C)"
# the older port
bsd; C=/usr/local/etc/murmur.ini; useradd -r murmur 2>/dev/null; mkdir -p /var/db/murmur; chown murmur /var/db/murmur; printf 'users=900\nport=64738\n' >$C; svc murmur; app_run --apply
eq "older port: corrected, for its own account" "users=100 640 root:murmur" "$(grep '^users=' $C) $(mode $C)"
# folders the server can only use through its group or because everybody may
bsd; C=$D/mumble-server.ini; stock >$C; svc mumble_server; chown root:mumble-server /var/db/mumble-server; chmod 775 /var/db/mumble-server; chown root:root /var/log/mumble-server; chmod 777 /var/log/mumble-server; app_cycle $C
eq "the server can still write its folders" "770 root:mumble-server 755 mumble-server:root" "$(mode /var/db/mumble-server) $(mode /var/log/mumble-server)"
apps_end
