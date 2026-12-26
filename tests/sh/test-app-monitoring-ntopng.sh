#!/usr/bin/env bash
# lib/apps/monitoring.sh: ntopng. The page asks for a login again, root goes, options the README needs stay. With the real program where
# the system has a package (Ubuntu); on Debian 12, which has none, only the edits are tested, on a file written like the packaged one.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60   # a busy machine starts these programs slowly; a failed start is still noticed at once
REAL=1; ( apps_need ntopng ntopng ) >"$HW/need"; command -v ntopng >/dev/null || { REAL=0; cat "$HW/need"; echo "ntopng: testing the edits only, with a stand-in for the program"; printf '#!/bin/sh\nexec sleep 600\n' >/usr/local/bin/ntopng; chmod 755 /usr/local/bin/ntopng; id ntopng >/dev/null 2>&1 || useradd -r -U ntopng; }
( apps_need redis-server redis-server ) >/dev/null; ( redis-server --port 6379 --save '' --daemonize yes >/dev/null 2>&1 )
mkdir -p /var/lib/ntopng /var/log/ntopng; chown ntopng: /var/lib/ntopng
C=/etc/ntopng.conf; STOCK='# DO NOT REMOVE the following option, required for daemonization.\n-e=\n\n#-i=eth0\n# * Port on which ntopng will listen for the web-UI.\n-w=3000\n'
if (( REAL )); then cp $C "$HW/stock"; else printf "$STOCK" >"$HW/stock"; fi
page() { local r; exec 7<>/dev/tcp/127.0.0.1/3000 || return; printf 'GET /lua/admin/users.lua HTTP/1.0\r\n\r\n' >&7; r=$(timeout 5 head -c 400 <&7 | tr -d '\0' | head -1); exec 7>&-; printf '%s\n' "$r"; }
# A container may not listen on a network card, so it reads an empty capture file. It stops slowly, and answers 403 until it is ready.
printf '\xd4\xc3\xb2\xa1\x02\0\x04\0\0\0\0\0\0\0\0\0\xff\xff\0\0\x01\0\0\0' >/tmp/empty.pcap; chmod 644 /tmp/empty.pcap
start() {
  local i; for i in $(seq 100); do ss -H -lnt | grep -q ':3000 ' || break; (( i == 40 )) && pkill -9 -x ntopng; sleep 0.5; done
  sed 's/^-e=.*//' $C >/tmp/run.conf; ntopng /tmp/run.conf >/tmp/ntopng.log 2>&1 & echo $! >"$PIDFILE"
  for i in $(seq 90); do ss -H -lnt | grep -q ':3000 ' && ! page | grep -q ' 403 ' && break; kill -0 "$(cat "$PIDFILE")" || return 1; sleep 1; done; }
export -f start page; export C

apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(ntopng)'
{ cat "$HW/stock"; printf -- '-i=/tmp/empty.pcap\n--disable-login=1\n-s=\n-q=\n-S=local\n-m=10.0.0.0/8\n'; } >$C; chmod 666 $C; touch /var/lib/ntopng/old; chown root /var/lib/ntopng/old
svc ntopng; if (( REAL )); then svc_hook ntopng start; "$FAKE/svc-do" restart ntopng; eq "without a login everybody is in (before)" 1 "$(page | grep -c ' 200 ')"; fi
app_cycle $C
eq "login, account and sign-out options off, the others stay" "-S=local -e= -i=/tmp/empty.pcap -m=10.0.0.0/8 -w=3000" "$(grep '^-' $C | sort | paste -sd' ' -)"
eq "own account" "1 0 ntopng" "$(grep -c 'disabled by cp scripts: -s=' $C) $(mode $C | grep -c '^666') $(stat -c %U /var/lib/ntopng/old)"
if (( REAL )); then
  eq "it asks for a login now" 1 "$(page | grep -c ' 302 ')"; eq "it runs as ntopng" ntopng "$(ps -o user= -p "$(cat "$SD/pid/ntopng")")"
  eq "default password told" 1 "$(app_run --audit; has 'default password (admin/admin)')"
fi
redis-cli set ntopng.user.admin.password 5f4dcc3b5aa765d61d8327deb882cf99 >/dev/null; app_run --audit; eq "another password: no word" 0 "$(has 'default password')"
redis-cli set ntopng.user.admin.password 21232f297a57a5a743894a0e4a801fc3 >/dev/null; app_run --audit; eq "default password in the database" 1 "$(has 'default password')"
apps_stop; apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(ntopng)'; cp "$HW/stock" $C; chmod 644 $C; app_run --apply; eq "stock: untouched" "" "$(diff "$HW/stock" $C)"
printf -- '-U=root\n-r=:Geheim99@3\n' >>$C; app_run --apply; eq "root off; a file with a password private, the password not shown" "0 640 root:ntopng 0" "$(grep -c '^-U' $C) $(mode $C) $(cat "$OUT" "$LOG" | grep -c Geheim)"

apps_env freebsd monitoring; apps_conf 'REQUIRED_SERVICES=(ntopng)'; svc ntopng; printf 'ntopng_enable="YES"\nntopng_flags="-l 1 -w 3000 -s -m 10.0.0.0/8 --disable-autologout"\n' >/etc/rc.conf
app_cycle /etc/rc.conf; eq "ntopng_flags" 'ntopng_flags="-w 3000 -m 10.0.0.0/8"' "$(grep flags /etc/rc.conf)"
apps_env linux monitoring; app_run --audit; eq "not required: not reviewed" 1 "$(has 'ntopng is installed but not in REQUIRED_SERVICES')"
redis-cli shutdown nosave >/dev/null 2>&1
apps_end
