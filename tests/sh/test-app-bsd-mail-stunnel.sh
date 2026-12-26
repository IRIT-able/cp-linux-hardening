#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, stunnel with the real program on a stand-in Linux and a stand-in FreeBSD: a tunnel that runs as root with old
# encryption and a shell for whoever connects is repaired and still carries a connection; the sample file changes in little.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30; apps_need stunnel stunnel4; apps_need openssl openssl; apps_need python3 python3; id stunnel >/dev/null 2>&1 || useradd -r stunnel
( cd "$HW" && apt-get download stunnel4 >/dev/null 2>&1 && dpkg-deb -x stunnel4_*.deb x ) </dev/null; S=$(find "$HW/x" -name 'stunnel.conf-sample*' | head -1)
printf '#!/bin/sh\nnc -l 4444 -e /bin/sh\n' >/usr/local/bin/qa-shell; chmod 755 /usr/local/bin/qa-shell
setsid python3 -m http.server 8088 --bind 127.0.0.1 --directory "$HW/fake" >/dev/null 2>&1 & WEB=$!
paths() { E=/etc A=stunnel4 P=/run/stunnel4 N=stunnel4; [[ $1 == freebsd ]] && { E=/usr/local/etc A=stunnel P=/var/run/stunnel N=stunnel; }; D=$E/stunnel C=$E/stunnel/stunnel.conf; }
fresh() { apps_env $1 bsd-mail; paths $1; rm -rf $D /var/run/stunnel; mkdir -p $D $P; [[ $1 == linux ]] && chown stunnel4 $P; printf 'stunnel_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(stunnel)'
  openssl req -x509 -newkey rsa:2048 -nodes -keyout $D/web.key -out $D/web.crt -days 30 -subj /CN=web.example.org >/dev/null 2>&1; }
# Debian's own start script, which finds the running tunnel by the pid file the settings name; on FreeBSD rc.d gives it a signal, too
run() { local s="for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':8443 ' || break; sleep 0.25; done; stunnel $C || exit 1"; [[ $N == stunnel4 ]] && s="/etc/init.d/stunnel4 restart || exit 1"
  echo "$s; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':8443 ' && pgrep -o -f 'stunnel4? $C' >\$PIDFILE && exit 0; sleep 0.25; done; exit 1"; }

for sys in linux freebsd; do
  fresh $sys; : >/var/log/qa-stunnel.log
  cat >$C <<X
pid = /run/qa-stunnel.pid
setuid = root
debug = 0
output = /var/log/qa-stunnel.log
compression = zlib
[web]
accept = 0.0.0.0:8443
connect = 127.0.0.1:8088
cert = $D/web.crt
key = $D/web.key
sslVersionMin = TLSv1
options = -NO_SSLv3
options = NO_TICKET
ciphers = ALL:eNULL
securityLevel = 0
TIMEOUTidle = 0
[mail]
client = yes
accept = 8025
connect = mail.example.net:465
X
  sed -i '/^compression/d' $C   # Debian's OpenSSL has none, so stunnel does not start with it
  chmod 666 $C; chmod 644 $D/web.key; chmod 777 $D
  svc $N 8443 8025; svc_hook $N "$(run)"; "$FAKE/svc-do" restart $N; eq "the weak tunnel runs as root" root "$(ps -o user= -p "$(cat "$SD/real/$N" 2>/dev/null)")"
  app_cycle $C $D/web.key
  eq "gives up root" "$A $A" "$(app_v setuid $C) $(app_v setgid $C)"; eq "it runs as its own account" $A "$(ps -o user:20= -p "$(cat "$SD/real/$N")" | tr -d ' ')"
  eq "pid file where it may write" "$P/stunnel.pid 1" "$(app_v pid $C) $([[ -s $P/stunnel.pid ]] && echo 1)"
  eq "log" "notice $A" "$(app_v debug $C) $(/usr/bin/stat -c %U /var/log/qa-stunnel.log)"
  eq "encryption" "TLSv1.2 2 NO_TICKET 43200" "$(app_v sslVersionMin $C) $(app_v securityLevel $C) $(app_v options $C) $(app_v TIMEOUTidle $C)"; eq "ciphers" "" "$(app_v ciphers $C)"
  eq "ports and addresses stay" "8025 2" "$(app_v accept $C) $(grep -c '^accept' $C)"
  eq "files" "644 640 root:$A 755" "$(/usr/bin/stat -c %a $C) $(mode $D/web.key) $(/usr/bin/stat -c %a $D)"
  eq "reported: who answers, an open unencrypted end" "1 1" "$(has '[mail] in '$C' does not check who answers at mail.example.net:465') $(has 'takes unencrypted connections from every machine (accept = 8025)')"
  eq "it still carries a connection" 200 "$(python3 -I -c 'import ssl, urllib.request as u; c = ssl._create_unverified_context(); print(u.urlopen("https://127.0.0.1:8443/", timeout=10, context=c).status)')"
  eq "nothing older than TLS 1.2" 0 "$(openssl s_client -connect 127.0.0.1:8443 -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null 2>/dev/null | grep -c 'Cipher is [A-Z]')"
  apps_stop; pkill stunnel

  # a door that is open, with nothing but a shell behind it; no pid file, and a log that is not there yet
  fresh $sys; rm -f /var/log/qa-new.log; printf '[ok]\naccept = 127.0.0.1:8443\nconnect = 127.0.0.1:8088\ncert = %s/web.crt\nkey = %s/web.key\n[door]\naccept = 4444\nexec = /bin/sh\nexecArgs = sh -i\ncert = %s/web.crt\nkey = %s/web.key\n' $D $D $D $D >$C
  [[ $sys == freebsd ]] && sed -i "1i pid = $P/stunnel.pid" $C
  svc $N 8443; svc_hook $N "$(run)"; "$FAKE/svc-do" restart $N; echo '8443 4444' >"$SD/listen/$N"; svc_hook $N "echo 8443 >$SD/listen/$N; $(run)"; sed -i '1i output = /var/log/qa-new.log' $C; app_cycle $C
  eq "a bare shell for whoever connects goes, its port too" "0 0 0" "$(grep -cE '^(exec|accept = 4444)' $C) $(/usr/bin/ss -H -lnt | grep -c ':4444 ') $(grep -cE 'refused|not accepted|ERROR' "$OUT")"
  eq "... the new settings are in effect: own account, own log" "$A $A 1" "$(ps -o user:20= -p "$(cat "$SD/real/$N")" | tr -d ' ') $(/usr/bin/stat -c %U /var/log/qa-new.log) $(pgrep -c -f "stunnel4? $C")"; apps_stop; pkill stunnel
  # nothing but the door: stunnel would not start without a section, so the shell goes and the section stays
  fresh $sys; printf 'pid = %s/stunnel.pid\n[door]\naccept = 127.0.0.1:8443\nexec = /bin/sh\nexecArgs = sh\npty = yes\ncert = %s/web.crt\nkey = %s/web.key\n' $P $D $D >$C; svc $N 8443; svc_hook $N "$(run)"; "$FAKE/svc-do" restart $N
  # Debian: every file is a stunnel of its own, a sound one beside it does not help
  [[ $sys == linux ]] && printf 'pid = %s/a.pid\n[a]\naccept = 127.0.0.1:8444\nconnect = 127.0.0.1:8088\ncert = %s/web.crt\nkey = %s/web.key\n' $P $D $D >$D/a.conf && "$FAKE/svc-do" restart $N
  sh8443() { python3 -I -c 'import socket, ssl
c = ssl._create_unverified_context(); s = c.wrap_socket(socket.create_connection(("127.0.0.1", 8443), 10)); s.settimeout(5)
d = b""
try:
    s.sendall(b"echo qa$((6 * 7))\n")
    while b"qa42" not in d:
        x = s.recv(300)
        if not x: break
        d += x
except OSError: pass
print(int(b"qa42" in d))'; }
  eq "the door opens" 1 "$(sh8443)"; app_cycle $C; eq "the last section: no shell any more, no root" "0 $A 0" "$(sh8443) $(ps -o user:20= -p "$(cat "$SD/real/$N")" | tr -d ' ') $(grep -cE 'refused|not accepted|ERROR' "$OUT")"; apps_stop; pkill stunnel
  # somebody's own script behind the shell is only reported
  fresh $sys; printf '#!/bin/sh\ndate\n' >/opt/qa-own.sh; printf '[own]\naccept = 127.0.0.1:4446\nexec = /bin/sh\nexecArgs = sh /opt/qa-own.sh\ncert = %s/web.crt\nkey = %s/web.key\n' $D $D >$C; svc $N; app_run --apply
  eq "somebody's own script stays, reported" "1 1" "$(grep -c '^exec = ' $C) $(has 'runs /opt/qa-own.sh for whoever connects, a program from no package')"

  # tunnels that lead out of the private networks: the one that takes TLS off goes, one to a mail provider is reported; stock limits
  tun() { printf '[%s]\naccept = %s\nconnect = %s\ncert = %s/web.crt\nkey = %s/web.key\n' "$1" "$2" "$3" $D $D; }
  relays() { fresh $sys; chown $A $P; { printf 'pid = %s/stunnel.pid\nsetuid = %s\nsetgid = root\ndebug = daemon.7\n' $P $A; tun ok 127.0.0.1:8443 127.0.0.1:8088; printf 'renegotiation = yes\nsessionCacheTimeout = 86400\nTIMEOUTbusy = 900\nTIMEOUTidle = 99999\n'
      tun out 5123 203.0.113.9:9000; tun lan 5125 192.168.7.7:80; printf '[smtp]\nclient = yes\naccept = 8025\nconnect = 203.0.113.10:465\n'; } >$C
    [[ $sys == linux ]] && { printf 'pid = %s/zz.pid\n' $P; tun relay 5124 203.0.113.9:9001; } >$D/zz-relay.conf
    svc $N; svc_hook $N "$(run)"; "$FAKE/svc-do" restart $N; }
  on() { /usr/bin/ss -H -lnt | grep -cE ":($1) "; }
  relays; eq "the relays listen" $([[ $sys == linux ]] && echo 4 || echo 3) "$(on '5123|5124|5125|8025')"; app_cycle $C $D/zz-relay.conf
  eq "a tunnel nobody asked for goes, the others stay" "0 1 1 1 0" "$(on '5123|5124') $(on 5125) $(on 8025) $(on 8443) $(grep -cE 'refused|not accepted|ERROR' "$OUT")"
  eq "... reported, with the way to keep it" "1 1" "$(has '[out] in '$C' is switched off') $(has '[smtp] in '$C' takes connections from every machine (port 8025)')"
  [[ $sys == linux ]] && eq "... a file with nothing else is set aside" "$D/zz-relay.conf.disabled-by-cp" "$(ls $D/zz-relay*)"
  eq "group, log level with its facility, limits" "$A daemon.notice no 300 300 43200" "$(app_v setgid $C) $(app_v debug $C) $(app_v renegotiation $C) $(app_v sessionCacheTimeout $C) $(app_v TIMEOUTbusy $C) $(app_v TIMEOUTidle $C)"; apps_stop; pkill stunnel
  relays; apps_conf 'STUNNEL_KEEP=(out)'; app_cycle $C; eq "STUNNEL_KEEP: this one stays, and it is the whole list" "1 0 1 1" "$(on 5123) $(on '8025|5124') $(on 5125) $(on 8443)"; apps_stop; pkill stunnel
  relays; apps_conf "$([[ $sys == linux ]] && echo UFW_ALLOW || echo FW_ALLOW)=(\"5120:5124/tcp\")"; app_run --apply; eq "a port of the firewall list keeps its tunnel" $([[ $sys == linux ]] && echo 2 || echo 1) "$(on '5123|5124')"; apps_stop; pkill stunnel
  fresh $sys; tun out 5123 203.0.113.9:9000 >$C; svc $N; app_run --apply; eq "never the last tunnel" "1 1" "$(grep -c '^\[out\]' $C) $(has 'no other tunnel would be left')"
  fresh $sys; { tun ok 127.0.0.1:8443 127.0.0.1:8088; printf '[door]\naccept = 4444\nexec = /usr/local/bin/qa-shell\n'; } >$C; svc $N; apps_conf 'STUNNEL_KEEP=(door)'; app_run --apply
  eq "a program the README's tunnel runs is reported" "1 1" "$(grep -c '^exec = ' $C) $(has 'because STUNNEL_KEEP names it')"

  # a shell for whoever connects goes with its section; a program of the README stays, and with it root
  fresh $sys; printf '[ok]\naccept = 127.0.0.1:8443\nconnect = 127.0.0.1:8088\ncert = %s/web.crt\nkey = %s/web.key\n[door]\naccept = 4444\nexec = /usr/local/bin/qa-shell\nexecArgs = qa-shell\ncert = %s/web.crt\n' $D $D $D >$C
  svc $N; app_cycle $C; eq "a shell for whoever connects" "0 1 1" "$(grep -cE '^(\[door\]|exec|accept = 4444)' $C) $(grep -c '^\[ok\]' $C) $(has '[door] ran /usr/local/bin/qa-shell for whoever connects')"
  [[ -n $S ]] || continue
  # the port's sample gives up root and names the pid file of its start script; Debian's own change is the account
  fresh $sys; case $S in *.gz) zcat "$S" ;; *) cat "$S" ;; esac | tr -d '\r' >$C; cp $C "$HW/s"; svc $N; app_cycle $C
  eq "sample file" "$([[ $sys == linux ]] && echo "pid = $P/stunnel.pid setgid = $A setuid = $A" || echo "pid = $P/stunnel.pid setgid = $A setuid = $A")" "$(diff "$HW/s" $C | sed -n 's/^[<>] //p' | sort | paste -sd' ')"
done
# FreeBSD's port sets the account in conf.d/00-daemon.conf, which the settings include: that is where root goes, and a sound one stays
fresh freebsd; mkdir -p $D/conf.d; printf 'pid = %s/stunnel.pid\nsetuid = root\nsetgid = root\n' $P >$D/conf.d/00-daemon.conf; printf 'include = %s/conf.d\n[ok]\naccept = 127.0.0.1:8443\nconnect = 127.0.0.1:8088\ncert = %s/web.crt\nkey = %s/web.key\n' $D $D $D >$C; cp $C "$HW/s"
svc stunnel 8443; svc_hook stunnel "$(run)"; "$FAKE/svc-do" restart stunnel; app_cycle $C $D/conf.d/00-daemon.conf
eq "the account in conf.d" "stunnel stunnel stunnel " "$(app_v setuid $D/conf.d/00-daemon.conf) $(app_v setgid $D/conf.d/00-daemon.conf) $(ps -o user:20= -p "$(cat "$SD/real/stunnel")" | tr -d ' ') $(diff "$HW/s" $C)"; cp $D/conf.d/00-daemon.conf "$HW/d"
app_run --apply; eq "a sound one stays" " " "$(diff "$HW/s" $C) $(diff "$HW/d" $D/conf.d/00-daemon.conf)"; apps_stop; pkill stunnel

# an instance of Debian's template: systemd watches it, and the folder for a pid file is not there after a boot
fresh linux; printf 'foreground = yes\npid = /run/qa.pid\n[a]\naccept = 127.0.0.1:8443\nconnect = 127.0.0.1:8088\ncert = %s/web.crt\nkey = %s/web.key\n' $D $D >$D/web.conf; svc stunnel@web; : >$C; rm -f $C; app_cycle $D/web.conf
eq "an instance: own account, no pid file" "stunnel4 " "$(app_v setuid $D/web.conf) $(app_v pid $D/web.conf)"
kill $WEB
apps_env linux bsd-mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'stunnel is installed but not in REQUIRED_SERVICES')"
apps_end
