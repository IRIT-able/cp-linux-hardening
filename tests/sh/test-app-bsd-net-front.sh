#!/usr/bin/env bash
# lib/apps/bsd-net.sh: ser2net and hitch as FreeBSD's ports lay them out, nghttpx on both systems. Weak files are repaired, the
# ports' samples stay nearly as they are, and the real programs (Debian's) start with the result and still pass requests on.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=setup; apps_need original-awk original-awk   # the awk FreeBSD has
apps_need ser2net ser2net; apps_need hitch hitch; apps_need nghttpx nghttp2-proxy; apps_need curl curl
for a in hitch www; do id $a >/dev/null 2>&1 || useradd -r $a; done; getent group wheel >/dev/null || groupadd wheel
E=/usr/local/etc; act() { grep -vE '^[[:space:]]*(#|$)' "$1"; }; mkdir -p $E/ssl $E/ser2net $E/nghttpx /var/cache/hitch /etc/qa
bsd_pkg() { [[ $OS == freebsd ]] || return 0; _stand_in pkg 'echo /bin/true'; _stand_in awk 'exec original-awk "$@"'; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HW/k" -out "$HW/c" -days 9 -subj /CN=example.org 2>/dev/null; cat "$HW/k" "$HW/c" >$E/ssl/site.pem; cp "$HW/k" $E/ssl/site.key; cp "$HW/c" $E/ssl/site.crt
free() { echo "for i in 1 2 3 4 5 6 7 8; do ss -lnt | grep -q ':$1 ' || break; sleep 0.5; done;"; }
mkdir -p "$HW/www"; echo hello >"$HW/www/index.html"; ( cd "$HW/www" && exec python3 -m http.server 8000 --bind 127.0.0.1 ) >/dev/null 2>&1 & WEB=$!
tls() { local x; x=$(openssl s_client -connect "127.0.0.1:$1" -"$2" -cipher 'ALL:@SECLEVEL=0' </dev/null 2>&1); grep -cE 'Cipher is [A-Z]' <<<"$x"; }

# ---------- ser2net ----------
C=$E/ser2net/ser2net.yaml; S2=$(command -v ser2net)
s2_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(ser2net)' "$@"; printf 'ser2net_enable="YES"\n' >/etc/rc.conf; svc ser2net; svc_hook ser2net "$(free 2000) $S2 -n -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
s2_env; sed 's,ttyS,cuad,' /etc/ser2net.yaml >$C; chmod 644 $C; cp $C "$HW/before"; app_cycle $C /etc/rc.conf; eq "ser2net: the sample stays" "" "$(diff "$HW/before" $C)"
s2_env 'SER2NET_PORTS=(2000)'; cat >$C <<'X'
%YAML 1.1
---
define: &banner \r\nport \p\r\n
admin: &adm
    accepter: telnet,tcp,2099
connection: &till
    accepter: tcp,2000
    enable: on
    options:
      banner: *banner
      kickolduser: true
      trace-both: "/var/tmp/line"
    connector: serialdev,/dev/ttyS0,9600n81,local
connection: &scale
    accepter: tcp,2001
    connector: serialdev,/dev/ttyS1,9600n81,local
X
chmod 666 $C; chmod 777 ${C%/*}; app_cycle $C /etc/rc.conf
eq "ser2net: no control port, no copy, only the README's port" "0 0 0 1 1" "$(act $C | grep -c '^admin') $(act $C | grep -c trace) $(act $C | grep -c 'tcp,2001') $(act $C | grep -c 'tcp,2000') $(act $C | grep -c kickolduser)"
eq "ser2net: modes" "644 755" "$(mode $C | cut -d' ' -f1) $(mode ${C%/*} | cut -d' ' -f1)"
"$FAKE/svc-do" restart ser2net; eq "ser2net: the real one listens on that port only" "1 0" "$(ss -lnt | grep -c ':2000 ' | sed 's/[2-9]/1/') $(ss -lnt | grep -cE ':(2001|2099) ')"; apps_stop
# the accepter in the words of the port's sample, and with an address
s2_env 'SER2NET_PORTS=(2000 2004)'; printf '%%YAML 1.1\n---\nconnection: &till\n    accepter: telnet,tcp,0.0.0.0,2000   # till\n    connector: serialdev,/dev/ttyS0,9600n81,local\nconnection: &scale\n    accepter: telnet(rfc2217),tcp,2001\n    connector: serialdev,/dev/ttyS1,9600n81,local\nconnection: &door\n    accepter: telnet(rfc2217=true),tcp,0.0.0.0,2004\n    connector: serialdev,/dev/ttyS2,9600n81,local\nconnection: &here\n    accepter: telnet(rfc2217),tcp,localhost,2005\n    connector: serialdev,/dev/ttyS3,9600n81,local\n' >$C; cp $C "$HW/before"; app_cycle $C
eq "ser2net: only the port the README does not name goes" "connection: &scale|    accepter: telnet(rfc2217),tcp,2001|    connector: serialdev,/dev/ttyS1,9600n81,local" "$(diff "$HW/before" $C | sed -n 's/^< //p' | paste -sd'|')"
eq "ser2net: the README's ports are open" "1 1 0" "$(for p in 2000 2004 2001; do ss -lnt | grep -c "0.0.0.0:$p "; done | paste -sd' ')"; apps_stop
s2_env; cp "$HW/before" $C; app_run --audit; eq "ser2net: without SER2NET_PORTS each one is named" "1 1 0" "$(has 'connection on port 2000 ') $(has 'connection on port 2001 ') $(has 'port 2005')"

# ---------- hitch ----------
C=$E/hitch.conf; H=$(command -v hitch)
hi_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(hitch)' "$@"; printf 'hitch_enable="YES"\n' >/etc/rc.conf; svc hitch; svc_hook hitch "$(free 8443) $H --config=$C --daemon=off & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; }
sample() { # the port's files/hitch.conf.sample.in, with a certificate
  printf '# NOTE: all config file parameters can be overriden\nfrontend = "[*]:8443"\nbackend = "[127.0.0.1]:8000"\npem-file = "%s"\n# tls = on\n# ssl = off\nciphers = ""\nprefer-server-ciphers = off\nssl-engine = ""\nocsp-dir = "/var/cache/hitch"\nworkers = 1\nbacklog = 100\nkeepalive = 3600\nchroot = ""\nuser = "hitch"\ngroup = "hitch"\nquiet = off\nsyslog = on\nsyslog-facility = "daemon"\ndaemon = on\nwrite-ip = off\nwrite-proxy-v2 = off\n' $E/ssl/site.pem >$C; }
hi_env; sample; chmod 644 $C; chmod 600 $E/ssl/site.pem; cp $C "$HW/before"; "$FAKE/svc-do" restart hitch; app_cycle $C /etc/rc.conf
eq "hitch: sample: the server's order only" "prefer-server-ciphers = on" "$(diff "$HW/before" $C | sed -n 's/^> //p')"; eq "hitch: passes requests on" hello "$(curl -sk -m 5 https://127.0.0.1:8443/)"
hi_env; sample; sed -i -E 's/^# tls = on/tls-protos = TLSv1.0 TLSv1.1 TLSv1.2/; s/^ciphers = .*/ciphers = "ALL:RC4:@SECLEVEL=0"/; s/^(user|group) = .*/\1 = "root"/; s/^syslog = on/syslog = off\nlog-level = 0\nsni-nomatch-abort = off/' $C; sed -i '/^prefer-server/d' $C
printf 'hitch_huser="root"\nhitch_hgroup="wheel"\n' >>/etc/rc.conf; chmod 666 $C; chmod 644 $E/ssl/site.pem; "$FAKE/svc-do" restart hitch; app_cycle $C /etc/rc.conf $E/ssl/site.pem
eq "hitch: TLS, log, account" "tls-protos = TLSv1.2 TLSv1.3|user = \"hitch\"|group = \"hitch\"|syslog = on|log-level = 1" "$(act $C | grep -E '^(tls|syslog |log-level|user|group)' | paste -sd'|')"; eq "hitch: weak ciphers gone" 0 "$(act $C | grep -c RC4)"
eq "hitch: rc.conf" "hitch hitch" "$(sed -nE 's/^hitch_h(user|group)="(.*)"/\2/p' /etc/rc.conf | paste -sd' ')"; eq "hitch: modes" "644 640" "$(mode $C | cut -d' ' -f1) $(mode $E/ssl/site.pem | cut -d' ' -f1)"
eq "hitch: the real one: TLS 1.2 yes, 1.1 no, requests still arrive, as hitch" "1 0 hello hitch" "$(tls 8443 tls1_2) $(tls 8443 tls1_1) $(curl -sk -m 5 https://127.0.0.1:8443/) $(ps -eo user,args | awk '/[h]itch --config/ && $1 != "root" { print $1; exit }')"
hi_env; sample; chmod 644 $E/ssl/site.pem; printf 'TLS_KEY = %s\n' $E/ssl/site.pem >/etc/qa/mail.conf; app_run --apply; eq "hitch: a key another program uses is only named" "644 1" "$(mode $E/ssl/site.pem | cut -d' ' -f1) $(has '/etc/qa/mail.conf uses it too')"; rm -f /etc/qa/mail.conf; apps_stop

# ---------- nghttpx ----------
N=$(command -v nghttpx)
for sys in linux freebsd; do
  C=$([[ $sys == linux ]] && echo /etc/nghttpx/nghttpx.conf || echo $E/nghttpx/nghttpx.conf); U=$([[ $sys == linux ]] && echo www-data || echo www); [[ $sys == linux ]] && cp $C "$HW/stock"
  ng_env() { apps_env $sys bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(nghttpx)' "$@"; [[ $sys == freebsd ]] && printf 'nghttpx_enable="YES"\n' >/etc/rc.conf; svc nghttpx; svc_hook nghttpx "$(free 3443) $(free 3000) $N --conf=$C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; }
  ng_env
  if [[ $sys == linux ]]; then sed 's/^backend=.*/backend=127.0.0.1,8000/' "$HW/stock" >$C; P=http://127.0.0.1:3000/
  else P=https://127.0.0.1:3443/; printf 'backend=127.0.0.1,8000\nfrontend=*,3443\nprivate-key-file=%s\ncertificate-file=%s\naccesslog-file=/var/log/nghttpx-access.log\nerrorlog-file=/var/log/nghttpx-error.log\nstrip-incoming-x-forwarded-for=yes\nadd-x-forwarded-for=yes\nstrip-incoming-forwarded=yes\nadd-forwarded=by,for,host,proto\nforwarded-by=ip\nforwarded-for=ip\n' $E/ssl/site.key $E/ssl/site.crt >$C; fi
  chmod 644 $C; chmod 600 $E/ssl/site.key; cp $C "$HW/before"; "$FAKE/svc-do" restart nghttpx; app_cycle $C
  eq "$sys: nghttpx sample: an account of its own$([[ $sys == linux ]] && echo ", a log")" "$([[ $sys == linux ]] && echo "accesslog-syslog=yes user=www-data" || echo "user=www")" "$(diff "$HW/before" $C | sed -n 's/^> //p' | sort | paste -sd' ')"
  eq "$sys: nghttpx sample: passes requests on, the worker is $U" "hello $U" "$(curl -sk -m 5 $P) $(ps -eo user:20,args | awk '/[n]ghttpx --conf/ && $1 != "root" { print $1; exit }')"
  ng_env 'NGHTTPX_PROXY="no"'
  printf 'backend=127.0.0.1,8000\nfrontend=0.0.0.0,3443\nfrontend=*,8011;api;no-tls\nprivate-key-file=%s\ncertificate-file=%s\ntls-min-proto-version=TLSv1.0\ntls-proto-list=TLSv1.1,TLSv1.0\nciphers=ALL:eNULL:@SECLEVEL=0\nno-http2-cipher-black-list=yes\nhttp2-proxy=yes\nfrontend-read-timeout=0\nworker-frontend-connections=0\nlog-level=FATAL\naccesslog-file=/dev/null\nuser=root\ninsecure=yes\n' $E/ssl/site.key $E/ssl/site.crt >$C
  chmod 666 $C; chmod 644 $E/ssl/site.key; "$FAKE/svc-do" restart nghttpx; app_cycle $C $E/ssl/site.key
  eq "$sys: nghttpx: account, TLS, limits, log level" "$U TLSv1.2 10000 NOTICE no" "$(for k in user tls-min-proto-version worker-frontend-connections log-level http2-proxy; do app_v $k $C; done | paste -sd' ')"
  eq "$sys: nghttpx: weak lines are off" 0 "$(act $C | grep -cE '^(tls-proto-list|ciphers|no-http2-cipher|frontend-read-timeout)')"; eq "$sys: nghttpx: the API is for this machine" "frontend=127.0.0.1,8011;api;no-tls" "$(act $C | grep ';api')"
  eq "$sys: nghttpx: the firewall looks at the API's port again" 1 "$(grep -c '^nghttpx 8011' "$HW/state/cp-state/firewall-again")"; rm -f "$HW/state/cp-state/firewall-again"
  eq "$sys: nghttpx: a log" "$([[ $sys == linux ]] && echo yes || echo /var/log/nghttpx-access.log)" "$([[ $sys == linux ]] && app_v accesslog-syslog $C || app_v accesslog-file $C)"; eq "$sys: nghttpx: insecure=yes is named" 1 "$(has "does not check its backend's certificate")"
  eq "$sys: nghttpx: modes" "644 640" "$(mode $C | cut -d' ' -f1) $(mode $E/ssl/site.key | cut -d' ' -f1)"
  eq "$sys: nghttpx: the real one: TLS 1.2 yes, 1.1 no, requests still arrive" "1 0 hello" "$(tls 3443 tls1_2) $(tls 3443 tls1_1) $(curl -sk -m 5 https://127.0.0.1:3443/)"
  eq "$sys: nghttpx: the API is on this machine only" "1 0" "$(ss -lnt | grep -c '127.0.0.1:8011 ') $(ss -lnt | grep -cE '(0.0.0.0|\*|\[::\]):8011 ')"
  ng_env; printf 'backend=127.0.0.1,8000\nfrontend=0.0.0.0,3000;no-tls\nhttp2-proxy=yes\nuser=%s\nerrorlog-syslog=yes\naccesslog-syslog=yes\n' $U >$C; app_cycle $C; eq "$sys: nghttpx: a forward proxy is not touched without the README's word, but named" "yes 1" "$(app_v http2-proxy $C) $(has 'forward proxy to everywhere')"; apps_stop
  ng_env; printf 'backend=127.0.0.1,8000\nfrontend = 0.0.0.0,3000;no-tls\n' >$C; a=$(_state $C); app_run --apply; eq "$sys: nghttpx: broken before: no restart" "$a 1 " "$(_state $C) $(has 'already fails with the settings as they are') $(svc_calls)"
done
kill $WEB 2>/dev/null
apps_end
