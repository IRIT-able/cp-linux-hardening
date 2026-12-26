#!/usr/bin/env bash
# lib/apps/web-proxy.sh, HAProxy with the real program: weak settings are repaired on a stand-in Linux and a stand-in
# FreeBSD, haproxy accepts the result, starts with it and keeps its ports; the package's own file stays as it is.
# The other programs of that file: test-app-web-proxy-web.sh (Caddy, H2O) and test-app-web-proxy-socks.sh (Privoxy, Dante, sslh).
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need haproxy haproxy openssl curl
command -v openssl >/dev/null && command -v curl >/dev/null || { apt-get install -y -qq openssl curl >/dev/null 2>&1 </dev/null; }
STOCK=/etc/haproxy/haproxy.cfg; cp $STOCK "$HW/stock"; mkdir -p /run/haproxy /var/lib/haproxy
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HW/k" -out "$HW/c" -days 30 -subj /CN=www.example.test >/dev/null 2>&1; cat "$HW/c" "$HW/k" >/etc/haproxy/site.pem
weak() { chmod 644 /etc/haproxy/site.pem; cat >"$1" <<'X'
global
    # the old settings
    user root
    gid 0
    stats socket /run/haproxy/admin.sock mode 666 level admin
    stats socket ipv4@0.0.0.0:9999 level admin
    insecure-fork-wanted
    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets
    ssl-default-bind-ciphers ALL:eNULL:RC4   # everything
    tune.ssl.default-dh-param 1024

defaults
    mode http
    option httplog
    option dontlog-normal
    option accept-invalid-http-request
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend www
    bind *:8080
    bind *:8443 ssl crt /etc/haproxy/site.pem force-tlsv10 alpn h2,http/1.1
    no log
    default_backend app

backend app
    server a 127.0.0.1:8099 check

listen numbers
    bind *:8404
    stats enable
    stats uri /stats
    stats admin if TRUE

listen private
    bind 127.0.0.1:8405
    stats uri /

listen staff
    bind *:8406
    stats uri /
    stats auth boss:boss123
X
chmod 644 "$1"; chown root:root "$1"; }
# A container may not look into processes of another account, so ss names no process there: the socket counts for the service tested.
ports_of() {
  [[ $OS == linux ]] && _stand_in ss "/usr/bin/ss \"\$@\" 2>/dev/null | sed -E \"/pid=/!s/\$/ users:((\\\"x\\\",pid=\$(cat $SD/pid/$1),fd=3))/\"" ||
    _stand_in sockstat "echo USER COMMAND PID FD PROTO LOCAL FOREIGN; /usr/bin/ss -H -lnt 2>/dev/null | awk -v p=\$(cat $SD/pid/$1) '{ print \"root x\", p, \"3 tcp4\", \$4, \"*:*\" }'"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
line() { grep -E "^[[:space:]]*$1" "$2" | sed -E 's/^[[:space:]]+//'; }

for sys in linux freebsd; do
  apps_env $sys web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)'
  C=$STOCK; [[ $sys == freebsd ]] && C=/usr/local/etc/haproxy.conf
  weak $C; svc haproxy; svc_hook haproxy "haproxy -db -f $C & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!"; ports_of haproxy; "$FAKE/svc-do" restart haproxy
  eq "the weak one runs, its page is open" 200 "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8404/stats)"
  eq "the weak one runs as root" root "$(ps -o user= -p "$(cat "$SD/pid/haproxy")")"
  app_cycle $C /etc/haproxy/site.pem
  eq "own account and group" "user haproxy|group haproxy|1" "$(line 'user haproxy' $C)|$(line group $C)|$(grep -c '^# disabled by cp scripts: *gid 0' $C)"
  eq "no program starts" 0 "$(line insecure-fork $C | grep -c .)"
  eq "admin sockets" $'stats socket /run/haproxy/admin.sock mode 660 level admin\nstats socket 127.0.0.1:9999 level admin' "$(line 'stats socket' $C)"
  eq "TLS versions" "ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets|bind *:8443 ssl crt /etc/haproxy/site.pem alpn h2,http/1.1" "$(line ssl-default-bind-options $C)|$(line 'bind \*:8443' $C)"
  eq "ciphers, the comment stays" "1 1" "$(line 'ssl-default-bind-ciphers ECDHE-ECDSA' $C | grep -c '# everything') $(line 'tune.ssl.default-dh-param 2048' $C | grep -c .)"
  eq "logging" "1 1 0" "$(line 'log /' $C | grep -c .) $(line 'log global' $C | grep -c .) $(line '(no log|option dontlog|option accept-)' $C | grep -c .)"
  eq "locked into its folder (Linux package)" "$([[ $sys == linux ]] && echo 1 || echo 0)" "$(line chroot $C | grep -c .)"
  eq "the open page gets a login, the local one and the one with a login stay" "1 1" "$(grep -c 'http_auth(cp-stats)' $C) $(line 'stats auth boss' $C | grep -c .)"
  eq "no anonymous switching off of servers" 0 "$(line 'stats admin' $C | grep -c .)"
  eq "weak page password reported" 1 "$(has "weak password for 'boss'")"
  eq "settings and key private" "640 root:root 640 root:root" "$(mode $C) $(mode /etc/haproxy/site.pem)"
  eq "haproxy accepts it" 0 "$(haproxy -c -q -f $C >/dev/null 2>&1; echo $?)"
  eq "it runs as haproxy" haproxy "$(ps -o user= -p "$(cat "$SD/pid/haproxy")")"
  pw=$(sed -nE 's/.*haproxy statistics page, user admin:(.*)/\1/p' "$HW/state/cp-state/generated-passwords.txt" | tail -1)
  eq "the page wants the new password" "401 200 200" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8404/stats) $(curl -s -u "admin:$pw" -o /dev/null -w '%{http_code}' http://127.0.0.1:8404/stats) $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8405/)"
  eq "every port is still there" "8080 8404 8406 8443 9999" "$(/usr/bin/ss -H -lnt 2>/dev/null | grep -oE ':(8080|8404|8406|8443|9999) ' | tr -d ': ' | sort -u | paste -sd' ' -)"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -cE "boss123|$pw")"

  # a page opened after the first run gets the login that is there already
  printf 'listen later\n    bind *:8409\n    stats uri /\n' >>$C; app_run --apply
  eq "a later page: the same user list and password" "1 401 200" "$(grep -c '^userlist cp-stats' $C) $(code http://127.0.0.1:8409/) $(code -u "admin:$pw" http://127.0.0.1:8409/)"

  # the password named in the config after the first run replaces the generated one
  cp "$CONF" "$HW/conf1"; apps_conf 'HAPROXY_STATS_PASSWORD="Birke-Kanne-73-Steg"'; : >"$SD/calls"; app_cycle $C; cp "$HW/conf1" "$CONF"
  eq "another password later" "401 200 0" "$(code -u "admin:$pw" http://127.0.0.1:8404/stats) $(code -u admin:Birke-Kanne-73-Steg http://127.0.0.1:8404/stats) $(cat "$OUT" "$LOG" "$HW/audit" | grep -c Birke)"

  # what the README may ask for
  weak $C; rm -f "$HW/state/cp-state/generated-passwords.txt"; apps_conf 'HAPROXY_STATS_PASSWORD="Kiesel-Boot-41-Lampe"' 'HAPROXY_REMOTE_SOCKET="yes"'; app_run --apply
  eq "README: page password, remote admin socket" "200 1" "$(curl -s -u admin:Kiesel-Boot-41-Lampe -o /dev/null -w '%{http_code}' http://127.0.0.1:8404/stats) $(line 'stats socket ipv4@0.0.0.0:9999' $C | grep -c .)"
  eq "README: password not shown" 0 "$(cat "$OUT" "$LOG" | grep -c Kiesel)"
  weak $C; apps_conf 'HAPROXY_STATS_LOGIN="no"'; app_run --apply; eq "README: an open page stays open" "200 1" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8404/stats) $(has "anyone can read the statistics page in 'listen numbers'")"
  weak $C; a=$(_state $C); apps_conf 'HAPROXY_FIX="no"'; app_run --apply; eq "HAPROXY_FIX=no only reports" "$a" "$(_state $C)"
done

# two profiles on FreeBSD are two processes: each gets its own list of users, with one password
apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)'; printf 'haproxy_enable="YES"\nhaproxy_profiles="one two"\n' >/etc/rc.conf; svc haproxy
for p in one two; do printf 'global\n  user haproxy\n  group haproxy\n  log 127.0.0.1 local0\ndefaults\n  mode http\n  log global\n  timeout client 9s\n  timeout server 9s\n  timeout connect 9s\nlisten s\n  bind :8410\n  stats uri /\n' >/usr/local/etc/haproxy-$p.conf; done
app_cycle /usr/local/etc/haproxy-one.conf /usr/local/etc/haproxy-two.conf
eq "profiles" "1 1 0 0" "$(for p in one two; do grep -c '^userlist cp-stats' /usr/local/etc/haproxy-$p.conf; done | paste -sd' ' -) $(for p in one two; do haproxy -c -q -f /usr/local/etc/haproxy-$p.conf >/dev/null 2>&1; echo $?; done | paste -sd' ' -)"; : >/etc/rc.conf; rm -f /usr/local/etc/haproxy-*.conf

# ---- the package's own file, with nothing to repair ----
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)'; cp "$HW/stock" $STOCK; chmod 644 $STOCK; chown root:root $STOCK; svc haproxy
a=$(_state $STOCK); app_run --apply; eq "stock file untouched, no restart" "$a|1|" "$(_state $STOCK)|$(has 'HAProxy: own account')|$(svc_calls)"
# a page limited by rules, inherited pages, programs: only reported
printf '\nlisten s\n  bind *:8404\n  stats uri /\n  http-request deny unless { src 192.0.2.0/24 }\nbackend b\n  option external-check\n  external-check command /opt/check.sh\n  server x 192.0.2.9:443 ssl verify none\n' >>$STOCK; printf '#!/bin/sh\n' >/opt/check.sh; chmod 777 /opt/check.sh; sed -i 's/^global/global\n\texternal-check\n\tinsecure-fork-wanted/' $STOCK
app_run --apply; eq "reports" "1 1 1" "$(has "statistics page in 'listen s'") $(has 'runs /opt/check.sh, which is in no package') $(has "'verify none'")"; eq "the check program is protected, checks may still start it" "755 root:root 1" "$(mode /opt/check.sh) $(line insecure-fork $STOCK | grep -c .)"
# settings in two files, and the master's command line on the network
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(haproxy)'; mkdir -p /etc/haproxy/conf.d; printf 'defaults\n  mode http\n  timeout client 9s\n  timeout server 9s\n  timeout connect 9s\nlisten b\n  bind :8407 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.1\n' >/etc/haproxy/conf.d/b.cfg
cp "$HW/stock" $STOCK; cp /etc/default/haproxy "$HW/default"; printf 'EXTRAOPTS="-f /etc/haproxy/conf.d -S 0.0.0.0:9998"\n' >/etc/default/haproxy; svc haproxy
app_cycle $STOCK /etc/haproxy/conf.d/b.cfg /etc/default/haproxy
eq "second file corrected" 1 "$(grep -c 'ssl-min-ver TLSv1.2' /etc/haproxy/conf.d/b.cfg)"; eq "master command line" 'EXTRAOPTS="-f /etc/haproxy/conf.d -S /run/haproxy-master.sock"' "$(cat /etc/default/haproxy)"
cp "$HW/default" /etc/default/haproxy; rm -rf /etc/haproxy/conf.d; cp "$HW/stock" $STOCK
apps_env linux web-proxy; app_run --audit; eq "not required: not reviewed" 1 "$(has 'HAProxy is installed but not in REQUIRED_SERVICES')"
apps_end
