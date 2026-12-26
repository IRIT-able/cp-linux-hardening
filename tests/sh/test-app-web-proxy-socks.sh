#!/usr/bin/env bash
# lib/apps/web-proxy.sh, Privoxy, Dante and sslh with the real programs: weak settings are repaired on a stand-in Linux and a
# stand-in FreeBSD, the program accepts the result, starts with it, keeps its port and still does its work.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need privoxy privoxy dante-server sslh curl python3 openssl
command -v danted >/dev/null && command -v sslh >/dev/null || { echo "SKIP danted or sslh could not be installed"; exit 0; }
line() { grep -E "^[[:space:]]*$1" "$2" | sed -E 's/^[[:space:]]+//'; }
code() { curl -ks -m 5 -o /dev/null -w '%{http_code}' "$@"; }
who() { ps -o user= -p "$(cat "$SD/pid/$1")"; }
ME=$(hostname -I | awk '{print $1}')
# A container may not look into processes of another account, so ss names no process there: the socket counts for the service tested.
ports_of() {
  [[ $OS == linux ]] && _stand_in ss "/usr/bin/ss \"\$@\" 2>/dev/null | sed -E \"/pid=/!s/\$/ users:((\\\"x\\\",pid=\$(cat $SD/pid/$1),fd=3))/\"" ||
    _stand_in sockstat "echo USER COMMAND PID FD PROTO LOCAL FOREIGN; /usr/bin/ss -H -lnt 2>/dev/null | awk -v p=\$(cat $SD/pid/$1) '{ print \"root x\", p, \"3 tcp4\", \$4, \"*:*\" }'"; }
mkdir -p "$HW/www"; echo hello >"$HW/www/index.html"; chmod 755 "$HW" "$HW/www"; python3 -m http.server -d "$HW/www" 8099 >/dev/null 2>&1 & WEB=$!
trap 'kill $WEB 2>/dev/null; apps_stop; rm -rf "$HW"' EXIT

# ---------- Privoxy ----------
STOCK=/etc/privoxy/config; cp $STOCK "$HW/privoxy.stock"; cp -p /etc/privoxy/user.action "$HW/user.action"
weak() { grep -vE '^(listen-address|enable-|logfile|toggle|allow-cgi)' "$HW/privoxy.stock" | sed "s,^confdir .*,confdir ${1%/*}," >"$1"; printf 'listen-address  :8118\ntoggle 0\nenable-remote-toggle  1\nenable-edit-actions 1 # handy\nenable-remote-http-toggle 1\nallow-cgi-request-crunching 1\nenable-proxy-authentication-forwarding 1\ncors-allowed-origin *\ndebug 1\ndebug 8\naccept-intercepted-requests 1\n' >>"$1"; chmod 666 "$1"; }
for sys in linux freebsd; do
  apps_env $sys web-proxy; apps_conf 'REQUIRED_SERVICES=(privoxy)'; C=$STOCK; O=/etc/systemd/system/privoxy.service.d/x.conf; mkdir -p "${O%/*}"
  if [[ $sys == freebsd ]]; then C=/usr/local/etc/privoxy/config; O=/etc/rc.conf; mkdir -p /usr/local/etc; cp -a /etc/privoxy /usr/local/etc/; printf 'privoxy_enable="YES"\nprivoxy_user="root"\n' >$O; u='$(sed -n "s/^privoxy_user=//p" /etc/rc.conf | tr -d \")'
  else printf '[Service]\nEnvironment=OWNER=root\n' >$O; u='$(sed -n "s/^Environment=OWNER=//p" '$O' | tail -1)'; fi
  weak $C; printf '{+ignore-certificate-errors}\n.example.test\n' >>"${C%/*}/user.action"; chmod 666 "${C%/*}/user.action"; mkdir -p "${C%/*}/CA"; openssl genrsa -out "${C%/*}/CA/cakey.pem" 2048 2>/dev/null; chmod 644 "${C%/*}/CA/cakey.pem"
  svc privoxy; svc_hook privoxy "privoxy --no-daemon --user $u $C & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; ports_of privoxy; "$FAKE/svc-do" restart privoxy
  eq "the weak one runs as root" root "$(who privoxy)"
  app_cycle $C $O "${C%/*}/user.action" "${C%/*}/CA/cakey.pem"
  eq "no changes over the web" "0 0 0 0 0" "$(app_v enable-remote-toggle $C) $(app_v enable-edit-actions $C) $(app_v enable-remote-http-toggle $C) $(app_v allow-cgi-request-crunching $C) $(app_v enable-proxy-authentication-forwarding $C)"
  eq "logging: on, without contents" "logfile 1 0 0" "$(app_v logfile $C) $(line 'debug 1$' $C | grep -c .) $(line 'debug 8' $C | grep -c .) $(line cors $C | grep -c .)"
  eq "README could want these: reported" "1 1 1 1 1" "$(has 'filters switched off (toggle 0') $(has 'certificates of websites are not checked') $(has 'accept-intercepted-requests is on') $(has 'an open proxy: everyone who can reach') $(line 'listen-address  :8118' $C | grep -c .)"
  eq "files protected" "644 root:root 644 privoxy:root 640 root:$(id -gn privoxy)" "$(mode $C) $(mode "${C%/*}/user.action") $(mode "${C%/*}/CA/cakey.pem")"
  eq "own account" "privoxy" "$(who privoxy)"
  eq "it still works" 200 "$(code -x http://127.0.0.1:8118 http://$ME:8099/)"
  apps_conf 'PRIVOXY_CLIENTS=("192.0.2.0/24" "198.51.100.0/24")'; : >"$SD/calls"; app_cycle $C
  eq "PRIVOXY_CLIENTS: this computer yes, others no" "200 000 4" "$(code -x http://127.0.0.1:8118 http://$ME:8099/) $(code -x http://$ME:8118 http://$ME:8099/) $(line permit-access $C | grep -c .)"
  eq "PRIVOXY_CLIENTS: no report" 0 "$(has 'an open proxy')"
  rm -rf /etc/systemd/system/privoxy.service.d
done
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(privoxy)'; cp "$HW/privoxy.stock" $STOCK; chmod 644 $STOCK; cp -p "$HW/user.action" /etc/privoxy/user.action; rm -f /etc/privoxy/CA/cakey.pem; svc privoxy; a=$(_state $STOCK); app_run --apply; eq "Privoxy: the package's file stays, no restart, no report" "$a|1|0|" "$(_state $STOCK)|$(has 'Privoxy: own account')|$(grep -c 'REPORT.*Privoxy' "$OUT")|$(svc_calls)"

# ---------- Dante ----------
STOCK=/etc/danted.conf; cp $STOCK "$HW/danted.stock"; useradd -m -s /bin/bash sockuser 2>/dev/null; echo 'sockuser:Kiesel-41-Boot' | chpasswd
weakd() { cat >"$1" <<X
# the old settings
internal: 0.0.0.0 port = 1080
external: $ME
socksmethod: username none
user.privileged: root
user.unprivileged: root
debug: 1
timeout.negotiate: 0
compatibility: sameport

client pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error
}
socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error connect
}
X
chmod 666 "$1"; }
for sys in linux freebsd; do
  apps_env $sys web-proxy; apps_conf 'REQUIRED_SERVICES=(dante)'; C=$STOCK; U=danted; [[ $sys == freebsd ]] && { C=/usr/local/etc/sockd.conf; U=sockd; mv /etc/danted.conf /etc/danted.off; }
  weakd $C; svc $U; svc_hook $U "danted -f $C & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; ports_of $U; "$FAKE/svc-do" restart $U
  eq "the weak one runs, and reaches local services" "200 200" "$(code -x socks5://127.0.0.1:1080 http://$ME:8099/) $(code -x socks5://127.0.0.1:1080 http://127.0.0.1:8099/)"
  app_cycle $C
  eq "no root rights for clients" "user.unprivileged: nobody" "$(line user.unprivileged $C)"
  eq "root stays where passwords are checked" "user.privileged: root" "$(line user.privileged $C)"
  eq "logging and timeouts" "logoutput: $([[ $sys == linux ]] && echo stderr || echo syslog)|debug: 0|timeout.negotiate: 30|0" "$(line logoutput $C)|$(line debug $C)|$(line timeout.neg $C)|$(line compatibility $C | grep -c .)"
  eq "open proxy reported, access kept" "1 1" "$(has 'an open proxy: any address may use it without a login') $(line 'socksmethod: username none' $C | grep -c .)"
  eq "danted accepts it" "0 644 root:root" "$(danted -V -f $C >/dev/null 2>&1; echo $?) $(mode $C)"
  eq "it works, local services are out of reach" "200 000" "$(code -x socks5://127.0.0.1:1080 http://$ME:8099/) $(code -x socks5://127.0.0.1:1080 http://127.0.0.1:8099/)"
  apps_conf 'DANTED_METHOD="username"' 'DANTED_CLIENTS=("127.0.0.0/8" "192.0.2.0/24")'; : >"$SD/calls"; app_cycle $C
  eq "README: login" "200 000" "$(code -U sockuser:Kiesel-41-Boot -x socks5://127.0.0.1:1080 http://$ME:8099/) $(code -x socks5://127.0.0.1:1080 http://$ME:8099/)"
  eq "README: networks" "2 000" "$(line 'client pass' $C | grep -c .) $(code -U sockuser:Kiesel-41-Boot -x socks5://$ME:1080 http://$ME:8099/)"
  eq "README: no report" 0 "$(has 'an open proxy')"
  weakd $C; apps_conf 'DANTED_LOCAL="yes"' 'DANTED_METHOD=""' 'DANTED_CLIENTS=()'; app_run --apply; eq "README: local services stay in reach" 200 "$(code -x socks5://127.0.0.1:1080 http://127.0.0.1:8099/)"
  # no passwords to check: the package's account is enough
  if [[ $sys == linux ]]; then weakd $C; sed -i 's/username none/none/; /sameport/d' $C; rm -f "$CONF"; apps_conf 'REQUIRED_SERVICES=(danted)' 'DANTED_CLIENTS=("192.0.2.0/24")'; app_run --apply; eq "no passwords: no root at all" "user.privileged: proxy 1" "$(line user.privileged $C) $(has 'clients need no login')"; fi
  apps_stop; pkill -x danted; sleep 0.7
done
mv /etc/danted.off /etc/danted.conf; rm -f /usr/local/etc/sockd.conf
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(danted)'; cp "$HW/danted.stock" $STOCK; chmod 644 $STOCK; svc danted; a=$(_state $STOCK); app_run --apply; eq "Dante: the package's file stays" "$a|1|" "$(_state $STOCK)|$(has 'Dante SOCKS server: no root rights')|$(svc_calls)"

# ---------- sslh ----------
STOCK=/etc/default/sslh; cp $STOCK "$HW/sslh.stock"
for sys in linux freebsd; do
  apps_env $sys web-proxy; apps_conf 'REQUIRED_SERVICES=(sslh)'
  if [[ $sys == linux ]]; then
    C=$STOCK; printf '# the old settings\nDAEMON=/usr/sbin/sslh\nDAEMON_OPTS="--user root --listen 0.0.0.0:8443 --ssh 127.0.0.1:22 --http 127.0.0.1:8099 --ssl 192.0.2.7:443 --pidfile /var/run/sslh.pid"\n' >$C
    run=". $C; sslh --foreground \$DAEMON_OPTS"
  else C=/usr/local/etc/sslh.conf; printf '# This is a basic configuration file\ntimeout: 2;\nuser: "root"; # was nobody\npidfile: "/var/run/sslh.pid";\nlisten:\n(\n    { host: "0.0.0.0"; port: "8443"; }\n);\nprotocols:\n(\n     { name: "ssh"; service: "ssh"; host: "localhost"; port: "22"; fork: true; },\n     { name: "http"; host: "127.0.0.1"; port: "8099"; },\n     { name: "tls"; host: "192.0.2.7"; port: "443"; log_level: 0; }\n);\n' >$C; run="sslh --foreground -F$C"; fi
  chmod 644 $C; svc sslh; svc_hook sslh "$run & sleep 0.7; pgrep -xo sslh >\$PIDFILE; kill -0 \$(cat \$PIDFILE)"; ports_of sslh; "$FAKE/svc-do" restart sslh
  eq "the weak one runs as root" "root 200" "$(who sslh) $(code http://127.0.0.1:8443/)"
  app_cycle $C
  if [[ $sys == linux ]]; then eq "own account, the rest stays" 1 "$(line 'DAEMON_OPTS="--user sslh --listen 0.0.0.0:8443 --ssh 127.0.0.1:22 --http 127.0.0.1:8099 --ssl 192.0.2.7:443 --pidfile /var/run/sslh.pid"' $C | grep -c .)"
  else eq "own account, the rest stays" 1 "$(line 'user: "sslh"; # was nobody' $C | grep -c .)"; fi
  eq "it runs under it and works" "sslh 200" "$(who sslh) $(code http://127.0.0.1:8443/)"
  eq "another computer behind it is reported" "1 0" "$(has '(192.0.2.7:443)') $(has '(127.0.0.1')"
  # no account named at all
  if [[ $sys == linux ]]; then sed -i 's/--user sslh //' $C; else sed -i '/^user:/d' $C; fi; app_run --apply; eq "no account named: added" 1 "$(grep -cE '^user: "sslh";|--user=? ?sslh' $C)"; eq "it runs with it" sslh "$(who sslh)"
  pkill -x sslh
done
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(sslh)'; cp "$HW/sslh.stock" $STOCK; svc sslh; a=$(_state $STOCK); app_run --apply; eq "sslh: the package's file stays" "$a|1|" "$(_state $STOCK)|$(has 'sslh: own account')|$(svc_calls)"
apps_env linux web-proxy; app_run --audit; eq "not required: not reviewed" 3 "$(grep -cE '(Privoxy|Dante SOCKS server|sslh) is installed but not in REQUIRED_SERVICES' "$OUT")"
apps_end
