#!/usr/bin/env bash
# lib/apps/web-proxy.sh, Privoxy, with the real program: a log file that cannot be opened again does not make the settings test
# fail, so the other fixes are still made; action-file rules only the README can judge are named: blocking turned off for a
# site (also through an alias), requests sent on to a proxy elsewhere, CONNECT to every port, the client's address handed on.
# The package's own action files give no such report.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need privoxy privoxy curl
C=/etc/privoxy/config; cp $C "$HW/config.stock"; cp -p /etc/privoxy/user.action "$HW/user.action"
trap 'apps_stop; cp "$HW/config.stock" $C; cp -p "$HW/user.action" /etc/privoxy/user.action; rm -rf /var/log/privoxy/logfile; rm -rf "$HW"' EXIT
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(privoxy)' 'PRIVOXY_CLIENTS=("10.20.30.0/24")'
svc privoxy; svc_hook privoxy "privoxy --no-daemon --user privoxy $C & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"
"$FAKE/svc-do" restart privoxy; app_run --apply
eq "the package's files: no report about action rules" 0 "$(grep -cE 'turns blocking off|sends requests for|tunnel to any port|tells websites the client' "$OUT")"
cp "$HW/config.stock" $C; printf 'debug 8\n' >>$C
cat >>/etc/privoxy/user.action <<'A'
{ letin }
.ads.example.test
{ +forward-override{forward-socks5 203.0.113.7:1080 .} }
.shop.example.test
{ +limit-connect{1-} }
/
{ +change-x-forwarded-for{add} }
/
A
sed -i '0,/^{{alias}}/s//&\nletin = -block -filter/' /etc/privoxy/user.action
eq "privoxy reads the rules" 0 "$(privoxy --config-test $C >/dev/null 2>&1 <<<'' ; echo $?)"
# a folder where its log file should be: privoxy cannot open the log again
rm -f /var/log/privoxy/logfile; mkdir -p /var/log/privoxy/logfile
app_run --apply
eq "the settings test is not stopped by the log file: debug 8 goes" "0 0" "$(grep -c '^debug 8' $C) $(has 'already fails with the settings')"
eq "named: unblock, forward, connect, address" "1 1 1 1" "$(has 'turns blocking off (-block) for .ads.example.test') $(has 'sends requests for .shop.example.test -> forward-socks5 203.0.113.7:1080 .') $(has 'tunnel to any port (+limit-connect for / (1-))') $(has 'tells websites the client')"
rm -rf /var/log/privoxy/logfile
apps_end
