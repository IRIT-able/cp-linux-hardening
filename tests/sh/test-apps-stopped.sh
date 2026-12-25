#!/usr/bin/env bash
# 110-apps-desktop.sh: a service the config switched off is hardened but never started again; a running one is restarted.
# The servers are stand-ins and systemctl keeps a list of running units. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-stopped: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/on" "$W/st"
cat >"$W/stub/systemctl" <<S
#!/bin/bash
a=(); for x; do [[ \$x == -* ]] || a+=("\${x%.service}"); done; u=\${a[1]:-}
case \${a[0]} in
  is-active) [[ -e $W/on/\$u ]] || exit 3 ;;
  start|restart) touch "$W/on/\$u"; echo "\$u" >>"$W/log" ;;
  reload) [[ -e $W/on/\$u ]] || exit 1; echo "\$u" >>"$W/log" ;;
esac
exit 0
S
# postconf keeps "key = value" lines in main.cf as the real one does
cat >"$W/stub/postconf" <<'S'
#!/bin/bash
f=/etc/postfix/main.cf
case $1 in
  -e) k=${2%% =*}; grep -v "^$k = " $f >$f.n; cat $f.n >$f; rm $f.n; echo "$2" >>$f ;;
  -h|-nh|-hx) sed -n "s/^$2 = //p" $f ;;
  -n) cat $f ;;
esac
exit 0
S
for p in lighttpd postfix smtpd squid redis-cli newaliases named-checkconf; do printf '#!/bin/sh\necho PONG\nexit 0\n' >"$W/stub/$p"; done
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
id bind >/dev/null 2>&1 || useradd -r bind
plant() {
  mkdir -p /etc/snmp /etc/lighttpd /etc/postfix /etc/bind /etc/default /etc/mosquitto/conf.d /etc/redis /etc/squid
  printf 'rwcommunity harbour\n' >/etc/snmp/snmpd.conf
  printf 'dir-listing.activate = "enable"\n' >/etc/lighttpd/lighttpd.conf
  printf 'mynetworks = 0.0.0.0/0\n' >/etc/postfix/main.cf
  printf 'OPTIONS="-u root"\n' >/etc/default/named; : >/etc/bind/named.conf
  printf 'connection_messages false\n' >/etc/mosquitto/mosquitto.conf
  printf 'protected-mode no\nport 6379\n' >/etc/redis/redis.conf
  printf 'acl localnet src 10.0.0.0/8\nhttp_access allow all\n' >/etc/squid/squid.conf
}
run() { : >"$W/log"; { cat "$REPO/config.conf.example"; echo 'FORENSICS_DONE="yes"'; echo "$1"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$2 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
plant; run 'REQUIRED_SERVICES=()' q1
eq "nothing that was off runs now" "" "$(ls "$W/on" | tr '\n' ' ')"
eq "snmpd settings hardened all the same" "rocommunity harbour" "$(cat /etc/snmp/snmpd.conf)"
eq "lighttpd" 1 "$(grep -c '"disable"' /etc/lighttpd/lighttpd.conf)"
eq "postfix" 0 "$(grep -c '0\.0\.0\.0' /etc/postfix/main.cf)"
eq "named" 1 "$(grep -c -- '-u bind' /etc/default/named)"
eq "mosquitto" 1 "$(grep -c '^connection_messages true' /etc/mosquitto/mosquitto.conf)"
eq "redis" 1 "$(grep -c '^protected-mode yes' /etc/redis/redis.conf)"
eq "squid" 0 "$(grep -c '^http_access allow all' /etc/squid/squid.conf)"
plant; for u in snmpd lighttpd postfix named mosquitto redis-server squid; do touch "$W/on/$u"; done; run 'REQUIRED_SERVICES=()' q2
eq "what was running gets the new settings" "lighttpd mosquitto named postfix redis-server snmpd squid " "$(sort -u "$W/log" | tr '\n' ' ')"
rm -f "$W"/on/*; plant; run 'REQUIRED_SERVICES=(snmpd)' q3
eq "a required service that was down is started" "snmpd " "$(ls "$W/on" | tr '\n' ' ')"
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-stopped: $pass passed, $fail failed"; (( fail == 0 ))
