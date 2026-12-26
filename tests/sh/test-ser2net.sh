#!/usr/bin/env bash
# lib/common.sh ser2net_conf_stream / ser2net_harden: trace options out, a control port open to the network out,
# with SER2NET_PORTS connections on other ports out (loopback ones stay); without it they are only reported.
# As root with ser2net installed: the real ser2net starts with the result and serves the kept port.
REPO=$(cd "$(dirname "$0")/../.." && pwd); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/lib/common.sh" >/dev/null 2>&1
T=$(mktemp -d)
cat >"$T/s.yaml" <<'Y'
%YAML 1.1
---
# lab ports
define: &banner \r\nlab port \p device \d\r\n

connection: &meter
    accepter: tcp,4101
    enable: on
    options:
      banner: *banner
      kickolduser: true
    connector: serialdev,/dev/ttyS0,9600n81,local

connection: &scale
    accepter: tcp,4102
    enable: on
    options:
      banner: *banner
    connector: serialdev,/dev/ttyS1,9600n81,local
    options: {trace-both: '/var/tmp/.qa-\p'}

connection: &spare {accepter: "tcp,4117", enable: on, connector: "serialdev,/dev/ttyS2,9600n81,local"}
admin: {accepter: "tcp,4199"}
connection: &out {accepter: "tcp,4145", enable: on, connector: "tcp,203.0.113.50,4001"}
connection: &local {accepter: "tcp,127.0.0.1,4150", enable: on, connector: "serialdev,/dev/ttyS3,9600n81,local"}
connection: &both
    accepter: tcp,4103
    options:
      trace-read: /var/log/qa-r
      trace-write: /var/log/qa-w
    connector: serialdev,/dev/ttyS4,9600n81,local
Y
# layers in front of the port, an address, and an anchor whose name only starts another one's
printf 'define: &banner x\nconnection: &a\n    accepter: telnet,tcp,0.0.0.0,2001\n    options: {banner: *banner}\nconnection: &c\n    accepter: telnet(rfc2217),tcp,2002 # lab\nconnection: &b\n    accepter: telnet(rfc2217),tcp,2003\nconnection: &d\n    accepter: telnet,tcp,127.0.0.1,2004\n' >"$T/l.yaml"
eq "a README port behind layers and an address stays, another one goes" "telnet,tcp,0.0.0.0,2001|telnet(rfc2217),tcp,2002 # lab|telnet,tcp,127.0.0.1,2004" "$(ser2net_conf_stream "$T/l.yaml" fix "2001 2002" | sed -n 's/^ *accepter: //p' | paste -sd'|')"
r=$(ser2net_conf_stream "$T/s.yaml" report "")
eq "no ports: the trace options reported" 3 "$(grep -c '^trace option' <<<"$r")"
eq "no ports: the open admin port reported" 1 "$(grep -c '^control port (admin) on tcp,4199' <<<"$r")"
eq "no ports: other connections only reported (asks for SER2NET_PORTS)" 5 "$(grep -c 'set SER2NET_PORTS' <<<"$r")"
o=$(ser2net_conf_stream "$T/s.yaml" fix "")
eq "no ports: the connections stay" 1 "$(grep -c '^connection: &spare' <<<"$o")"
eq "no ports: the admin port is commented out" 1 "$(grep -c '^# disabled by cp scripts: admin:' <<<"$o")"
eq "no ports: the flow trace map is commented out" 1 "$(grep -c "^# disabled by cp scripts:     options: {trace-both" <<<"$o")"
eq "no ports: the block trace lines and their emptied options key are commented out" 3 "$(grep -cE '^# disabled by cp scripts: +(options:$|trace-(read|write))' <<<"$o")"
o=$(ser2net_conf_stream "$T/s.yaml" fix "4101 4102 4103")
eq "ports: a connection on another port is commented out" 1 "$(grep -c '^# disabled by cp scripts: connection: &spare' <<<"$o")"
eq "ports: the relay to another machine is commented out" 1 "$(grep -c '^# disabled by cp scripts: connection: &out' <<<"$o")"
eq "ports: a loopback connection stays" 1 "$(grep -c '^connection: &local' <<<"$o")"
eq "ports: the README ports stay" 3 "$(grep -cE '^connection: &(meter|scale|both)$' <<<"$o")"
eq "ports: comments, the define and the header stay" 3 "$(grep -cE '^(%YAML 1.1|# lab ports|define: &banner)' <<<"$o")"
printf 'connection: &a\n    accepter: tcp,4300\n    connector: serialdev,/dev/ttyS0,9600n81,local\nconnection: &b\n    accepter: tcp,4301\n    connector: *a\n' >"$T/a.yaml"
o=$(ser2net_conf_stream "$T/a.yaml" fix "4301")
eq "ports: a connection whose anchor is used elsewhere stays" 1 "$(grep -c '^connection: &a$' <<<"$o")"
if (( EUID == 0 )) && command -v ser2net >/dev/null; then
  cp "$T/s.yaml" /etc/ser2net.yaml
  # what ser2net says about the original file here (in a container: mdns without avahi) is the baseline
  ser2net -n -u -c "$T/s.yaml" -P "$T/pid0" >"$T/log0" 2>&1 & sp=$!; sleep 2; kill $sp 2>/dev/null; wait $sp 2>/dev/null
  newerr() { grep -iE 'invalid|error|unable' "$1" | grep -vxF -f <(grep -iE 'invalid|error|unable' "$T/log0" | grep -iv 'line') | wc -l; }
  ser2net_conf_stream /etc/ser2net.yaml fix "4101 4102 4103" >"$T/fixed.yaml"
  ser2net -n -u -c "$T/fixed.yaml" -P "$T/pid" >"$T/log" 2>&1 & sp=$!
  sleep 2
  eq "real ser2net: still running with the result" 1 "$(kill -0 $sp 2>/dev/null && echo 1 || echo 0)"
  eq "real ser2net: no parse error for the result" 0 "$(newerr "$T/log")"
  eq "real ser2net: a README port answers" 1 "$( (exec 3<>/dev/tcp/127.0.0.1/4101) 2>/dev/null && echo 1 || echo 0)"
  eq "real ser2net: the removed port is closed" 0 "$( (exec 3<>/dev/tcp/127.0.0.1/4117) 2>/dev/null && echo 1 || echo 0)"
  eq "real ser2net: the removed admin port is closed" 0 "$( (exec 3<>/dev/tcp/127.0.0.1/4199) 2>/dev/null && echo 1 || echo 0)"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  ser2net_conf_stream /etc/ser2net.yaml fix "" >"$T/fixed2.yaml"
  ser2net -n -u -c "$T/fixed2.yaml" -P "$T/pid2" >"$T/log2" 2>&1 & sp=$!
  sleep 2
  eq "real ser2net: the result without ports starts too" 1 "$(kill -0 $sp 2>/dev/null && echo 1 || echo 0)"
  eq "real ser2net: no parse error without ports" 0 "$(newerr "$T/log2")"
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  rm -f /etc/ser2net.yaml
fi
rm -rf "$T"
echo "ser2net: $pass passed, $fail failed"; (( fail == 0 ))
