#!/usr/bin/env bash
# freebsd/40-firewall.sh from start to end on a stand-in FreeBSD (freebsd/tests/standin.bash) with the real sshd: the ports
# required services really use, pf.conf files that let more in than they show, and files with translation, anchors, tables and
# rules for jails, which are edited and not written anew. pf itself is not there: pfctl accepts what a test does not refuse.
if (( EUID != 0 )); then echo "freebsd-firewall: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-firewall: only in a container"; exit 0; fi
[[ -x /usr/sbin/sshd ]] || { echo "SKIP freebsd-firewall: no sshd"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; mkdir -p /run/sshd /usr/local/etc/ssh; ssh-keygen -A >/dev/null; F=/etc/pf.conf
bsd_accounts "anna:$(bsd_hash plain-17):1001:1001::0:0:Anna:/home/anna:/bin/sh"; for s in sshd openssh pf pflog ipfw; do printf '#!/bin/sh\n' >/etc/rc.d/$s; done
said() { grep -c -- "$1" "$W/out"; }; conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'CURRENT_USER="anna"' "$@"; }
rc() { printf '%s\n' "$@" >/etc/rc.conf; }; tcp() { sed -n 's/^tcp_in = "{ \(.*\) }"/\1/p' $F; }; act() { grep -vE '^[[:space:]]*(#|$)' $F | sed 's/   # cp scripts//' | paste -sd'|'; }
base() { rc 'sshd_enable="YES"'; echo 'Port 22' >/etc/ssh/sshd_config; rm -f $F; : >"$W/sockets"; conf 'REQUIRED_SERVICES=(sshd)' "$@"; }
sock() { printf 'root %s 100 3 %s %s *:*\n' "$@" >>"$W/sockets"; }

# ---------- which ports ----------
base; bsd_run 40-firewall apply; eq "sshd on 22" "22 0" "$(tcp) $(said '\[ERROR\]')"; eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
bsd_run 40-firewall apply; eq "second run changes nothing" "" "$(grep '\[CHANGED\] \(write\|edit\)' "$W/out")"
base; rc 'sshd_enable="YES"' 'sshd_flags="-p 2222"'; bsd_run 40-firewall apply; eq "port from sshd_flags" 2222 "$(tcp)"
base; echo 'ListenAddress 0.0.0.0:2200' >/etc/ssh/sshd_config; bsd_run 40-firewall apply; eq "port from ListenAddress" 2200 "$(tcp)"
base; cp /usr/sbin/sshd /usr/local/sbin/sshd; echo 'Port 2022' >/usr/local/etc/ssh/sshd_config; rc 'sshd_enable="NO"' 'openssh_enable="YES"'; bsd_run 40-firewall apply; eq "port of the openssh-portable package's server" 2022 "$(tcp)"
mkdir /etc/ssh/off; mv /etc/ssh/ssh_host_* /etc/ssh/off/; base; printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >/etc/ssh/sshd_config; echo 'Port 2244' >/etc/ssh/sshd_config.d/p.conf; rm -f /usr/local/sbin/sshd
bsd_run 40-firewall apply; eq "no host keys: the files are read" 2244 "$(tcp)"; mv /etc/ssh/off/* /etc/ssh/; rm -f /etc/ssh/sshd_config.d/p.conf
base 'REQUIRED_SERVICES=(sshd nginx apache24 postgresql qatrack)'; sock nginx tcp4 '*:8080'; sock httpd tcp4 '*:80'; sock httpd tcp46 '*:8443'; sock postgres tcp4 127.0.0.1:5444; sock qatrack tcp4 192.0.2.7:9443; sock nc tcp4 '*:4444'
bsd_run 40-firewall apply; eq "services on other ports than usual" "22, 80, 443, 5432, 8080, 9443" "$(tcp)"
eq "... and it is said; one more port beside the usual one is only reported" "1 1 1" "$(said 'nginx listens on 8080') $(said 'qatrack listens on 9443') $(said 'apache24 also listens on 8443')"
# A service whose usual port is UDP (it is not in the TCP listener list): its other TCP ports are not its usual ones moved,
# so they stay closed and are only reported.
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/snmpd; base 'REQUIRED_SERVICES=(sshd snmpd)' 'FW_ALLOW=("161/udp" "161/tcp")'; sock snmpd udp4 '*:161'; sock snmpd tcp4 '*:161'; sock snmpd tcp4 '*:199'; sock snmpd tcp4 '*:705'
bsd_run 40-firewall apply; eq "UDP service: its other TCP ports are not opened" "22, 161|161|1" "$(tcp)|$(sed -n 's/^udp_in = "{ \(.*\) }"/\1/p' $F)|$(said 'snmpd also listens on 199 705')"; rm -f /usr/local/etc/rc.d/snmpd
base 'FW_ALLOW=("http/tcp" "https/tcp" "imaps/tcp" "6000/tcp" "6000:6010/tcp" "8000")'; bsd_run 40-firewall apply; eq "FW_ALLOW with names and ranges" "22, 80, 443, 993, 6000, 6000:6010, 8000" "$(tcp)"
bsd_run 40-firewall apply; eq "names: second run changes nothing" "" "$(grep '\[CHANGED\] \(write\|edit\)' "$W/out")"

# a service whose program has another name (a script behind an rc.d script): found by the process, or its child
udp() { sed -n 's/^udp_in = "{ \(.*\) }"/\1/p' $F; }; printf '#!/bin/sh\n' >/usr/local/etc/rc.d/qadesk; cp /usr/local/etc/rc.d/qadesk /usr/local/etc/rc.d/openvpn; cp /sbin/ps "$W/ps.old" 2>/dev/null
bsd_sh ps 'printf "310 1\n311 310\n312 1\n"'; psock() { printf 'root %s %s 3 %s %s *:*\n' "$@" >>"$W/sockets"; }
base 'REQUIRED_SERVICES=(sshd qadesk)'; echo 310 >"$W/svc/qadesk"; psock python3.11 311 tcp4 '*:8100'; psock python3.11 311 udp4 '*:8101'; psock python3.11 311 udp4 '*:49000'; psock python3.11 311 tcp4 127.0.0.1:8102; psock python3.11 312 tcp4 '*:8103'
bsd_run 40-firewall apply; eq "a script's ports" "22, 8100|8101|1" "$(tcp)|$(udp)|$(said 'REPORT.*qadesk listens on 8100/tcp 8101/udp')"; bsd_run 40-firewall apply; eq "... second run" "" "$(grep '\[CHANGED\] \(write\|edit\)' "$W/out")"
base 'REQUIRED_SERVICES=(sshd qadesk)'; rm -f "$W/svc/qadesk"; bsd_run 40-firewall apply; eq "stopped, port unknown: said at the end" "22 1" "$(tcp) $(said 'REPORT.*qadesk.* is not running and its port is not known')"
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/mosquitto; base 'REQUIRED_SERVICES=(sshd mosquitto)'; bsd_run 40-firewall apply; psock mosquitto 320 tcp4 '*:1883'; cp $F "$W/pf"; bsd_run 40-firewall apply; eq "usual ports while it is stopped; running, those it listens on" "tcp_in = \"{ 22, 1883, 8883 }\" 22, 1883" "$(grep '^tcp_in' "$W/pf") $(tcp)"
bsd_run 40-firewall apply; eq "... second run" "" "$(grep '\[CHANGED\] \(write\|edit\)' "$W/out")"
# fail2ban writes its rules into an anchor: without that line in pf.conf it blocks nobody
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/fail2ban; base 'REQUIRED_SERVICES=(sshd fail2ban)'; bsd_run 40-firewall apply
eq "fail2ban's anchor, in front of the pass rules" 'pass out all keep state|anchor "f2b/*"|1' "$(act | sed -E 's/\|pass in .*//' | grep -oE '(anchor[^|]*|pass out[^|]*)' | sort -r | paste -sd'|')|$(act | grep -c 'anchor "f2b/\*"|pass')"
bsd_run 40-firewall apply; eq "... second run" "" "$(grep '\[CHANGED\] \(write\|edit\)' "$W/out")"
printf 'block in all\npass out all keep state\npass in proto tcp from 10.0.0.0/8 to port 22\n' >$F; bsd_run 40-firewall apply
eq "a good file only gets the line" 'block in all|anchor "f2b/*"|pass out all keep state|pass in proto tcp from 10.0.0.0/8 to port 22' "$(act | sed 's/   # cp scripts//')"
base 'REQUIRED_SERVICES=(sshd fail2ban)' 'F2B_FIX="no"'; bsd_run 40-firewall apply; eq "F2B_FIX=no: no anchor" 0 "$(grep -c f2b $F)"; rm -f /usr/local/etc/rc.d/fail2ban
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/chronyd; base 'REQUIRED_SERVICES=(sshd chrony)'; printf 'server ntp.example.org\n' >/usr/local/etc/chrony.conf; bsd_run 40-firewall apply; eq "chrony without clients: no port" "" "$(udp)"
printf 'allow 10.0.0.0/8\n' >>/usr/local/etc/chrony.conf; bsd_run 40-firewall apply; eq "chrony that serves the time" 123 "$(udp)"; rm -f /usr/local/etc/rc.d/chronyd /usr/local/etc/chrony.conf
printf '#!/bin/sh\n' | tee /usr/local/etc/rc.d/redis >/usr/local/etc/rc.d/memcached; base 'REQUIRED_SERVICES=(sshd redis memcached)'; psock redis-server 330 tcp4 '*:6379'; psock memcached 331 tcp4 '*:11211'; bsd_run 40-firewall apply
eq "what the run binds to this machine gets no port, and that is said" "22 2" "$(tcp) $(said 'REPORT.*is kept to programs on this machine')"
base 'REQUIRED_SERVICES=(sshd redis memcached)' 'REDIS_HARDEN="no"' 'MEMCACHED_REMOTE="yes"'; psock redis-server 330 tcp4 '*:6379'; psock memcached 331 tcp4 '*:11211'; bsd_run 40-firewall apply; eq "... unless the config says other machines use it" "22, 6379, 11211" "$(tcp)"
printf '%s\n' 'AUTHORIZED_ADMINS=(anna)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd redis memcached)' >"$W/r/freebsd/config.conf"; bsd_run 40-firewall apply; eq "a config without those settings" "22 1" "$(tcp) $(said 'summary for 40-firewall')"
mkdir -p /usr/local/etc/openvpn /usr/local/etc/wireguard; printf 'proto udp\nserver 10.8.0.0 255.255.255.0\n' >/usr/local/etc/openvpn/openvpn.conf; printf 'port 1195\nproto tcp-server\nmode server\n' >/usr/local/etc/openvpn/two.conf; printf 'client\nremote vpn.example 1300\n' >/usr/local/etc/openvpn/c.conf; printf '[Interface]\nListenPort = 51900\n' >/usr/local/etc/wireguard/wg0.conf
base 'REQUIRED_SERVICES=(sshd openvpn wireguard)'; bsd_run 40-firewall apply; eq "VPN servers: the ports of their configs" "22, 1195|1194, 51900" "$(tcp)|$(udp)"; rm -rf /usr/local/etc/openvpn /usr/local/etc/wireguard; if [[ -f $W/ps.old ]]; then cp "$W/ps.old" /sbin/ps; else rm -f /sbin/ps; fi

# ---------- rulesets that let more in than they show ----------
S='block in all|pass out all keep state'
pf() { base; tr '|' '\n' <<<"$1" >$F; }
run() { pf "$2"; bsd_run 40-firewall apply; eq "$1" "$3" "$(act)"; bsd_run 40-firewall apply; eq "$1: second run" "" "$(grep '\[CHANGED\] \(write\|edit\)\|\[ERROR\]' "$W/out")"; }
pf "$S|pass in proto tcp to port 22"; cp $F "$W/pf"; bsd_run 40-firewall apply; eq "a good file stays" "" "$(diff "$W/pf" $F)"
pf "set skip on { lo0 em0 }|$S|pass in proto tcp to port 22"; bsd_run 40-firewall apply; eq "set skip on a network card" "1 0" "$(said 'CHANGED.*set skip on em0') $(grep -c em0 $F)"
pf "$S|pass in proto tcp to port 22|pass in proto tcp from any port 22 to any"; bsd_run 40-firewall apply; eq "a client's port limits nothing" "1 0" "$(said 'CHANGED.*a pass-in rule without a port') $(grep -c 'from any port' $F)"
rd='rdr pass on em0 proto tcp to port 8080 -> 127.0.0.1 port 3306'
run "a redirect is kept" "$rd|$S|pass in proto tcp to port 22" "$rd|$S|pass in proto tcp to port 22"; eq "... and reported" 1 "$(said "REPORT.*forwards connections from outside: 'rdr pass")"
printf 'pass in proto tcp to port 23\npass in proto tcp to port 22\n' >/etc/pf.local; run "an included file" "$S|include \"/etc/pf.local\"" "$S|pass in proto tcp to port 22"

# ---------- rulesets that a rewrite would break ----------
T='ext_if = "em0"|table <bad> persist|set skip on { lo0 bridge0 }|nat on $ext_if from 10.0.5.0/24 to any -> ($ext_if)|rdr pass on $ext_if proto tcp to port 5000 -> 10.0.5.2 port 80|rdr on $ext_if proto tcp to port 5001 -> 10.0.5.3 port 8080|anchor "blocklistd/*" in on $ext_if|block in quick from <bad>'
run "one bad rule: only that line goes" "$T|$S|pass in proto tcp to port 22|pass in on em0 proto tcp to 10.0.5.3 port 8080|pass in proto tcp to port 23" "$T|$S|pass in proto tcp to port 22|pass in on em0 proto tcp to 10.0.5.3 port 8080"
eq "... with the old line as a comment" 1 "$(grep -c '^# disabled by cp scripts: pass in proto tcp to port 23' $F)"
run "a list with one bad port, over two lines" "$T|$S"$'|pass in proto tcp to port { ssh, \\|telnet }' "$T|$S|pass in proto tcp to port { 22 } keep state"
ICMP='pass in inet proto icmp icmp-type { echoreq, unreach } keep state|pass in inet6 proto icmp6 all keep state'
run "no default block, no rule for sshd" "nat on em0 from 10.0.5.0/24 to any -> (em0)|pass all" "nat on em0 from 10.0.5.0/24 to any -> (em0)|block in log all|pass out all keep state|$ICMP|pass in from 10.0.5.0/24 to any keep state|pass in proto tcp to port { 22 } keep state"
run "a rule for the network behind nat" 'jails = "10.0.5.0/24"|nat on em0 from $jails to any -> (em0)|'"$S"'|pass from $jails|pass in proto tcp to port 22|pass in proto tcp to port 23' 'jails = "10.0.5.0/24"|nat on em0 from $jails to any -> (em0)|'"$S"'|pass from $jails|pass in proto tcp to port 22'
run "network card in set skip" "nat on em0 from 10.0.5.0/24 to any -> (em0)|set skip on { lo0 em0 bridge0 }|$S|pass in proto tcp to port 22" "nat on em0 from 10.0.5.0/24 to any -> (em0)|set skip on { lo0 bridge0 }|$S|pass in proto tcp to port 22"
run "rules on a jail bridge" "nat on em0 from 10.0.5.0/24 to any -> (em0)|$S|pass in on bridge0 from 10.0.5.0/24|pass in proto tcp to port 22|pass in proto udp to port 69" "nat on em0 from 10.0.5.0/24 to any -> (em0)|$S|pass in on bridge0 from 10.0.5.0/24|pass in proto tcp to port 22"
run "lists over several lines, a table beside them" $'table <bad> persist {\n  192.0.2.1 # one\n  192.0.2.2 }\nsvc = "{ 22,\n  8443 }"|block in all|pass out all keep state|pass in proto tcp to port $svc|pass in proto tcp to port {\n  23 # old\n  22 }' 'table <bad> persist {|  192.0.2.1 # one|  192.0.2.2 }|svc = "{ 22,   8443 }"|block in all|pass out all keep state|pass in proto tcp to port { 22 } keep state'
run "nat-to: the network behind it" "$S|match out on em0 inet from 10.0.5.0/24 to any nat-to (em0)|pass" "$S|match out on em0 inet from 10.0.5.0/24 to any nat-to (em0)|$ICMP|pass in from 10.0.5.0/24 to any keep state|pass in proto tcp to port { 22 } keep state"
bsd_sh pfctl '[[ $1 == -nf ]] && grep -q "^bogus" "$2" && exit 1; [[ $1 == -s && -e /tmp/pf.on ]] && echo "Status: Enabled"; exit 0'; bsd_sh kldstat 'exit 0'
pf "table <bad> persist|bogus|pass all"; bsd_run 40-firewall apply; eq "a file pf cannot load is written anew" "22 0 1 0" "$(tcp) $(grep -c '^bogus' $F) $(said 'REPORT.*could not load the old') $(said '\[ERROR\]')"
touch /tmp/pf.on; pf "table <bad> persist|bogus|pass all"; cp $F "$W/pf"; bsd_run 40-firewall apply; eq "... but not while pf runs with rules of its own" " 1" "$(diff "$W/pf" $F) $(said 'ERROR.*edit /etc/pf.conf')"; rm -f /tmp/pf.on; bsd_sh pfctl 'exit 0'; bsd_sh kldstat 'exit 0'
mkdir -p /etc/pf.anchors; echo 'pass in proto tcp to port 4925' >/etc/pf.anchors/yard
run "an anchor that lets too much in" "nat on em0 from 10.0.5.0/24 to any -> (em0)|anchor \"yard\"|load anchor \"yard\" from \"/etc/pf.anchors/yard\"|$S|pass in proto tcp to port 22" "nat on em0 from 10.0.5.0/24 to any -> (em0)|$S|pass in proto tcp to port 22"
bsd_sh pfctl '[[ $1 == -nf ]] && exit 1; exit 0'; bsd_sh kldstat 'exit 0'; pf "$T|$S"; cp $F "$W/pf"; bsd_run 40-firewall apply; eq "pfctl refuses the edit: the file stays, an error" " 1" "$(diff "$W/pf" $F) $(said 'ERROR.*edit /etc/pf.conf')"; bsd_sh pfctl 'exit 0'
base; mv -f $F /usr/local/etc/pf.site 2>/dev/null; printf 'pass all\n# site rules\n' >/usr/local/etc/pf.site; ln -s /usr/local/etc/pf.site $F; bsd_run 40-firewall apply
eq "a linked pf.conf: its text is in the backup" "link 1" "$([[ -L $F ]] && echo link) $(cat "$W"/state/cp-backup/*/usr/local/etc/pf.site | grep -c 'site rules')"; rm -f $F

# ---------- ipfw ----------
v() { sed -n "s/^$1=//p" /etc/rc.conf | tr -d '"'; }
base 'FIREWALL="ipfw"' 'FW_ALLOW=("6000:6010/tcp")'; echo 'ipfw add pass ip from any to any' >/usr/local/etc/fw.sh; rc 'sshd_enable="YES"' 'firewall_script="/usr/local/etc/fw.sh"' 'firewall_trusted="0.0.0.0/0"'; bsd_run 40-firewall apply
eq "ipfw: own rule script and everyone trusted" "/etc/rc.firewall||22/tcp 6000-6010/tcp" "$(v firewall_script)|$(v firewall_trusted)|$(v firewall_myservices)"; eq "... said" 1 "$(said 'REPORT.*no longer runs /usr/local/etc/fw.sh')"
bsd_run 40-firewall apply; eq "ipfw: second run changes nothing" "" "$(grep '\[CHANGED\]' "$W/out")"
echo 'ipfw nat 1 config if em0' >>/usr/local/etc/fw.sh; rc 'firewall_script="/usr/local/etc/fw.sh"' 'firewall_trusted="192.0.2.10"'; bsd_run 40-firewall apply
eq "ipfw: a script with nat and one trusted address are only reported" "/usr/local/etc/fw.sh|192.0.2.10 2" "$(v firewall_script)|$(v firewall_trusted) $(( $(said 'REPORT.*firewall_script=') + $(said 'REPORT.*firewall_trusted=') ))"
(( fail )) && [[ -n ${QA_SHOW:-} ]] && cat "$W/out"
echo "freebsd-firewall: $pass passed, $fail failed"; (( fail == 0 ))
