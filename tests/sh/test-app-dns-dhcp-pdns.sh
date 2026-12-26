#!/usr/bin/env bash
# lib/apps/dns-dhcp.sh, the PowerDNS authoritative server with the real program: weak settings repaired as Linux and as
# FreeBSD, the server starts with them and answers for its zone; stock files need next to nothing; the README's values stay.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need pdns_server pdns-server pdns-backend-bind; [[ -e $(find /usr/lib -name libbindbackend.so | head -1) ]] || { echo "SKIP pdns-backend-bind is not there"; exit 0; }
cp -a /etc/powerdns "$HW/stock"; mkdir -p /run/pdns; chown pdns: /run/pdns
# A container may not look into a process that changed its account, so ss names no process for its ports. On a real machine
# root sees it. These stand-ins fill in the process of the service NAME.
see_ports() { # NAME
  _stand_in ss '/usr/bin/ss "$@" | awk -v p="$(cat '"$SD/pid/$1"' 2>/dev/null)" '"'"'NF && !/pid=/ { $0 = $0 " users:((\"x\",pid=" p ",fd=1))" } { print }'"'"
  _stand_in sockstat 'echo USER COMMAND PID FD PROTO LOCAL FOREIGN; '"$FAKE/ss"' -H -lntup | awk '"'"'match($0, /pid=[0-9]+/) { print "root", "x", substr($0, RSTART + 4, RLENGTH - 4), 3, $1 "4", $5, "*:*" }'"'"
}
Z=/etc/pdns-zones; mkdir -p $Z; printf '$TTL 60\n@ SOA ns.corp.test. root.corp.test. 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\n' >$Z/corp.test; printf 'zone "corp.test" { type master; file "%s/corp.test"; };\n' $Z >$Z/named.conf
ask() { python3 -I - "$1" "${2:-6}" <<'P'
import socket, struct, sys
q = struct.pack(">HHHHHH", 7, 0, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[1].split(".") if p) + b"\0" + struct.pack(">HH", int(sys.argv[2]), 1)
if sys.argv[2] == "252":
    s = socket.create_connection(("127.0.0.1", 53), 5, ("127.0.0.2", 0)); s.sendall(struct.pack(">H", len(q)) + q); r = s.recv(4096)[2:]
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5); s.sendto(q, ("127.0.0.1", 53)); r = s.recv(4096)
print(r[3] & 15, struct.unpack(">H", r[6:8])[0] > 0)
P
}
printf 'return function() end\n' >/tmp/pre.lua

for sys in linux freebsd; do
  apps_env $sys dns-dhcp; apps_conf 'REQUIRED_SERVICES=(powerdns)'
  E=/etc/powerdns; [[ $sys == freebsd ]] && E=/usr/local/etc/pdns; rm -rf "${E:?}"; mkdir -p $E/pdns.d; C=$E/pdns.conf; D=$E/pdns.d/local.conf
  cat >$C <<X
# the zones
include-dir=$E/pdns.d
launch=bind
bind-config=$Z/named.conf
socket-dir=/run/pdns
setuid=root
setgid=root
allow-axfr-ips=0.0.0.0/0,::/0
also-notify=192.0.2.53:53
webserver=yes
webserver-address=0.0.0.0
webserver-port=8081
webserver-allow-from=0.0.0.0/0
webserver-password=Quarz-Fichte-2291
api=yes
api-key=changeme
loglevel=0
tcp-control-address=0.0.0.0
tcp-control-port=53000
any-to-tcp=no
security-poll-suffix=
X
  printf 'dnsupdate=yes\nallow-dnsupdate-from=192.0.2.7, 0.0.0.0/0\nallow-axfr-ips+=::/0\nlua-axfr-script=/tmp/pre.lua\nwebserver-print-arguments=yes\ndisable-syslog=yes\n' >$D
  chmod 644 $C $D; chown root:root $C $D
  if [[ $sys == linux ]]; then mkdir -p /etc/systemd/system/pdns.service.d; printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/pdns.service.d/o.conf; fi
  # the unit's account, as systemd would use it; a container's root may bind port 53 for it
  svc pdns; svc_hook pdns "pdns_server --config-dir=$E --guardian=no --daemon=no --write-pid=no \$(grep -q '^setuid' $C || echo --setuid=pdns --setgid=pdns) & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart pdns; see_ports pdns
  eq "the weak server answers, and gives anyone the zone" "0 True 0 True" "$(ask corp.test) $(ask corp.test 252)"
  app_cycle $C $D /etc/systemd/system/pdns.service.d/o.conf
  eq "zones: only here and to the server it notifies" "127.0.0.0/8, ::1, 192.0.2.53, 192.0.2.1" "$(app_v allow-axfr-ips $C)"; eq "zones: the added line" 1 "$(grep -c '^# disabled by cp scripts: allow-axfr-ips+=::/0' $D)"
  eq "updates: the named machine stays" "192.0.2.7, 127.0.0.0/8, ::1" "$(app_v allow-dnsupdate-from $D)"
  eq "web page only here" "127.0.0.1, ::1 127.0.0.1 no" "$(app_v webserver-allow-from $C) $(app_v webserver-address $C) $(app_v webserver-print-arguments $D)"
  eq "no control port, no script from /tmp" "1 1" "$(grep -c '^# disabled.*tcp-control-address' $C) $(grep -c '^# disabled.*lua-axfr-script' $D)"
  eq "ANY over TCP only" yes "$(app_v any-to-tcp $C)"
  eq "log, version, port" "4 anonymous 8081" "$(app_v loglevel $C) $(app_v version-string $C) $(app_v webserver-port $C)"
  [[ $sys == freebsd ]] && eq "syslog" no "$(app_v disable-syslog $D)"
  eq "not root" "0 pdns" "$(cat $C /etc/systemd/system/pdns.service.d/o.conf 2>/dev/null | grep -cE '^(setuid|User)=root') $(ps -o user= -p "$(cat "$SD/pid/pdns")")"
  eq "settings private, those without a password not writable" "640 root:pdns" "$(mode $C)"
  eq "weak key named, not the good password; neither shown" "1 0 0" "$(has 'the api-key is weak') $(has 'webserver-password is weak') $(cat "$OUT" "$LOG" | grep -cE 'changeme|Quarz')"
  eq "the program accepts it" 0 "$(pdns_server --config-dir=$E --config=check >/dev/null 2>&1; echo $?)"
  eq "it answers and serves its page here" "0 True 1" "$(ask www.corp.test 1) $(/usr/bin/ss -H -lnt | grep -c '127\.0\.0\.1:8081')"
  rm -f /etc/systemd/system/pdns.service.d/o.conf
done

# FreeBSD: an empty setuid keeps root (the port's own default is pdns). A zone file only root can read: the name server
# would lose it with its own account (4.5 only when it reads the file again), so the account gets the right to read it.
apps_env freebsd dns-dhcp; apps_conf 'REQUIRED_SERVICES=(pdns)'; E=/usr/local/etc/pdns; C=$E/pdns.conf; rm -rf $E; mkdir -p $E
printf 'setuid=\nsetgid=\nlaunch=bind\nbind-config=%s/named.conf\nsocket-dir=/run/pdns\nany-to-tcp=no\nversion-string=anonymous\n' $Z >$C; chmod 640 $C; chown root:pdns $C
svc pdns; svc_hook pdns "pdns_server --config-dir=$E --guardian=no --daemon=no --write-pid=no \$(grep -q '^setuid' $C || echo --setuid=pdns --setgid=pdns) & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart pdns; see_ports pdns
chmod 600 $Z/corp.test; app_run --apply
eq "empty setuid: its own account" "0 pdns yes" "$(grep -c '^setuid' $C) $(ps -o user= -p "$(cat "$SD/pid/pdns")") $(app_v any-to-tcp $C)"
eq "a zone only root could read is not lost" "0 True 640 root:pdns" "$(ask corp.test) $(mode $Z/corp.test)"
pdns_control --config-dir=$E bind-reload-now corp.test >/dev/null 2>&1; eq "... nor when it is read again" "0 True" "$(ask corp.test)"
cp $C "$HW/bsd"; app_run --apply; eq "... and a second run changes nothing" " 640 root:pdns" "$(diff "$HW/bsd" $C) $(mode $Z/corp.test)"
# a folder pdns cannot enter: it goes on as it is, with a report
mkdir -p /root/z; chmod 700 /root/z; cp $Z/corp.test /root/z/; printf 'zone "corp.test" { type master; file "/root/z/corp.test"; };\n' >$Z/closed.conf; sed "s,named.conf,closed.conf," "$HW/bsd" >$C; echo 'setuid=root' >>$C; "$FAKE/svc-do" restart pdns; app_run --apply
eq "zones in a folder of root's: reported, still served" "1 1 0 True" "$(grep -c '^setuid=root' $C) $(has 'cannot open the folder of its zone files') $(ask corp.test)"
chmod 644 $Z/corp.test

# Linux: the unit was made to run as root. The hook starts it with the account of the unit, as systemd would.
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(pdns)'; C=/etc/powerdns/pdns.conf; rm -rf /etc/powerdns; mkdir -p /etc/powerdns /etc/systemd/system/pdns.service.d
printf 'launch=bind\nbind-config=%s/named.conf\nsocket-dir=/run/pdns\nversion-string=anonymous\n' $Z >$C; chmod 640 $C; chown root:pdns $C; chown root:root $Z/corp.test; chmod 600 $Z/corp.test
printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/pdns.service.d/o.conf
svc pdns; svc_hook pdns "a='setpriv --reuid pdns --regid pdns --init-groups --inh-caps +net_bind_service --ambient-caps +net_bind_service'; grep -qs '^User=root' /etc/systemd/system/pdns.service.d/*.conf && a=; \$a pdns_server --guardian=no --daemon=no --write-pid=no & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart pdns; see_ports pdns
app_cycle $C $Z/corp.test /etc/systemd/system/pdns.service.d/o.conf
eq "unit back to its account, the zone is still served" "pdns 0 True 640 root:pdns" "$(ps -o user= -p "$(cat "$SD/pid/pdns")") $(ask corp.test) $(mode $Z/corp.test)"
# the same with settings only root can read, and stopped: afterwards it must be able to start
printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/pdns.service.d/o.conf; echo 'allow-axfr-ips=::/0' >>$C; chown root:root $C; chmod 600 $C; "$FAKE/svc-do" stop pdns; kill "$(cat "$SD/real/pdns")"; sleep 0.5; app_run --apply
eq "stopped, settings of root's: started with its account" "pdns 0 True 640 root:pdns 127.0.0.0/8, ::1, 192.0.2.1" "$(ps -o user= -p "$(cat "$SD/pid/pdns")") $(ask corp.test) $(mode $C) $(app_v allow-axfr-ips $C)"
rm -rf /etc/systemd/system/pdns.service.d; chmod 644 $Z/corp.test; mkdir -p /etc/powerdns/pdns.d

# the README's values
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(pdns)' 'PDNS_AUTH_AXFR="192.0.2.53"' 'PDNS_AUTH_WEB_FROM="192.0.2.0/24"'; C=/etc/powerdns/pdns.conf; rm -f /etc/powerdns/pdns.d/*.conf
printf 'launch=bind\nbind-config=%s/named.conf\nsocket-dir=/run/pdns\nwebserver=yes\nwebserver-address=192.0.2.1\nwebserver-allow-from=192.0.2.0/24\nwebserver-password=Quarz-Fichte-2291\nversion-string=our own words\nloglevel=5\n' $Z >$C; chown root:pdns $C; chmod 640 $C; svc pdns; app_run --apply
eq "README: secondary added, web page stays" "127.0.0.0/8, ::1, 192.0.2.53 192.0.2.0/24 192.0.2.1 our own words" "$(app_v allow-axfr-ips $C) $(app_v webserver-allow-from $C) $(app_v webserver-address $C) $(app_v version-string $C)"
printf 'launch=bind\nbind-config=%s/named.conf\nsocket-dir=/run/pdns\napi=yes\nwebserver=yes\nwebserver-address=0.0.0.0\nwebserver-allow-from=0.0.0.0/0\napi-key=kJ72hsLq09sPzzA81\nversion-string=anonymous\n' $Z >$C; apps_conf 'PDNS_AUTH_AXFR=""' 'PDNS_AUTH_WEB_FROM=""'; app_run --apply
eq "API with a good key: the local networks stay in" "1 0.0.0.0 0" "$(app_v webserver-allow-from $C | grep -c '192.168.0.0/16') $(app_v webserver-address $C) $(app_v webserver-allow-from $C | grep -c '0.0.0.0/0')"

cp "$(find /usr/lib -name libbindbackend.so | head -1)" /tmp/libextra.so; sed -i 's/^api=yes/api=no\nload-modules=\/tmp\/libextra.so/' $C; app_run --apply
printf 'launch=\ngmysql-user=pdns\ngmysql-password=pdns\n' >"$HW/my"; cp $C "$HW/keep"; cat "$HW/my" >>$C; : >/etc/powerdns/pdns-second.conf; app_run --audit
eq "weak database password, another instance" "1 1" "$(has 'gmysql-password is weak') $(has 'pdns-second.conf belongs to another instance')"; rm -f /etc/powerdns/pdns-second.conf; cp "$HW/keep" $C
eq "a library from /tmp is not loaded" "1 0" "$(grep -c '^# disabled by cp scripts: load-modules=/tmp/libextra.so' $C) $(pdns_server --config=check >/dev/null 2>&1; echo $?)"

# a database: the secondary the zone names keeps its copy; changes that all need a key are still taken from the networks here
apt-get install -y -qq pdns-backend-sqlite3 sqlite3 >/dev/null 2>&1 </dev/null; S=$(find /usr/share -name 'schema.sqlite3.sql*' | head -1)
if [[ -n $S ]] && command -v sqlite3 >/dev/null; then
  Q=/var/lib/powerdns/qa.sqlite3; mkdir -p /var/lib/powerdns; rm -f $Q; zcat -f "$S" | sqlite3 $Q; chown pdns: /var/lib/powerdns $Q; rm -f /etc/powerdns/pdns.d/*.conf
  db() { printf 'launch=gsqlite3\ngsqlite3-database=%s\nsocket-dir=/run/pdns\nversion-string=anonymous\nallow-axfr-ips=0.0.0.0/0,::/0\ndnsupdate=yes\nallow-dnsupdate-from=0.0.0.0/0\nwebserver=on\napi=true\napi-key=changeme\n' $Q >$C; chown root:pdns $C; chmod 640 $C; }
  db; { pdnsutil create-zone corp.test ns1.corp.test; pdnsutil add-record corp.test ns1 A 192.0.2.1; pdnsutil add-record corp.test @ NS ns2.corp.test; pdnsutil add-record corp.test ns2 A 192.0.2.54; pdnsutil generate-tsig-key ddns hmac-sha256; } >/dev/null 2>&1
  look() { ls -la --time-style=full-iso /var/lib/powerdns; }; svc pdns; chmod 640 $Q; Q0=$(look); app_run --audit; eq "looking only leaves the database and its folder alone" "$Q0 1" "$(look) $(has 'the apply run also asks the database')"
  app_run --apply; eq "the secondary of the zone may copy it" 1 "$(app_v allow-axfr-ips $C | grep -c '192\.0\.2\.54')"; eq "changes without a key: only from here" "127.0.0.0/8, ::1" "$(app_v allow-dnsupdate-from $C)"
  eq "webserver=on, api=true: the weak key is named" 1 "$(has 'the api-key is weak')"
  pdnsutil set-meta corp.test TSIG-ALLOW-DNSUPDATE ddns >/dev/null 2>&1; db; app_run --apply; eq "changes with a key: the networks here" "1 0" "$(app_v allow-dnsupdate-from $C | grep -c '192\.168\.0\.0/16') $(app_v allow-dnsupdate-from $C | grep -c '0\.0\.0\.0/0')"
else echo "note: no SQLite backend here, that part is left out"; fi

# stock files
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(pdns-server)'; rm -rf /etc/powerdns; cp -a "$HW/stock" /etc/powerdns; svc pdns; app_run --apply
eq "stock files: only the version" "> version-string=anonymous" "$(diff -r "$HW/stock" /etc/powerdns | grep '^[<>]')"
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(pdns-recursor)'; svc pdns; app_run --audit; eq "only the Recursor required: not reviewed" 1 "$(has 'PowerDNS authoritative server is installed but not in REQUIRED_SERVICES')"
apps_end
