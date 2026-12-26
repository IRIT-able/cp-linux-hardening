#!/usr/bin/env bash
# lib/apps/dns-dhcp.sh, ISC dhcpd and Kea with the real programs. dhcpd needs raw sockets, which a container does not give,
# so for IPv4 its own config test stands for the start; the IPv6 server does start. Kea runs with UDP sockets.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need dhcpd isc-dhcp-server
B=/opt/qa-hooks; mkdir -p $B /tmp/qa; printf '#!/bin/sh\nexit 0\n' | tee $B/leases.sh /tmp/qa/x >/dev/null; chmod 755 $B/leases.sh /tmp/qa/x
cp /etc/dhcp/dhcpd.conf "$HW/stock.conf"

for sys in linux freebsd; do
  apps_env $sys dns-dhcp; U=isc-dhcp-server; C=/etc/dhcp/dhcpd.conf; I=/etc/dhcp/keys.conf; A=root
  [[ $sys == freebsd ]] && { U=isc-dhcpd; C=/usr/local/etc/dhcpd.conf; I=/usr/local/etc/dhcpd.keys; useradd -r dhcpd 2>/dev/null
    printf 'dhcpd_enable="YES"\ndhcpd_chuser_enable="NO"\ndhcpd_withuser="root"\n' >/etc/rc.conf; mkdir -p /var/db; echo 'lease 192.0.2.50 { }' >/var/db/dhcpd.leases; }
  id dhcpd >/dev/null 2>&1 && A=dhcpd
  apps_conf 'REQUIRED_SERVICES=(isc-dhcp-server)'
  chmod 777 $B/leases.sh
  cat >$C <<X
# site
authoritative;
omapi-port 7911;
allow leasequery; ping-check false;   # two in a line
default-lease-time 4294967295;
option domain-name-servers 10.0.0.2, 198.51.100.66;
next-server 203.0.113.9; option tftp-server-name "203.0.113.10";
include "$I";
on commit {
  execute("/bin/sh", "-c",
    "/usr/bin/id");
  set who = binding-state;
}
on release { execute("/bin/sh", "$B/leases.sh", "gone"); execute(option host-name); }
subnet 192.0.2.0 netmask 255.255.255.0 {
  range 192.0.2.50 192.0.2.99;
  on expiry { execute("/tmp/qa/x"); }
}
X
  printf 'key upd {\n  algorithm hmac-sha256;\n  secret "bm90LWEtcmVhbC1rZXktYXQtYWxs";\n}\nkey old { algorithm hmac-sha256; secret "c2hvcnQ="; }\n' >$I; chmod 644 $I $C
  svc $U; svc_hook $U "dhcpd -t -q -cf $C"
  # dhcpd picks a UDP port for its DNS updates at random, another one after each start
  _stand_in ss 'n=$(cat '"$SD"'/port 2>/dev/null); echo $(( ${n:-2000} + 1 )) >'"$SD"'/port; echo "udp UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:((\"dhcpd\",pid='"$(cat "$SD/pid/$U")"',fd=7))"; echo "udp UNCONN 0 0 0.0.0.0:${n:-2000} 0.0.0.0:* users:((\"dhcpd\",pid='"$(cat "$SD/pid/$U")"',fd=8))"'
  _stand_in sockstat 'echo USER COMMAND PID FD PROTO LOCAL FOREIGN; '"$FAKE/ss"' | awk '"'"'match($0, /pid=[0-9]+/) { print "dhcpd", "dhcpd", substr($0, RSTART + 4, RLENGTH - 4), 7, "udp4", $5, "*:*" }'"'"
  app_cycle $C $I /etc/rc.conf /var/db/dhcpd/dhcpd.leases
  eq "no control port without a key" 1 "$(grep -c '^# disabled by cp scripts: omapi-port 7911;' $C)"
  eq "two statements in a line" "1 1 0" "$(grep -c '^# disabled by cp scripts: allow leasequery;' $C) $(grep -c '^ *# disabled by cp scripts: ping-check false;' $C) $(grep -cE '^[^#]*(leasequery|ping-check)' $C)"
  eq "a shell command and a program in /tmp are off, the site's script stays" "0 0 1" "$(grep -cE '^[^#]*/bin/sh", "-c' $C) $(grep -cE '^[^#]*/tmp/qa' $C) $(grep -cE '^[^#]*execute\("/bin/sh", "/opt/qa-hooks/leases.sh"' $C)"
  eq "a command the client names is off" 0 "$(grep -cE '^[^#]*execute\(option' $C)"
  eq "only root changes the site's script" 755 "$(/usr/bin/stat -c %a $B/leases.sh)"
  eq "the site's script is named" 1 "$(has "runs /bin/sh when a client gets an address")"
  eq "reports: endless leases, a DNS server outside" "1 1 0" "$(has 'default-lease-time 4294967295: such leases never end') $(has 'clients are sent to 198.51.100.66 outside') $(has 'sent to 10.0.0.2')"
  eq "reports: boot files from outside, a short key" "1 1 1" "$(has 'clients are sent to 203.0.113.9 outside') $(has 'clients are sent to 203.0.113.10 outside') $(has 'a key (secret) is only 8 characters long')"
  eq "key file private, for its reader" "640 $A" "$(/usr/bin/stat -c '%a %G' $I)"
  eq "the rest stays" "1 1 1" "$(grep -c '^authoritative;' $C) $(grep -c 'range 192.0.2.50 192.0.2.99;' $C) $(grep -c 'set who = binding-state;' $C)"
  eq "dhcpd accepts it" 0 "$(dhcpd -t -q -cf $C >/dev/null 2>&1; echo $?)"
  eq "no key in output or log" 0 "$(cat "$OUT" "$LOG" | grep -c 'bm90LWEt')"
  [[ $sys == freebsd ]] && eq "own account, leases moved" "YES dhcpd lease dhcpd" "$(sh -c '. /etc/rc.conf; echo $dhcpd_chuser_enable $dhcpd_withuser') $(cut -d' ' -f1 /var/db/dhcpd/dhcpd.leases) $(/usr/bin/stat -c %U /var/db/dhcpd/dhcpd.leases)"
done

apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(dhcpd)'; C=/etc/dhcp/dhcpd.conf; cp "$HW/stock.conf" $C; svc isc-dhcp-server; app_run --apply
eq "stock file untouched" "" "$(diff "$HW/stock.conf" $C)"; eq "stock: restarts nothing" 0 "$(svc_calls | grep -c restart)"
printf 'omapi-port 7911;\nsubnet 192.0.2.0 netmask 255.255.255.0 { }\n' >$C; apps_conf 'DHCPD_OMAPI="yes"'; app_run --apply; eq "README: OMAPI stays" "1 1" "$(grep -c '^omapi-port' $C) $(has 'kept, DHCPD_OMAPI=yes')"
printf 'key k { algorithm hmac-sha256; secret "bm90LWEtcmVhbC1rZXktYXQtYWxs"; }\nomapi-port 7911; omapi-key k;\nsubnet 192.0.2.0 netmask 255.255.255.0 { }\n' >$C; apps_conf 'DHCPD_OMAPI="no"'; app_run --apply; eq "OMAPI with a key stays" 1 "$(grep -c '^omapi-port' $C)"

# capital letters are the same to dhcpd; /bin is a link here, whose own mode says nothing about who may write there
printf 'OMAPI-PORT 7911;\nOn Commit { Execute ("/bin/sh", "-c", "id"); }\nif known { EXECUTE("/bin/sh", "%s/leases.sh"); } else { filename "x"; }\nInclude "/etc/dhcp/more.conf";\nsubnet 192.0.2.0 netmask 255.255.255.0 { }\n' $B >$C; echo 'Ping-Check False;' >/etc/dhcp/more.conf; chmod 755 $B/leases.sh; dhcpd -t -q -cf $C >/dev/null 2>&1 || echo "note: dhcpd refuses the test's own file"
app_run --apply; eq "in capitals: control port, shell command, include" "0 1 1 1 0" "$(grep -c '^OMAPI' $C) $(grep -c '# disabled.*"-c", "id"' $C) $(grep -c '^if known { EXECUTE' $C) $(grep -c '^# disabled.*Ping-Check' /etc/dhcp/more.conf) $(dhcpd -t -q -cf $C >/dev/null 2>&1; echo $?)"
eq "no false alarm about /bin" 0 "$(has 'every user can replace /bin/sh')"

# Debian starts it from a script that takes the path of the settings from /etc/default
cp "$HW/stock.conf" $C; rm -f /lib/systemd/system/isc-dhcp-server.service; mkdir -p /srv/dhcp; printf 'omapi-port 7911;\n' >/srv/dhcp/site.conf; cp /etc/default/isc-dhcp-server "$HW/def"; echo 'DHCPDv4_CONF=/srv/dhcp/site.conf' >>/etc/default/isc-dhcp-server
app_run --audit; eq "settings in another place" 1 "$(has '/srv/dhcp/site.conf: remote control without a key')"; cp "$HW/def" /etc/default/isc-dhcp-server

# The IPv6 server needs no raw sockets, so it is really started, when the container has an IPv6 network.
N6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{ print $2, $4; exit }'); IF6=${N6% *}; N6=${N6#* }
if [[ -n $N6 ]]; then
  apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(isc-dhcp-server)'; C=/etc/dhcp/dhcpd6.conf; cp "$HW/stock.conf" /etc/dhcp/dhcpd.conf; U=isc-dhcp-server6
  P6=$(python3 -I -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$N6"); mkdir -p /var/lib/dhcp; touch /var/lib/dhcp/dhcpd6.leases
  printf 'omapi-port 7911;\nallow leasequery;\nsubnet6 %s { }\non commit { execute("/bin/sh", "-c", "id"); }\n' "$P6" >$C; chmod 644 $C
  svc $U; svc_hook $U "dhcpd -6 -f -q -cf $C $IF6 & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"
  if "$FAKE/svc-do" restart $U; then
    eq "IPv6: control port open before" 1 "$(ss -H -lnt | grep -c ':7911')"; app_cycle $C
    eq "IPv6: control port and shell command off, the network stays" "0 1 1 1" "$(ss -H -lnt | grep -c ':7911') $(grep -c '^# disabled.*omapi-port' $C) $(grep -c '# disabled.*/bin/sh' $C) $(grep -c '^subnet6' $C)"
    eq "IPv6: it runs and listens" "0 1" "$(kill -0 "$(cat "$SD/pid/$U")"; echo $?) $(ss -H -lnu | grep -c ':547 ')"
  else echo "note: dhcpd -6 does not start in this container, that part is left out"; tail -3 "$SD/hook.log"; fi
else echo "note: no IPv6 network in this container, dhcpd -6 is not started"; fi

# ---------- Kea ----------
apps_need kea-dhcp4 kea-dhcp4-server kea-ctrl-agent kea-dhcp-ddns-server
mkdir -p /run/kea /run/lock/kea /var/lib/kea /var/log/kea; chown _kea: /run/kea /run/lock/kea /var/lib/kea /var/log/kea; cp -a /etc/kea "$HW/kea"
HOOK=$(find /usr/lib -name 'libdhcp_lease_cmds.so' | head -1); RS=$(find /usr/lib -name 'libdhcp_run_script.so' | head -1); cp "$HOOK" /opt/libextra.so
kj() { python3 -I -c 'import json,re,sys
t = open(sys.argv[1]).read(); t = re.sub(r"(?m)^\s*(//|#).*$", "", t); d = json.loads(t)
for k in sys.argv[2].split("/"): d = d[int(k)] if isinstance(d, list) else d.get(k)
print(json.dumps(d))' "$1" "$2" 2>&1 | tail -1; }
for sys in linux freebsd; do
  apps_env $sys dns-dhcp; apps_conf 'REQUIRED_SERVICES=(kea-dhcp4-server kea)'
  E=/etc/kea; [[ $sys == freebsd ]] && E=/usr/local/etc/kea; mkdir -p "$E"; rm -f "${E:?}"/*
  cat >$E/kea-dhcp4.conf <<X
{
// the office
"Dhcp4": {
    "interfaces-config": { "interfaces": [ "*" ], "dhcp-socket-type": "udp" },
    "control-socket": { "socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket" },
    "lease-database": { "type": "memfile", "persist": false },
    "valid-lifetime": 4294967295,
    "option-data": [ { "name": "domain-name-servers", "data": "10.0.0.2, 198.51.100.66" }, { "name": "domain-name", "data": "corp.test" } ],
    "hooks-libraries": [
        { "library": "$HOOK" },
        { "library": "$RS", "parameters": { "name": "/tmp/qa/x", "sync": false } },
        { "library": "/opt/libextra.so" }
    ],
    "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24", "pools": [ { "pool": "192.0.2.10 - 192.0.2.99" } ] } ],
    "loggers": [ { "name": "kea-dhcp4", "severity": "DEBUG", "debuglevel": 99, "output_options": [ { "output": "/dev/null" } ] } ]
}
}
X
  printf '{ "Control-agent": {\n  "http-host": "0.0.0.0", "http-port": 8000,\n  "control-sockets": { "dhcp4": { "socket-type": "unix", "socket-name": "/run/kea/kea4-ctrl-socket" } },\n  "loggers": [ { "name": "kea-ctrl-agent", "severity": "INFO", "output_options": [ { "output": "stdout" } ] } ]\n} }\n' >$E/kea-ctrl-agent.conf
  printf '{ "DhcpDdns": { "ip-address": "0.0.0.0", "port": 53001, "tsig-keys": [ { "name": "k", "algorithm": "HMAC-SHA256", "secret": "bm90LWEtcmVhbC1rZXktYXQtYWxs" } ], "forward-ddns": {}, "reverse-ddns": {} } }\n' >$E/kea-dhcp-ddns.conf
  chmod 644 $E/kea-*.conf
  if [[ $sys == linux ]]; then
    for p in dhcp4:kea-dhcp4-server ctrl-agent:kea-ctrl-agent dhcp-ddns:kea-dhcp-ddns-server; do svc ${p#*:}; svc_hook ${p#*:} "kea-${p%:*} -c $E/kea-${p%:*}.conf & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart ${p#*:}; done
    mkdir -p /etc/systemd/system/kea-ctrl-agent.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/kea-ctrl-agent.service.d/o.conf
  else _stand_in pkg "printf '%s\\n' $HOOK $RS $(command -v kea-dhcp4)"; svc kea; svc_hook kea "kea-dhcp4 -c $E/kea-dhcp4.conf & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart kea; fi
  app_cycle $E/kea-dhcp4.conf $E/kea-ctrl-agent.conf $E/kea-dhcp-ddns.conf /etc/systemd/system/kea-ctrl-agent.service.d/o.conf
  F=$E/kea-dhcp4.conf
  eq "control API here only" '"127.0.0.1" 8000' "$(kj $E/kea-ctrl-agent.conf Control-agent/http-host) $(kj $E/kea-ctrl-agent.conf Control-agent/http-port)"
  eq "DNS updater here only" '"127.0.0.1"' "$(kj $E/kea-dhcp-ddns.conf DhcpDdns/ip-address)"
  eq "foreign library and script off, the package's hook stays" "[{\"library\": \"$HOOK\"}]" "$(kj $F Dhcp4/hooks-libraries)"
  eq "reports: endless leases, a DNS server outside" "1 1 0" "$(has 'valid-lifetime:4294967295') $(has 'clients are sent to 198.51.100.66 outside') $(has 'sent to 10.0.0.2')"
  eq "leases kept on disk" true "$(kj $F Dhcp4/lease-database/persist)"
  eq "log" '"INFO" "syslog"' "$(kj $F Dhcp4/loggers/0/severity) $(kj $F Dhcp4/loggers/0/output_options/0/output)"
  eq "the network stays" '"192.0.2.0/24"' "$(kj $F Dhcp4/subnet4/0/subnet)"
  eq "key private" "640 _kea" "$(/usr/bin/stat -c '%a %G' $E/kea-dhcp-ddns.conf)"; eq "no key in output or log" 0 "$(cat "$OUT" "$LOG" | grep -c 'bm90LWEt')"
  for p in dhcp4 ctrl-agent dhcp-ddns; do eq "kea-$p accepts it" 0 "$(kea-$p -t $E/kea-$p.conf >/dev/null 2>&1; echo $?)"; done
  if [[ $sys == linux ]]; then eq "own account again" 0 "$(grep -c '^User=root' /etc/systemd/system/kea-ctrl-agent.service.d/o.conf)"
    eq "the API still answers, here" "1 0" "$(/usr/bin/ss -H -lnt | grep -c '127\.0\.0\.1:8000') $(/usr/bin/ss -H -lnt | grep -c '0\.0\.0\.0:8000')"; fi
  eq "the server runs" 0 "$(kill -0 "$(cat "$SD/pid/$([[ $sys == linux ]] && echo kea-dhcp4-server || echo kea)")"; echo $?)"
done
rm -f /etc/systemd/system/kea-ctrl-agent.service.d/o.conf

# a password on the API, or a README that wants it: the address stays
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(kea)'; cp "$HW/kea"/* /etc/kea/; F=/etc/kea/kea-ctrl-agent.conf
svc kea-dhcp4-server; svc kea-ctrl-agent; app_run --apply
eq "stock files: settings untouched" "" "$(diff -r "$HW/kea" /etc/kea)"
printf '{ "Control-agent": { "http-host": "0.0.0.0", "http-port": 8000, "authentication": { "type": "basic", "clients": [ { "user": "admin", "password": "admin1" } ] } } }\n' >$F; chmod 644 $F; app_run --apply
eq "API with a password: address stays, weak password named, file private" '"0.0.0.0" 1 640' "$(kj $F Control-agent/http-host) $(has 'has a weak password (') $(/usr/bin/stat -c %a $F)"; eq "password not shown" 0 "$(cat "$OUT" "$LOG" | grep -c admin1)"
printf 'admin2' >/etc/kea/api-pw; chmod 644 /etc/kea/api-pw; printf '{ "Control-agent": { "http-host": "0.0.0.0", "http-port": 8000, "authentication": { "type": "basic", "directory": "/etc/kea", "clients": [ { "user": "admin", "password-file": "api-pw" } ] } } }\n' >$F
if kea-ctrl-agent -t $F >/dev/null 2>&1; then app_run --apply; else echo "note: this Kea is too old for password-file, that part is left out"; fi
kea-ctrl-agent -t $F >/dev/null 2>&1 && eq "API password in a file: address stays, file private, weak one named" '"0.0.0.0" 640 _kea 1 0' "$(kj $F Control-agent/http-host) $(/usr/bin/stat -c '%a %G' /etc/kea/api-pw) $(has 'has a weak password (') $(cat "$OUT" "$LOG" | grep -c admin2)"
printf '{ "Control-agent": { "http-host": "0.0.0.0", "http-port": 8000 } }\n' >$F; apps_conf 'KEA_API_NETWORK="yes"'; app_run --apply; eq "README: API from other machines" '"0.0.0.0" 1' "$(kj $F Control-agent/http-host) $(has 'kept, KEA_API_NETWORK=yes')"
# passwords of its databases; a settings file the unit names
printf '{ "Dhcp4": { "hosts-databases": [ { "type": "mysql", "user": "kea", "password": "kea" }, { "type": "mysql", "user": "kea", "password": "Quarz-Fichte-2291" } ], "loggers": [ { "name": "kea-dhcp4", "severity": "FATAL" } ] } }\n' >/etc/kea/kea-dhcp4.conf; app_run --audit
eq "weak password of a database" "1 0 1" "$(has 'weak password for the database in /etc/kea/kea-dhcp4.conf (hosts-databases/0)') $(has '(hosts-databases/1)') $(has 'severity: FATAL -> "INFO"')"
mkdir -p /srv/kea /etc/systemd/system/kea-dhcp4-server.service.d; cp "$HW/kea/kea-dhcp4.conf" /srv/kea/office.conf; cp "$HW/kea/kea-dhcp4.conf" /etc/kea/; sed -i 's/"severity": "INFO"/"severity": "NONE"/' /srv/kea/office.conf; chmod 644 /srv/kea/office.conf
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/kea-dhcp4 -c /srv/kea/office.conf\n' >/etc/systemd/system/kea-dhcp4-server.service.d/o.conf; app_run --apply
eq "the file the unit names is the one repaired" "1 0 0" "$(grep -c '"severity": "INFO"' /srv/kea/office.conf) $(kea-dhcp4 -t /srv/kea/office.conf >/dev/null 2>&1; echo $?) $(has 'config test')"; rm -rf /etc/systemd/system/kea-dhcp4-server.service.d
# somebody made it run as root and closed its settings: they are opened for its own account together with the change, also
# when it is stopped at the time; a part of the settings in another file is named and closed
as_kea() { # unit program
  svc $1; svc_hook $1 "a='setpriv --reuid _kea --regid _kea --init-groups --inh-caps +net_bind_service --ambient-caps +net_bind_service'; grep -qs '^User=root' /etc/systemd/system/$1.service.d/*.conf && a=; \$a kea-$2 -c /etc/kea/kea-$2.conf & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; mkdir -p /etc/systemd/system/$1.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/$1.service.d/o.conf; }
apps_env linux dns-dhcp; apps_conf 'REQUIRED_SERVICES=(kea)'; as_kea kea-dhcp4-server dhcp4; as_kea kea-ctrl-agent ctrl-agent; D=/etc/systemd/system/kea-dhcp4-server.service.d/o.conf
printf '{ "Dhcp4": { "interfaces-config": { "interfaces": [ "*" ], "dhcp-socket-type": "udp" }, "lease-database": { "type": "memfile", "persist": false }, "option-def": <?include "/etc/kea/defs.json"?>, "subnet4": [ { "id": 1, "subnet": "192.0.2.0/24" } ] } }\n' >/etc/kea/kea-dhcp4.conf; echo '[ ]' >/etc/kea/defs.json; chmod 666 /etc/kea/defs.json
printf '{ "Control-agent": { "http-host": "0.0.0.0", "http-port": 8000 } }\n' >/etc/kea/kea-ctrl-agent.conf; chown root:root /etc/kea/*; chmod 600 /etc/kea/kea-dhcp4.conf /etc/kea/kea-ctrl-agent.conf
# a container's root may not look into a process that changed its account, so the ports before and after cannot be compared here
_stand_in ss 'exit 0'; "$FAKE/svc-do" restart kea-dhcp4-server; rm -f "$SD/active/kea-ctrl-agent"; app_cycle /etc/kea/kea-dhcp4.conf /etc/kea/kea-ctrl-agent.conf $D
eq "settings of root's: its own account can read them" "640 root:_kea 0 _kea _kea" "$(mode /etc/kea/kea-dhcp4.conf) $(grep -c '^User=root' $D) $(ps -o user= -p "$(cat "$SD/pid/kea-dhcp4-server")") $(ps -o user= -p "$(cat "$SD/pid/kea-ctrl-agent")")"
eq "... the stopped one was started, here only" "1 0" "$(/usr/bin/ss -H -lnt | grep -c '127\.0\.0\.1:8000') $(/usr/bin/ss -H -lnt | grep -c '0\.0\.0\.0:8000')"
eq "a part from another file" "1 644" "$(has 'takes a part of its settings from /etc/kea/defs.json') $(/usr/bin/stat -c %a /etc/kea/defs.json)"
rm -rf /etc/systemd/system/kea-dhcp4-server.service.d /etc/systemd/system/kea-ctrl-agent.service.d; cp "$HW/kea"/* /etc/kea/

# version 3: the server has its own HTTP door (only its text is checked here, this Kea does not know the key)
printf '{ "Dhcp4": { "control-sockets": [ { "socket-type": "unix", "socket-name": "a" }, { "socket-type": "http", "socket-address": "0.0.0.0", "socket-port": 8004 } ] } }\n' >/etc/kea/kea-dhcp4.conf; apps_conf 'KEA_API_NETWORK="no"'; app_run --audit
eq "version 3: its own HTTP door" 1 "$(has 'control-sockets/1/socket-address: 0.0.0.0 -> "127.0.0.1"')"
apps_end
