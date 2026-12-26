#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, the PowerDNS Recursor as FreeBSD's port has it: /usr/local/etc/pdns/recursor.yml (version 5, YAML) or
# recursor.conf (before), account pdns_recursor, group pdns. The old form runs with Debian's recursor 4; the YAML form with a
# recursor 5 when there is one (REC5=1 takes it from repo.powerdns.com), else it is read with a YAML parser.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
if [[ ${REC5:-} == 1 ]]; then
  apps_need curl curl ca-certificates; mkdir -p /etc/apt/keyrings; curl -fsS -o /etc/apt/keyrings/pdns.asc https://repo.powerdns.com/FD380FBB-pub.asc
  . /etc/os-release; echo "deb [signed-by=/etc/apt/keyrings/pdns.asc] http://repo.powerdns.com/$ID $VERSION_CODENAME-rec-54 main" >/etc/apt/sources.list.d/pdns.list
  printf 'Package: pdns-*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n' >/etc/apt/preferences.d/pdns; apt-get purge -y -qq pdns-recursor >/dev/null 2>&1; hash -r
fi
apps_need pdns_recursor pdns-recursor; apps_need dig dnsutils; command -v ss >/dev/null || apps_need ss iproute2
python3 -c 'import yaml' 2>/dev/null || apps_need /usr/lib/python3/dist-packages/yaml python3-yaml
five=0; pdns_recursor --version 2>&1 | grep -q 'Recursor 5' && five=1
getent group pdns >/dev/null || groupadd -r pdns; id pdns_recursor >/dev/null 2>&1 || useradd -r -g pdns -s /usr/sbin/nologin pdns_recursor
E=/usr/local/etc/pdns; Y=$E/recursor.yml; O=$E/recursor.conf; R=/var/run/pdns-recursor; mkdir -p /usr/local/sbin
fresh() { apps_env freebsd bsd-dns; rm -rf $E $R; mkdir -p $E $R; printf 'pdns_recursor_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(pdns-recursor)'; }
real() { svc pdns_recursor 5300; svc_hook pdns_recursor "pdns_recursor --config-dir=$E --daemon=no --write-pid=no --socket-dir=$R & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart pdns_recursor; }
y() { python3 -c 'import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for k in sys.argv[2].split("/"): d = d[int(k)] if isinstance(d, list) else (d or {}).get(k)
print(str(d).lower() if isinstance(d, bool) else d)' "$1" "$2"; }
ask() { dig +time=3 +tries=1 +short -p 5300 @127.0.0.1 "$@" 2>/dev/null | head -1; }

# Linux: the YAML form of version 5 in /etc/powerdns, with the account of the package; 50-services.sh has the key=value form.
linux_yaml() {
  local L=/etc/powerdns/recursor.yml a=pdns k; id pdns >/dev/null 2>&1 || useradd -r -g pdns -s /usr/sbin/nologin pdns; id pdns-recursor >/dev/null 2>&1 && a=pdns-recursor
  apps_env linux bsd-dns; mkdir -p /etc/powerdns /run/pdns-recursor; [[ -f /etc/powerdns/recursor.conf ]] && mv /etc/powerdns/recursor.conf "$HW/rc"; apps_conf 'REQUIRED_SERVICES=(pdns-recursor)'
  printf 'incoming:\n  listen: [127.0.0.1:5300]\n  allow_from: [0.0.0.0/0, 192.168.4.0/24]\ndnssec:\n  validation: "off"\nlogging:\n  quiet: false\nrecursor:\n  setuid: root\n  version_string: Recursor 5.2\n  socket_dir: /run/pdns-recursor\n' >$L
  if (( five )); then svc pdns-recursor 5300; svc_hook pdns-recursor "pdns_recursor --daemon=no --write-pid=no & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart pdns-recursor; eq "it answers" 127.0.0.1 "$(ask localhost)"
  else svc pdns-recursor; _stand_in pdns_recursor '[[ $1 != --version ]] || echo "PowerDNS Recursor 5.2.0"; exit 0'; fi
  app_cycle $L; eq "private networks, DNSSEC, quiet, no version, own account" "0 1 process true anonymous $a" "$(y $L incoming/allow_from | grep -c "0.0.0.0/0") $(y $L incoming/allow_from | grep -c "'10.0.0.0/8'.*192.168.4.0/24") $(for k in dnssec/validation logging/quiet recursor/version_string recursor/setuid; do y $L $k; done | paste -sd' ')"
  if (( five )); then eq "it still answers, with its own account" "127.0.0.1 $a" "$(ask localhost) $(ps -o user:20= -p "$(cat "$SD/pid/pdns-recursor")")"; fi
  if (( ! five )); then _stand_in pdns_recursor 'echo "PowerDNS Recursor 4.8.8"'; app_run --audit; eq "version 4 does not read that file" 0 "$(has 'PowerDNS Recursor (PDNS_FIX)')"; rm -f "$FAKE/pdns_recursor"; fi
  rm -f $L; [[ -f $HW/rc ]] && mv "$HW/rc" /etc/powerdns/recursor.conf; return 0
}
linux_yaml
# ---------- YAML ----------
fresh; mkdir -p $E/d; printf 'function preresolve(dq) return false end\n' >$E/pre.lua; chmod 666 $E/pre.lua
cat >$Y <<X
# the office
incoming:
  listen: [127.0.0.1:5300]
  allow_from:
    - 192.168.4.0/24
    - 0.0.0.0/0   # everyone
  max_tcp_clients: 0
dnssec:
  validation: 'off'
logging:
  quiet: false
  loglevel: 0
  disable_syslog: true
recursor:
  include_dir: $E/d
  version_string: 'Recursor 5.4.9'
  socket_dir: $R
  lua_dns_script: $E/pre.lua
  forward_zones:
    - zone: corp.test
      forwarders:
        - 192.168.4.2
    - zone: bank.example.org   # who is this
      forwarders:
        - 203.0.113.66
        - 192.168.4.2
    - zone: partner.example.org
      forwarders: [203.0.113.7]
webservice:
  webserver: true
  address: 0.0.0.0
  allow_from: ['0.0.0.0/0', '::/0']
  password: Quarz-Fichte-2291
X
printf 'recursor:\n  forward_zones_recurse:\n  - zone: .\n    forwarders: ["203.0.113.53"]\n' >$E/d/50.yml
apps_conf 'PDNS_FORWARD_KEEP=(partner.example.org)' 'PDNS_MAX_TCP_CLIENTS="128"' 'PDNS_MAX_CACHE_TTL="86400"'; chmod 666 $Y; chmod 777 $E $E/d
if (( five )); then real; eq "the weak server answers" 127.0.0.1 "$(ask localhost)"; else svc pdns_recursor; fi
(( five )) || _stand_in pdns_recursor 'exit 0'   # recursor 4 cannot read YAML
app_cycle $Y $E/d/50.yml $E/pre.lua
eq "private networks and the one that was there" "1 1 0" "$(y $Y incoming/allow_from | grep -c "'127.0.0.0/8', '10.0.0.0/8'") $(y $Y incoming/allow_from | grep -c "192.168.4.0/24") $(y $Y incoming/allow_from | grep -c "'0.0.0.0/0'")"
eq "DNSSEC, log, version" "process true 6 false anonymous" "$(for k in dnssec/validation logging/quiet logging/loglevel logging/disable_syslog recursor/version_string; do y $Y $k; done | paste -sd' ')"
eq "own account" "pdns_recursor pdns" "$(y $Y recursor/setuid) $(y $Y recursor/setgid)"
eq "README limits" "128 86400" "$(y $Y incoming/max_tcp_clients) $(y $Y recordcache/max_ttl)"
eq "no status page, and only from here" "false 127.0.0.1 ['127.0.0.1', '::1']" "$(y $Y webservice/webserver) $(y $Y webservice/address) $(y $Y webservice/allow_from)"
eq "zones sent outside go, unless the README keeps them" "corp.test partner.example.org None" "$(y $Y recursor/forward_zones/0/zone) $(y $Y recursor/forward_zones/1/zone) $(y $E/d/50.yml recursor/forward_zones_recurse)"
eq "a script from no package is named" 1 "$(has "lua_dns_script runs $E/pre.lua")"
eq "modes" "640 root:pdns 644 644 755 755" "$(mode $Y) $(for x in $E/d/50.yml $E/pre.lua $E $E/d; do /usr/bin/stat -c %a $x; done | paste -sd' ')"
eq "comments stay" "1 1" "$(grep -c '^# the office' $Y) $(grep -c 'partner' $Y)"
if (( five )); then
  eq "the program accepts it" 0 "$(pdns_recursor --config=check --config-dir=$E 2>&1 | grep -ciE 'error occurred|unknown')"
  eq "it runs as its account and answers" "pdns_recursor 127.0.0.1" "$(ps -o user:20= -p "$(cat "$SD/pid/pdns_recursor")") $(ask localhost)"
  # the port's sample is what the program prints itself: everything commented out
  fresh; pdns_recursor --config=default 2>/dev/null >$Y; sed -i "s/^incoming:/incoming:\n  listen: [127.0.0.1:5300]/" $Y; cp $Y "$HW/s"; real; app_cycle $Y
  eq "the sample gets its account only" "setgid: pdns setuid: pdns_recursor 0" "$(diff "$HW/s" $Y | grep '^>' | tr -d '>' | sort | xargs) $(diff "$HW/s" $Y | grep -c '^<')"
  eq "... and runs" "pdns_recursor 127.0.0.1" "$(ps -o user:20= -p "$(cat "$SD/pid/pdns_recursor")") $(ask localhost)"
  printf 'incoming:\n  nonsense: 1\n' >$Y; cp $Y "$HW/s"; app_run --apply; eq "a file the program refuses is left alone" " 1" "$(diff "$HW/s" $Y) $(has 'already fails with the settings as they are')"
  apps_end
fi


# all on one line: not edited, said so. rc.d hands pdns_recursor_conf to nobody: the program reads its own folder.
fresh; printf "incoming: {listen: ['127.0.0.1:5300'], allow_from: ['0.0.0.0/0']}\n" >$Y; mkdir -p $E/other; : >$E/other/recursor.yml; printf 'pdns_recursor_conf="%s/other/recursor.yml"\n' $E >>/etc/rc.conf; svc pdns_recursor; _stand_in pdns_recursor 'exit 0'
app_run --audit; eq "a section on one line is named" 1 "$(has "incoming in $Y is written on one line")"; rm -f "$FAKE/pdns_recursor"

# ---------- key=value, as before version 5 ----------
fresh; cat >$O <<X
local-address=127.0.0.1
local-port=5300
allow-from=0.0.0.0/0, 192.168.4.0/24
dnssec=off
quiet=no
version-string=4.8
webserver=yes
webserver-address=0.0.0.0
webserver-allow-from=0.0.0.0/0
socket-dir=$R
forward-zones=corp.test=192.168.4.2, bank.example.org=203.0.113.66
X
real; eq "the weak old server answers" 127.0.0.1 "$(ask localhost)"; app_cycle $O
eq "the rules of Linux" "process yes anonymous no 127.0.0.1 corp.test=192.168.4.2" "$(for k in dnssec quiet version-string webserver webserver-address forward-zones; do app_v $k $O; done | paste -sd' ')"
eq "own account" "pdns_recursor pdns pdns_recursor 127.0.0.1" "$(app_v setuid $O) $(app_v setgid $O) $(ps -o user:20= -p "$(cat "$SD/pid/pdns_recursor")") $(ask localhost)"
apps_conf 'PDNS_ALLOW_FROM="0.0.0.0/0, ::/0"'; sed -i 's,^allow-from=.*,allow-from=0.0.0.0/0,' $O; : >"$SD/calls"; app_cycle $O; eq "README: everyone may ask" 0.0.0.0/0 "$(app_v allow-from $O)"
apps_env linux bsd-dns; app_run --audit; eq "Linux: the Recursor is 50-services.sh's" 0 "$(has 'Recursor')"
apps_end
