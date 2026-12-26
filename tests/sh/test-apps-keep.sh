#!/usr/bin/env bash
# 110-apps-desktop.sh: what a README needs is not cut off by a setting that is written in a less usual way: the account of a
# unit's drop-in reads its settings file, a proxy that names its clients in a deny line stays, a zone's second server keeps the
# transfer, a mail service keeps the office's networks. Runs as root in a container; the servers are stand-ins.
if (( EUID != 0 )); then echo "apps-keep: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v python3 >/dev/null || { echo "apps-keep: python3 not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
for p in squid named-checkconf; do command -v $p >/dev/null || cp "$W/stub/systemctl" "$W/stub/$p"; done
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh "${3:---apply}" </dev/null >"$W/out" 2>&1); }

# ---- settings files: which account reads them
for u in qaweb qajob; do id $u >/dev/null 2>&1 || useradd -r $u; done; getent group qashare >/dev/null || groupadd -r qashare
U=/etc/systemd/system; mkdir -p $U /etc/qaapp /opt/qaapp $U/qadrop.service.d
app() { printf 'debug = false\n' >/etc/qaapp/$1.conf; chmod 644 /etc/qaapp/$1.conf; printf '[Service]\n%b' "$2" >$U/$3; L+="/etc/qaapp/$1.conf "; }
L=""; app drop 'ExecStart=/bin/cat /etc/qaapp/drop.conf\n' qadrop.service; printf '[Service]\nUser=qaweb\n' >$U/qadrop.service.d/override.conf
app group 'User=qaweb\nGroup=qashare\nExecStart=/bin/cat /etc/qaapp/group.conf\n' qagroup.service
app dyn 'DynamicUser=yes\nExecStart=/bin/cat /etc/qaapp/dyn.conf\n' qadyn.service
app tmpl 'User=%i\nExecStart=/bin/cat /etc/qaapp/tmpl.conf\n' qatmpl@.service
app two 'User=qaweb\nExecStart=/bin/cat /etc/qaapp/two.conf\n' qatwo-web.service; printf '[Service]\nUser=qajob\nExecStart=/bin/cat /etc/qaapp/two.conf\n' >$U/qatwo-job.service
app su 'ExecStart=/sbin/runuser -u qaweb -- cat /etc/qaapp/su.conf\n' qasu.service
app wrap 'ExecStart=/opt/qaapp/run\n' qawrap.service; printf '#!/bin/sh\nexec setpriv --reuid=qaweb cat /etc/qaapp/wrap.conf\n' >/opt/qaapp/run
app root 'ExecStart=/bin/cat /etc/qaapp/root.conf\n' qaroot.service
run q1 "APP_CONF_FILES=($L)"
rd() { runuser -u "$1" "${@:3}" -- cat /etc/qaapp/$2.conf 2>&1; }
eq "User= in a drop-in" "debug = false 640" "$(rd qaweb drop) $(stat -c %a /etc/qaapp/drop.conf)"
eq "Group= of the unit" "640 qashare" "$(stat -c '%a %G' /etc/qaapp/group.conf)"
for c in dyn tmpl two su wrap; do eq "the account cannot be told ($c): still readable" "debug = false" "$(rd qajob $c)"; eq "$c is named" 1 "$(grep -c "/etc/qaapp/$c.conf can be read by every user" "$W/st/cp-warn-q1.txt")"; done
eq "root alone reads it" 640 "$(stat -c %a /etc/qaapp/root.conf)"
s=$(stat -c '%n %a %G' $L); run q2 "APP_CONF_FILES=($L)"; eq "settings files: second run changes nothing" "$s 0" "$(stat -c '%n %a %G' $L) $(grep -c 'CHANGED\] /etc/qaapp' "$W/out")"
rm -rf /etc/qaapp /opt/qaapp $U/qa*.service*

# ---- squid
if [[ ! -d /etc/squid ]]; then
  mkdir -p /etc/squid/conf.d; S=/etc/squid/squid.conf
  printf 'acl Safe_ports port 80\nacl office src 10.1.0.0/16\nhttp_access deny !Safe_ports\nhttp_access deny !office\nhttp_access allow all\nhttp_port 3128\n' >$S; s=$(cat $S); run q3 'REQUIRED_SERVICES=(squid)'
  eq "allow all after a line that turns every other client away" "$(grep ^http_access <<<"$s")" "$(grep ^http_access $S)"
  printf 'acl Safe_ports port 80\nhttp_access deny !Safe_ports\nhttp_access allow all\n' >$S; run q4 'REQUIRED_SERVICES=(squid)'; eq "a port line does not name clients" 0 "$(grep -c '^http_access allow all' $S)"
  printf 'acl localnet src 10.0.0.0/8\nhttp_access allow all\nhttp_port 3128\n' >$S; echo 'http_access allow localnet' >/etc/squid/conf.d/old.conf; run q5 'REQUIRED_SERVICES=(squid)'
  eq "a file squid does not read does not count" 1 "$(grep -c '^http_access allow localnet' $S)"
  rm -rf /etc/squid
fi

# ---- BIND
if [[ ! -d /etc/bind ]]; then
  id bind >/dev/null 2>&1 || useradd -r bind; B=/etc/bind; mkdir -p $B
  printf 'options {\n\tdirectory "/var/cache/bind";\n\tallow-transfer { none; };\n};\ninclude "/etc/bind/named.conf.local";\n' >$B/named.conf; printf 'OPTIONS="-4 -ubind"\n' >/etc/default/named
  printf '@ IN SOA ns1 host 1 60 60 60 60\n@ NS ns1\n@ NS ns2\nns1 A 127.0.0.1\nns2 A 10.20.0.3\n' >$B/db.hall
  printf 'zone "hall.test" { type master; file "/etc/bind/db.hall"; allow-transfer { 10.9.9.9; any; }; };\n' >$B/named.conf.local; run q6 'REQUIRED_SERVICES=(named)'
  eq "a list with any and a server: the zone's other server stays too" "10.20.0.3 10.9.9.9" "$(sed 's/.*allow-transfer//' $B/named.conf.local | grep -oE '10\.[0-9.]+' | sort | paste -sd' ')"
  eq "-ubind in one word is right" 'OPTIONS="-4 -ubind"' "$(cat /etc/default/named)"
  s=$(cat $B/named.conf*); run q7 'REQUIRED_SERVICES=(named)'; eq "BIND: second run changes nothing" "$s 0" "$(cat $B/named.conf*) $(grep -c 'CHANGED\] bind' "$W/out")"
  rm -rf /etc/bind /etc/default/named
fi

# ---- vsftpd: the folder with the files is FTP_ANON_ROOT, FTP_ROOT is the package's empty one
if [[ ! -f /etc/vsftpd.conf ]]; then
  mkdir -p /srv/qa-empty /var/qa-anon; echo list >/var/qa-anon/prices.txt; printf 'anonymous_enable=YES\nlocal_enable=NO\nanon_root=/var/qa-anon\n' >/etc/vsftpd.conf
  run q8 $'REQUIRED_SERVICES=(vsftpd)\nFTP_MODE="anonymous-only"\nFTP_ROOT="/srv/qa-empty"\nFTP_ANON_ROOT="/var/qa-anon"'
  eq "anonymous visitors keep the folder that has files" "anon_root=/var/qa-anon list" "$(grep ^anon_root /etc/vsftpd.conf) $(cat /var/qa-anon/prices.txt)"
  rm -rf /srv/qa-empty /var/qa-anon /etc/vsftpd.conf
fi

# ---- snmpd
if [[ ! -d /etc/snmp ]]; then
  mkdir -p /etc/snmp /srv/qa-data; echo 7 >/srv/qa-data/level; N=/etc/snmp/snmpd.conf
  printf 'rocommunity harbour\nextend level /bin/sh -c "cat /srv/qa-data/level"\nextend up /usr/bin/env LC_ALL=C /bin/cat /srv/qa-data/level' >$N; chmod 600 $N; s=$(cat $N); run q9 'REQUIRED_SERVICES=(snmpd)' --audit
  eq "a file that a packaged program reads is no program, and a last line without a newline is no write access" 1 "$(grep -c 'OK\] snmpd' "$W/out")"
  printf '#!/bin/sh\nid\n' >/srv/qa-data/x; chmod 755 /srv/qa-data/x; printf 'extend a /bin/sh -c "/srv/qa-data/x now"\nextend b /usr/bin/env -i sh /srv/qa-data/x\nextend c /usr/bin/timeout 5 /srv/qa-data/x\nextend d /bin/bash -e /srv/qa-data/x\n' >$N; run q10 'REQUIRED_SERVICES=(snmpd)'
  eq "a script behind a shell, env or timeout" 4 "$(grep -c '^# disabled' $N)"
  rm -rf /etc/snmp /srv/qa-data
fi

# ---- Firefox ESR's own policy folder: Firefox reads only the file in /etc once there is one
if [[ ! -e /etc/firefox && ! -e /usr/lib/firefox && ! -e /usr/lib/firefox-esr ]]; then
  mkdir -p /usr/lib/firefox-esr/distribution; echo '{"policies": {"Certificates": {"Install": ["/etc/ssl/hall.crt"]}}}' >/usr/lib/firefox-esr/distribution/policies.json; run q11 ''
  eq "what the ESR policy sets stays in force" 1 "$(grep -c '/etc/ssl/hall.crt' /etc/firefox/policies/policies.json)"
  rm -rf /usr/lib/firefox-esr /etc/firefox
fi

# ---- the program that counts in a command line, and named's OPTIONS line
eval "$(sed -n '/^prog_real() {/,/^}/p' "$REPO/110-apps-desktop.sh")"; eval "$(sed -n '/^bind_opts_user_fix() {/,/^}/p' "$REPO/lib/common.sh")"
is_pkg_file() { [[ $1 == /usr/bin/* || $1 == /bin/* ]]; }
X=$W/x; D=$W/data; : >"$X"; : >"$D"
while IFS='~' read -r want l; do l=${l//@X/$X}; l=${l//@D/$D}; prog_real "${l%% *}" "$l"; [[ $PROG == "$X" ]] && got=yes || got=no; eq "started from no package: $l" "$want" "$got"; done <<'L'
yes~/bin/sh -c 'cat @D; @X now'
yes~/usr/bin/env A=1 python3 -u @X
yes~/usr/bin/nice -n 5 /usr/bin/timeout -s KILL 5 @X
yes~/bin/sh -c "test -f a && exec @X"
yes~/bin/sh -c "(@X)"
no~/bin/sh -c "cat @X"
no~/usr/bin/env python3 -c 'print(1)' @X
no~/usr/bin/perl -ne 'print; exit' @X
no~/bin/sh /opt/missing @X
no~/bin/cat @X
L
while IFS='~' read -r a b; do eq "named OPTIONS: $a" "$b" "$(bind_opts_user_fix "$a")"; done <<'L'
OPTIONS="-uroot -4"~OPTIONS="-u bind -4"
OPTIONS='-4'~OPTIONS='-u bind -4'
OPTIONS=-4~OPTIONS="-u bind -4"
OPTIONS="-4 -t /srv/x-u"~OPTIONS="-u bind -4 -t /srv/x-u"
L
(( fail )) && grep -E 'ERROR|command not found|Traceback' "$W/out"
echo "apps-keep: $pass passed, $fail failed"; (( fail == 0 ))
