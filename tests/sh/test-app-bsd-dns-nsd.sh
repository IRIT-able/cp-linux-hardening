#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, NSD as FreeBSD's port has it (/usr/local/etc/nsd/nsd.conf, account nsd, state in /var/db/nsd), with the
# real nsd: weak settings repaired, it starts with them as its own account and still answers for its zone.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need nsd nsd; apps_need dig dnsutils; command -v ss >/dev/null || apps_need ss iproute2
E=/usr/local/etc/nsd; C=$E/nsd.conf; I=$E/site.conf; Z=$E/zones; V=/var/db/nsd; R=/var/run/nsd
port() { cat <<X
	database: ""
	pidfile: "$R/nsd.pid"
	zonesdir: "$Z"
	xfrdfile: "$V/xfrd.state"
	zonelistfile: "$V/zone.list"
	xfrdir: "$V"
	ip-address: 127.0.0.1
X
}
fresh() {
  apps_env freebsd bsd-dns; rm -rf $E $V $R; mkdir -p $Z $V $R; chown nsd: $V $R
  printf '$TTL 60\n@ SOA ns root 1 2 3 4 5\n@ NS ns\nns A 192.168.4.1\nwww A 192.168.4.80\n' >$Z/corp.test
  printf 'nsd_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(nsd)'; }
real() { svc nsd 53; svc_hook nsd "nsd -d -c $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart nsd; }
act() { grep -vE '^[[:space:]]*#' "$1" | grep -cE -- "$2"; }
ask() { dig +time=3 +tries=1 +short @127.0.0.1 "$@" 2>/dev/null | head -1; }

fresh
cat >$C <<X
server:
$(port)
	username: root
	hide-version: no
	logfile: "/dev/null"
	rrl-ratelimit: 0
include: "$I"
remote-control:
	control-enable: yes
	control-interface: 0.0.0.0
	control-interface: ::0
	server-key-file: "$E/nsd_server.key"
	control-key-file: "$E/nsd_control.key"
	server-cert-file: "$E/nsd_server.pem"
	control-cert-file: "$E/nsd_control.pem"
zone:
	name: "corp.test"
	zonefile: "corp.test"
	provide-xfr: 0.0.0.0/0 NOKEY
	provide-xfr: 203.0.113.9 NOKEY   # who is this
	allow-notify: ::/0 NOKEY
X
printf 'key:\n\tname: "sec1"\n\talgorithm: hmac-sha256\n\tsecret: "K2tf3TRjvQkVCmJF3/Z9vA=="\n' >$I
nsd-control-setup -d $E >/dev/null 2>&1; chmod 666 $C $I $E/nsd_server.key; chmod 777 $V $E; chmod 600 $Z/corp.test; : >$V/xfrd.state; chown root $V/xfrd.state
real; eq "the weak server gives anyone its zone and its version" "192.168.4.80 1 1" "$(ask www.corp.test A) $(dig +tries=1 +time=3 @127.0.0.1 corp.test AXFR | grep -c '^www') $(ask version.bind CH TXT | grep -ci nsd)"
app_cycle $C $I $E/nsd_server.key $Z/corp.test /etc/rc.conf
eq "own account, no version, limits and log back" "1 1 0 0" "$(act $C 'username: nsd') $(act $C 'hide-version: yes') $(act $C 'logfile') $(act $C 'rrl-ratelimit')"
eq "added" "1 1" "$(act $C 'hide-identity: yes') $(act $C 'refuse-any: yes')"
eq "no copies or changes from everyone; one address stays and is named" "0 1 1" "$(act $C '0\.0\.0\.0/0|::/0') $(act $C 'provide-xfr: 203.0.113.9') $(has '203.0.113.9 (outside the local networks)')"
eq "control from here only, once" "1 1" "$(act $C 'control-interface') $(act $C 'control-interface: 127.0.0.1')"
eq "keys, settings and folders" "640 root:nsd|640 root:nsd|644|755|755" "$(mode $I)|$(mode $E/nsd_server.key)|$(mode $C | cut -d' ' -f1)|$(mode $V | cut -d' ' -f1)|$(mode $E | cut -d' ' -f1)"
eq "the zone can be read by nsd" "640 root:nsd" "$(mode $Z/corp.test)"
eq "nsd accepts it" 0 "$(nsd-checkconf $C >/dev/null 2>&1; echo $?)"
eq "it runs as nsd, answers, gives nobody the zone or its version" "nsd 192.168.4.80 0 0" "$(ps -o user= -p "$(cat "$SD/pid/nsd")") $(ask www.corp.test A) $(dig +tries=1 +time=3 @127.0.0.1 corp.test AXFR | grep -c '^www') $(ask version.bind CH TXT | grep -ci nsd)"
eq "the key is not shown" 0 "$(cat "$OUT" "$LOG" | grep -c K2tf3TR)"

# the README's secondaries, an empty account name, a verifier from no package, profiles
fresh; printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/zcheck; chmod 755 /usr/local/bin/zcheck
printf 'server:\n%s\n\tusername: ""\n\tlogfile: "/var/log/nsd.log"\nverify:\n\tenable: no\n\tverifier: "/usr/local/bin/zcheck -q"\nzone:\n\tname: "corp.test"\n\tzonefile: "corp.test"\n\tprovide-xfr: 0.0.0.0/0 NOKEY\n\tprovide-xfr: ::/0 NOKEY\n\tprovide-xfr: 192.168.4.99 NOKEY\n\tnotify: 192.168.4.2 NOKEY\n' "$(port)" >$C
if nsd-checkconf $C >/dev/null 2>&1; then v=1; else v=0; sed -i '/^verify:/,/verifier/d' $C; fi   # Ubuntu 22.04's nsd has no zone checks yet
apps_conf 'NSD_SECONDARIES=(192.168.4.2 192.168.4.3)'; real; app_cycle $C
eq "only the README's secondaries copy the zone" "1 1 0 0 1" "$(act $C 'provide-xfr: 192.168.4.2 NOKEY') $(act $C 'provide-xfr: 192.168.4.3 NOKEY') $(act $C 'provide-xfr: (0|::)') $(act $C '192.168.4.99') $(act $C 'notify: 192.168.4.2')"
eq "an empty account name is root" 1 "$(act $C 'username: nsd')"
(( v )) && eq "a verifier from no package" 0 "$(act $C 'zcheck')"
eq "it answers" 192.168.4.80 "$(ask www.corp.test A)"

# several words on one line, a range with the README's secondary in it, a refusal; root only on the command line
fresh; printf 'server: username: nsd hide-version: no   # one line\n%s\nzone: name: "corp.test" zonefile: "corp.test"\n\tprovide-xfr: 203.0.113.9 BLOCKED\n\tprovide-xfr: 192.168.4.0/24 NOKEY\n\tprovide-xfr: 0.0.0.0/0 BLOCKED\n' "$(port)" >$C
printf 'nsd_flags="-u root"\n' >>/etc/rc.conf; : >$V/xfrd.state; chown root $V/xfrd.state; chmod 600 $Z/corp.test; apps_conf 'NSD_SECONDARIES=(192.168.4.2)'
svc nsd 53; svc_hook nsd "u=''; grep -q 'nsd_flags=.*-u root' /etc/rc.conf && u='-u root'; nsd -d -c $C \$u & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart nsd; app_cycle $C /etc/rc.conf
eq "words on one line" "1 0 1" "$(act $C 'hide-version: yes') $(act $C 'hide-version: no') $(act $C 'name: "corp.test"')"
eq "the secondary in a range keeps its copy, refusals stay" "1 0 2" "$(act $C 'provide-xfr: 192.168.4.2 NOKEY') $(act $C '192.168.4.0/24') $(act $C 'BLOCKED')"
eq "root on the command line only" 'nsd_flags="" nsd nsd 640 192.168.4.80 0' "$(grep nsd_flags /etc/rc.conf) $(ps -o user= -p "$(cat "$SD/pid/nsd")") $(/usr/bin/stat -c %U $V/xfrd.state) $(/usr/bin/stat -c %a $Z/corp.test) $(ask www.corp.test A) $(has refused)"

# a settings file in the data folder its account may write, a copy of every query to another program, limits on the command line
fresh; printf 'server:\n%s\n\tusername: nsd\n\ttcp-count: 100\ninclude: "%s/season.conf"\ninclude: "%s/site.conf"\ndnstap:\n\tdnstap-enable: yes\n\tdnstap-socket-path: "/var/run/tap.sock"\nzone:\n\tname: "corp.test"\n\tzonefile: "corp.test"\n' "$(port)" $V $E >$C
printf 'server:\n\tverbosity: 1\n' >$V/season.conf; printf 'server:\n\thide-identity: yes\n' >$E/site.conf; chown nsd $V/season.conf
printf 'nsd_flags="-n 3000 -N 8"\n' >>/etc/rc.conf; : >$V/xfrd.state; chmod 644 $Z/corp.test
svc nsd 53; svc_hook nsd "nsd -d -c $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart nsd; app_cycle $C /etc/rc.conf $V/season.conf $E/site.conf
eq "the include from the data folder goes, the own folder's stays" "0 1" "$(act $C "include: \"$V/season.conf\"") $(act $C "include: \"$E/site.conf\"")"
eq "dnstap off" "1 0" "$(act $C 'dnstap-enable: no') $(act $C 'dnstap-enable: yes')"
eq "the command line no longer overrules the limits" 'nsd_flags=""' "$(grep nsd_flags /etc/rc.conf)"
eq "it answers" 192.168.4.80 "$(ask www.corp.test A)"
apps_conf 'NSD_DNSTAP=yes'; printf 'server:\n%s\n\tusername: nsd\ndnstap:\n\tdnstap-enable: yes\nzone:\n\tname: "corp.test"\n\tzonefile: "corp.test"\n' "$(port)" >$C; app_run --apply
eq "NSD_DNSTAP=yes keeps it" 1 "$(act $C 'dnstap-enable: yes')"

# the port's sample: comments only, so three lines come in; and a second server of rc.conf
fresh; printf '# nsd.conf\nserver:\n%s\n\t# username: nsd\n\t# hide-version: no\nremote-control:\n\t# control-enable: no\n' "$(port)" >$C; cp $C $E/nsd-two.conf; cp $C "$HW/s"; real
app_run --apply; eq "the sample gets three lines" "3 0" "$(diff "$HW/s" $C | grep -c '^>') $(diff "$HW/s" $C | grep -c '^<')"
printf 'nsd_profiles="two"\n' >>/etc/rc.conf; app_run --apply; eq "a profile's file" 1 "$(act $E/nsd-two.conf 'hide-version: yes')"
apps_end
