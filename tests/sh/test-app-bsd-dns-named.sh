#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, BIND as FreeBSD's port has it (/usr/local/etc/namedb/named.conf, account bind through named_uid in rc.conf),
# with the real named: weak settings repaired, it starts with them and answers; the port's own sample; the README's values.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need named bind9; apps_need dig dnsutils; command -v ss >/dev/null || apps_need ss iproute2
E=/usr/local/etc/namedb; C=$E/named.conf; L=$E/local.conf
mkdir -p /usr/local/bin /usr/local/sbin
fresh() {
  apps_env freebsd bsd-dns; rm -rf $E /var/run/named; mkdir -p $E/{working,primary,dynamic,secondary} /var/run/named /var/dump /var/stats; chown bind $E/{working,dynamic,secondary} /var/run/named
  printf '$TTL 60\n@ IN SOA ns root (1 2 3 4 5)\n@ IN NS ns\n  IN NS ns2 ; the other one\nns IN A 127.0.0.1\nns2 IN A 192.168.4.2\nwww IN A 192.168.4.80\n' >$E/primary/corp.test
  printf '$TTL 60\n@ SOA ns root 1 2 3 4 5\n@ NS ns\nns A 127.0.0.1\n@ A 203.0.113.66\n' >$E/primary/outside
  printf 'named_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(bind)'; }
real() { svc named 53; svc_hook named "u=\$(sed -n 's/^named_uid=\"\(.*\)\"/\1/p' /etc/rc.conf); named -f -u \${u:-bind} -c $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart named; }
f() { bash -c '. "$1/lib/common.sh"; . "$1/lib/apps.sh"; . "$1/lib/apps/bsd-dns.sh"; bsd_dns_block named "$2" dump' _ "$REPO" "$1" 2>/dev/null | awk -F'\t' -v p="$2" '$1 == p { print $2 }' | tr '\n' '|' | sed 's/|$//'; }   # file path -> value
ask() { dig +time=3 +tries=1 +short @127.0.0.1 "$@" 2>/dev/null | head -1; }

fresh
cat >$C <<X
// the office
options {
	directory	"$E/working";	# not here
	pid-file "/var/run/named/pid"; session-keyfile "/var/run/named/session.key";
	listen-on port 53 { 127.0.0.1; }; listen-on-v6 { none; };
	allow-query { any; };
	recursion yes;
	version "9.18 with { braces; }";
	max-cache-size unlimited;
	dnssec-validation no; /* why;
	   not */ dnssec-accept-expired yes;
	allow-transfer { any; };
	also-notify { 192.168.4.3; };
};
controls { inet * port 9953 allow { any; } keys { "rndc-key"; }; };
statistics-channels { inet 0.0.0.0 port 8053 allow { any; }; };
logging { category default { null; }; category lame-servers { null; }; };
key "rndc-key" { algorithm hmac-md5; secret "c2Y4N0hKcWprcWg4YWM4Nw=="; };
include "local.conf";
X
sed -i "s,include \"local,include \"$E/local," $C
cat >$L <<X
zone "corp.test" IN { type master; file "$E/primary/corp.test"; allow-update { any; }; };
zone "office.example.org" { type primary; file "$E/primary/outside"; };
zone "login.microsoft.com" {
	type master;	// what is this
	file "$E/primary/outside";
};
X
printf 'key "k" { algorithm hmac-sha256; secret "K2tf3TRjvQkVCmJF3/Z9vA=="; };\n' >$E/rndc.key
printf 'named_uid="root"\nnamed_flags="-u root -4"\n' >>/etc/rc.conf; chmod 666 $C; chmod 777 $E $E/primary; chmod 600 $E/primary/corp.test; : >$E/working/corp.jnl; chown root $E/working
real; eq "the weak server gives anyone its zone and its version" "192.168.4.80 1 1" "$(ask www.corp.test A) $(dig +tries=1 +time=3 @127.0.0.1 corp.test AXFR | grep -c '^www') $(ask version.bind CH TXT | grep -c 9.18)"
app_cycle $C $L $E/rndc.key $E/primary/corp.test /etc/rc.conf
eq "look-ups for the private networks only" 1 "$(f $C 'options>allow-recursion' | grep -c '{ localhost ; localnets ; 10.0.0.0/8')"
eq "everyone may still ask for its own zones" "{ any ; }" "$(f $C 'options>allow-query')"
eq "version, cache, DNSSEC" "none 90% auto no" "$(f $C 'options>version') $(f $C 'options>max-cache-size') $(f $C 'options>dnssec-validation') $(f $C 'options>dnssec-accept-expired')"
eq "zone copies for the other servers only" "{ 192.168.4.2 ; 192.168.4.3 ; }" "$(f $C 'options>allow-transfer' | sed 's/192.168.4.3 ; 192.168.4.2/192.168.4.2 ; 192.168.4.3/')"
eq "... and they are named" 1 "$(has 'zone transfers stay open for')"
eq "nobody changes a zone" "{ none ; }" "$(f $L 'zone corp.test>allow-update')"
eq "somebody else's name goes, the README's own zone with a public address stays, named" "0 1 1" "$(f $L 'zone login.microsoft.com>type' | grep -c .) $(f $L 'zone office.example.org>type' | grep -c .) $(has 'zone office.example.org (')"
eq "control and status page from here" '127.0.0.1 port 9953 allow { localhost ; } keys { "rndc-key" ; } 127.0.0.1 port 8053 allow { localhost ; }' "$(f $C 'controls>inet 127.0.0.1') $(f $C 'statistics-channels>inet 127.0.0.1')"
eq "the log is back" "default { default_syslog ; } 1" "$(f $C 'logging>category default') $(f $C 'logging>category lame-servers' | grep -c null)"
eq "account in rc.conf" 'named_uid="bind"|named_flags="-4"' "$(grep -E 'uid|flags' /etc/rc.conf | paste -sd'|')"
eq "keys, settings, folders" "640 root:bind|640 root:bind|644 root:root|755|755|640 root:bind" "$(mode $C)|$(mode $E/rndc.key)|$(mode $L)|$(mode $E | cut -d' ' -f1)|$(mode $E/primary | cut -d' ' -f1)|$(mode $E/primary/corp.test)"
eq "what root wrote is bind's" "bind bind" "$(/usr/bin/stat -c %U $E/working/corp.jnl) $(/usr/bin/stat -c %U $E/working)"
eq "comments stay" "1 1 1" "$(grep -c '^// the office' $C) $(grep -c '# not here' $C) $(grep -c 'not \*/ dnssec' $C)"
eq "a weak kind of key is named, the key not shown" "1 0" "$(has 'uses hmac-md5') $(cat "$OUT" "$LOG" | grep -c c2Y4N0)"
eq "named accepts it" 0 "$(named-checkconf $C >/dev/null 2>&1; echo $?)"
eq "it runs as bind, answers, tells nobody its version" "bind 192.168.4.80 0" "$(ps -o user= -p "$(cat "$SD/pid/named")") $(ask www.corp.test A) $(ask version.bind CH TXT | grep -c 9.18)"
eq "127.0.0.1 is not one of the other servers" 0 "$(dig +tries=1 +time=3 @127.0.0.1 corp.test AXFR | grep -c '^www')"

# the README's values
fresh; cat >$C <<X
options { directory "$E/working"; pid-file "/var/run/named/pid"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; allow-recursion { 0.0.0.0/0; 192.168.4.0/24; };
  forwarders { 203.0.113.53; }; dnssec-validation no; version "none of your business"; };
zone "corp.test" { type primary; file "$E/primary/corp.test"; allow-transfer { any; key k2; }; };
zone "office.example.org" { type primary; file "$E/primary/outside"; };
key k2 { algorithm hmac-sha256; secret "K2tf3TRjvQkVCmJF3/Z9vA=="; };
X
real; cp $C "$HW/w"; app_run --audit; eq "an outside forwarder is named, and no DNSSEC with it" "1 1" "$(has 'sends questions to 203.0.113.53') $(has 'DNSSEC is not checked')"
apps_conf 'BIND_FORWARDERS=(192.168.4.1)' 'BIND_RECURSION_ALLOW=(192.168.4.0/24 192.168.5.0/24)' 'BIND_ZONES_KEEP=(corp.test)' 'BIND_RATE_LIMIT="15"'; app_cycle $C
eq "README: forwarders, networks, rate, zones" "{ 192.168.4.1 ; }|{ localhost ; 192.168.4.0/24 ; 192.168.5.0/24 ; }|15|0" "$(f $C 'options>forwarders')|$(f $C 'options>allow-recursion')|$(f $C 'options>rate-limit>responses-per-second')|$(f $C 'zone office.example.org>type' | grep -c .)"
eq "a key stays next to the other server" "{ 192.168.4.2 ; key k2 ; }" "$(f $C 'zone corp.test>allow-transfer')"
eq "a harmless version text stays" 1 "$(f $C 'options>version' | grep -c business)"
apps_conf 'BIND_RECURSION_ALLOW=(any)'; sed -i 's/allow-recursion {[^}]*}/allow-recursion { any; }/' $C; app_run --apply; eq "README: a resolver for everyone" "{ any ; }" "$(f $C 'options>allow-recursion')"
apps_conf 'BIND_RECURSION="no"'; app_run --apply; eq "README: its own zones only" "no 192.168.4.80" "$(f $C 'options>recursion') $(ask www.corp.test A)"

# included files as BIND finds them (from "directory" on, also inside options { }), short forms, a port in front of a list, a name in capitals
fresh; printf 'allow-recursion { 0/0; };\nversion "9.18.1";\n' >$E/working/opt.inc; printf 'zone "Office.Example.org." { type primary; file "%s/primary/outside"; };\nzone "corp.test" { type primary; file "%s/primary/corp.test"; allow-transfer port 53 { any; }; };\nzone "lab" { type stub; primaries { 192.168.4.2; }; };\n' $E $E >$E/working/zones.inc
printf 'options {\n\tdirectory "%s/working"; pid-file "/var/run/named/pid"; listen-on { 127.0.0.1; }; listen-on-v6 { none; };\n\tinclude "opt.inc"; forwarders port 5353 { 203.0.113.53; };\n};\ninclude "zones.inc";\nstatistics-channels { inet * port 8053; };\n' $E >$C; real
apps_conf 'BIND_ZONES_KEEP=(office.example.org corp.test)' 'BIND_FORWARDERS=(192.168.4.1)'; app_cycle $C $E/working/opt.inc $E/working/zones.inc
eq "inside options: look-ups and version" "{ localhost ; localnets ; 10.0.0.0/8 ; 172.16.0.0/12 ; 192.168.0.0/16 ; fc00::/7 ; fe80::/10 ; }|none|0" "$(f $E/working/opt.inc allow-recursion)|$(f $E/working/opt.inc version)|$(f $C 'options>version' | grep -c .)"
eq "a list with a port, the README's zone in capitals" "port 53 { 192.168.4.2 ; } 1 { 192.168.4.1 ; }" "$(f $E/working/zones.inc 'zone corp.test>allow-transfer') $(f $E/working/zones.inc 'zone Office.Example.org.>type' | grep -c .) $(f $C 'options>forwarders')"
eq "a status page without a list of who may see it" "127.0.0.1 port 8053" "$(f $C 'statistics-channels>inet')"
eq "it answers" 192.168.4.80 "$(ask www.corp.test A)"
fresh; printf 'options { directory "%s/working"; pid-file "/var/run/named/pid"; listen-on { 127.0.0.1; }; dnssec-validation no; };\nzone "lab" { type stub; primaries { 192.168.4.2; }; };\n' $E >$C; svc named; apps_conf 'BIND_FORWARDERS=(192.168.4.1)'; app_run --apply; eq "zones of a server inside: DNSSEC only named; forwarders where there were none" "{ 192.168.4.1 ; } no 1" "$(f $C 'options>forwarders') $(f $C 'options>dnssec-validation') $(has 'DNSSEC is not checked')"
# the settings folder as working folder: only what named writes becomes its own
fresh; printf 'options { directory "%s"; pid-file "/var/run/named/pid"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; };\nzone "corp.test" { type primary; file "primary/corp.test"; };\n' $E >$C; printf 'named_uid="root"\n' >>/etc/rc.conf; : >$E/managed-keys.bind; chown -R root $E; chmod 777 $E; real; app_cycle $C /etc/rc.conf
eq "settings and zones stay root's" "root root bind bind 775 root:bind" "$(for x in $C $E/primary/corp.test $E/managed-keys.bind; do /usr/bin/stat -c %U $x; done | paste -sd' ') $(ps -o user= -p "$(cat "$SD/pid/named")") $(mode $E)"
# a file that was broken before the run: named still runs with what it read earlier, and goes on
fresh; printf 'options { directory "%s/working"; pid-file "/var/run/named/pid"; listen-on { 127.0.0.1; }; listen-on-v6 { none; }; };\nzone "corp.test" { type primary; file "%s/primary/corp.test"; };\n' $E $E >$C; printf 'named_uid="root"\n' >>/etc/rc.conf; chown root $E/working; real; printf 'zone "half" {\n' >>$C; cp $C "$HW/w"
app_run --apply; eq "broken before: nothing changed, still answering" " 192.168.4.80 root 1" "$(diff "$HW/w" $C) $(ask www.corp.test A) $(/usr/bin/stat -c %U $E/working) $(has 'already fails with the settings as they are')"

# the port's sample: it listens here only and serves no zone of its own, so only the version (and, before 9.20, zone copies) comes in
fresh; cat >$C <<X
// Refer to the named.conf(5) and named(8) man pages
options {
	// All file and path names are relative to the chroot directory,
	directory	"$E/working";
	pid-file	"/var/run/named/pid";
	dump-file	"/var/dump/named_dump.db";
	listen-on	{ 127.0.0.1; };
/*
	forwarders {
		127.0.0.1;
	};
*/
	// query-source address * port NNNNN;
};
zone "." { type hint; file "$E/named.root"; };
/*
zone "arpa" {
	type secondary;
	primaries { 192.0.32.132; };
};
*/
zone "localhost"	{ type primary; file "$E/primary/localhost-forward.db"; };
zone "2.0.192.in-addr.arpa" { type primary; file "$E/primary/empty.db"; };
X
printf '. 3600000 NS A.ROOT-SERVERS.NET.\nA.ROOT-SERVERS.NET. 3600000 A 198.41.0.4\n' >$E/named.root
printf '$TTL 3h\n@ SOA localhost. nobody.localhost. 42 1d 12h 1w 3h\n\tNS\tlocalhost.\n\tA\t127.0.0.1\n' | tee $E/primary/localhost-forward.db >$E/primary/empty.db
cp $C "$HW/s"; real; app_cycle $C; eq "the sample: version and zone copies" "2 0 none { none ; }" "$(diff "$HW/s" $C | grep -c '^> 	') $(diff "$HW/s" $C | grep -c '^<') $(f $C 'options>version') $(f $C 'options>allow-transfer')"
eq "it answers" 127.0.0.1 "$(ask localhost A)"
apps_env linux bsd-dns; app_run --audit; eq "Linux: BIND is module 110's" 0 "$(has 'BIND')"
apps_end
