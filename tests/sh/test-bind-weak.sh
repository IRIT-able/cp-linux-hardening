#!/usr/bin/env bash
# 110-apps-desktop.sh, BIND with the real named-checkconf: settings that open the server or blind it are fixed in the files named
# reads (acls that add up to every address, rndc for everyone, recursion for outside clients in a view, rate-limit log-only,
# validate-except ".", security logs to null, weak dnssec-policy keys and NSEC3, a hidden include with a forward zone), what the
# README or the other side decides is reported (hmac-md5, a transfer by address beside a key, zonesub ANY, RPZ answers with an
# address, wpad/isatap outside). A stock config stays as it is. Runs as root in a container; systemctl is a stand-in.
if (( EUID != 0 )); then echo "bind-weak: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
PATH=$PATH:/usr/sbin:/sbin
if ! command -v named-checkconf >/dev/null; then
  { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bind9 bind9-utils; } >/dev/null 2>&1 </dev/null
  command -v named-checkconf >/dev/null || { echo "SKIP bind-weak: bind9 could not be installed"; exit 0; }
fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(named)\nBIND_ZONES_KEEP=(hall.test rpz.test)\n%s\n' "${2:-}"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
has() { grep -cF -- "$1" "$W/out"; }
B=/etc/bind; cp -a $B "$W/stock-bind"
s=$(cat $B/named.conf*); run s1; eq "stock settings: only the zone transfers closed (as before)" "$s" "$(cat $B/named.conf* | sed 's/^options { allow-transfer { none; };$/options {/')"

cat >$B/named.conf.options <<'C'
acl "trusted" { 0.0.0.0/1; 128.0.0.0/1; ::/1; 8000::/1; };
acl "office" { 192.168.40.0/24; };
key "xfer-key" { algorithm hmac-md5; secret "c2VjcmV0c2VjcmV0"; };
controls { inet * port 953 allow { any; } keys { "xfer-key"; }; };
options {
	directory "/var/cache/bind";
	allow-recursion { trusted; };
	allow-query { any; };
	rate-limit { responses-per-second 10; log-only yes; };
	validate-except { "."; };
};
logging { category security { null; }; category lame-servers { null; }; };
dnssec-policy "qa" { keys { ksk lifetime unlimited algorithm rsasha256 1024; zsk lifetime P30D algorithm rsasha256 1024; }; nsec3param iterations 10 optout no salt-length 8; };
C
mkdir -p /var/cache/bind/.cache
printf 'zone "corp.example" { type forward; forwarders { 203.0.113.9; }; };\n' >/var/cache/bind/.cache/fwd.conf
cat >$B/named.conf.local <<'C'
include "/var/cache/bind/.cache/fwd.conf";
zone "hall.test" { type master; file "/etc/bind/db.hall"; allow-transfer { key xfer-key; 198.51.100.7; }; update-policy { grant xfer-key zonesub ANY; }; };
zone "rpz.test" { type master; file "/etc/bind/db.rpz"; allow-transfer { none; }; };
C
sed -i 's/^\toptions {/&/' $B/named.conf.options; sed -i 's|^\tallow-query { any; };|&\n\tresponse-policy { zone "rpz.test"; };|' $B/named.conf.options
printf '$TTL 60\n@ IN SOA ns1 host 1 60 60 60 60\n@ NS ns1\nns1 A 127.0.0.1\nwpad A 203.0.113.80\nisatap CNAME relay.example.net.\nwww A 192.168.40.5\n' >$B/db.hall
printf '$TTL 60\n@ IN SOA ns1 host 1 60 60 60 60\n@ NS ns1\nns1 A 127.0.0.1\nbank.example A 203.0.113.66\nads.example CNAME .\n' >$B/db.rpz
eq "planted settings are valid" 0 "$(named-checkconf $B/named.conf >/dev/null 2>&1; echo $?)"
n=$(cat $B/named.conf* | wc -l); run w1
O=$B/named.conf.options L=$B/named.conf.local
eq "acl: wide entries gone" 'acl "trusted" { localhost; localnets; };' "$(grep '^acl "trusted"' $O | tr -s ' ')"
eq "acl that names a network stays" 1 "$(grep -c '^acl "office" { 192.168.40.0/24; };' $O)"
eq "rndc from this machine only" 'controls { inet 127.0.0.1 port 953 allow { localhost; } keys { "xfer-key"; }; };' "$(grep '^controls' $O | tr -s ' ')"
eq "rate-limit limits" 1 "$(grep -c 'log-only no;' $O)"
eq "validate-except . off" 1 "$(grep -c '^\s*// disabled by cp scripts.*validate-except' $O)"
eq "security log to syslog, others stay" "1 1" "$(grep -c 'category security { default_syslog; }' $O) $(grep -c 'category lame-servers { null; }' $O)"
eq "dnssec-policy: RSA 2048, NSEC3 without iterations and salt" "2 1" "$(grep -o 'rsasha256 2048' $O | wc -l) $(grep -c 'iterations 0 optout no salt-length 0' $O)"
eq "hidden include with a forward zone commented out" 1 "$(grep -c '^// disabled by cp scripts.*include "/var/cache/bind/.cache/fwd.conf"' $L)"
eq "no line moved" "$n" "$(cat $B/named.conf* | wc -l)"
eq "named accepts it" 0 "$(named-checkconf $B/named.conf >/dev/null 2>&1; echo $?)"
eq "hmac-md5 reported" 1 "$(has 'key xfer-key uses hmac-md5')"
eq "transfer by address beside a key reported" 1 "$(has 'lets 198.51.100.7 copy the zone without it')"
eq "zonesub ANY reported" 1 "$(has 'grant xfer-key zonesub ANY')"
eq "RPZ answer with an address reported, CNAME . not" "1 0" "$(has 'answers bank.example with the address 203.0.113.66') $(has 'ads.example')"
eq "wpad and isatap outside reported" "1 1" "$(has 'wpad.hall.test points to 203.0.113.80') $(has 'isatap.hall.test points to relay.example.net.')"
s=$(cat $B/named.conf*); run w2; eq "second run changes nothing" "$s" "$(cat $B/named.conf*)"
run w3 'BIND_REMOTE_CONTROL="yes"'; eq "nothing left to change" "$s" "$(cat $B/named.conf*)"
sed -i 's/^controls.*/controls { inet * port 953 allow { any; } keys { "xfer-key"; }; };/' $O; run w4 'BIND_REMOTE_CONTROL="yes"'
eq "BIND_REMOTE_CONTROL=yes keeps rndc open" 1 "$(grep -c '^controls { inet \* port 953 allow { any; }' $O)"

# a view for outside clients that looks names up for them
rm -rf $B; cp -a "$W/stock-bind" $B
cat >$B/named.conf <<'C'
acl "office" { 192.168.40.0/24; };
options { directory "/var/cache/bind"; recursion yes; };
view "inside" { match-clients { office; localhost; }; zone "hall.test" { type master; file "/etc/bind/db.hall"; }; };
view "outside" {
	match-clients { !office; any; };
	recursion yes;
	allow-recursion { any; };
	zone "hall.test" { type master; file "/etc/bind/db.hall2"; };
};
C
printf '$TTL 60\n@ IN SOA ns1 host 1 60 60 60 60\n@ NS ns1\nns1 A 127.0.0.1\n' >$B/db.hall; cp $B/db.hall $B/db.hall2
run v1
eq "outside view: no look-ups for strangers" "1 0" "$(grep -c '^\srecursion no;' $B/named.conf) $(sed -n '/view "inside"/p' $B/named.conf | grep -c 'recursion no')"
eq "named accepts it" 0 "$(named-checkconf $B/named.conf >/dev/null 2>&1; echo $?)"
rm -rf $B /var/cache/bind/.cache; cp -a "$W/stock-bind" $B
(( fail )) && grep -E 'ERROR|command not found|Traceback' "$W/out"
echo "bind-weak: $pass passed, $fail failed"; (( fail == 0 ))
