#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh, the squid section, on a stand-in FreeBSD (freebsd/tests/standin.bash) with the real squid,
# whose own "squid -k parse" checks every result: "allow all" and a helper from no package go, the version, the client's
# address and a host name that names the program are hidden, logs leave /tmp, bodies get a limit, an outside name server and
# an unused ICP port go, an early "allow CONNECT" is commented out, the files get safe modes; a refused edit is put back.
if (( EUID != 0 )); then echo "freebsd-squid: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-squid: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "proxy:*:13:13::0:0:squid in the test image:/nonexistent:/usr/sbin/nologin" "squid:*:100:100::0:0:Squid:/nonexistent:/usr/sbin/nologin"
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd squid)'
SQ=/usr/local/etc/squid/squid.conf; mkdir -p /usr/local/etc/squid /var/squid/cache /usr/local/libexec/qa
printf '#!/bin/sh\n' >/usr/local/etc/rc.d/squid; chmod 755 /usr/local/etc/rc.d/squid
printf '#!/bin/sh\nwhile read -r l; do echo OK; done\n' >/usr/local/libexec/qa/rewrite; chmod 755 /usr/local/libexec/qa/rewrite
real=""; command -v squid >/dev/null && real=yes
[[ -n $real ]] || bsd_sh squid '! grep -q "^icp_port bad" /usr/local/etc/squid/squid.conf'
plant() { cat >$SQ <<'C'
acl localnet src 10.60.0.0/16
acl SSL_ports port 443
acl Safe_ports port 80
acl Safe_ports port 443
acl CONNECT method CONNECT
http_access allow CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost
http_access allow all
http_access deny all
http_port 3128
url_rewrite_program /usr/local/libexec/qa/rewrite
httpd_suppress_version_string off
forwarded_for on
visible_hostname squid-6.10-freebsd-proxy
access_log daemon:/tmp/sq-a.log squid
cache_log /var/tmp/squid-cache.log
request_body_max_size 0 KB
dns_nameservers 192.0.2.8
icp_port 3130
cache_dir ufs /var/squid/cache 100 16 256
C
  chmod 664 $SQ; chmod 777 /var/squid/cache; touch "$W/svc/squid"; }
plant; bsd_run 110-apps-desktop apply
c=$(grep -v '^#' $SQ)
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "allow all becomes allow localnet" "1 0" "$(grep -c '^http_access allow localnet' <<<"$c") $(grep -cx 'http_access allow all' <<<"$c")"
eq "helper from no package commented out" 0 "$(grep -c '^url_rewrite_program' <<<"$c")"
eq "version hidden" "httpd_suppress_version_string on" "$(grep '^httpd_suppress_version_string' <<<"$c")"
eq "client address not passed on" "forwarded_for delete" "$(grep '^forwarded_for' <<<"$c")"
eq "host name no longer names the program" 0 "$(grep '^visible_hostname' <<<"$c" | grep -ciE 'squid|[0-9]+\.[0-9]+|freebsd')"
eq "both logs under /var/log/squid" "2" "$(grep -cE '^(access_log daemon:/var/log/squid/sq-a.log squid|cache_log /var/log/squid/squid-cache.log)$' <<<"$c")"
eq "request bodies limited" "request_body_max_size 8 MB" "$(grep '^request_body_max_size' <<<"$c")"
eq "outside name server gone" 0 "$(grep -c '^dns_nameservers' <<<"$c")"
eq "ICP port closed" "icp_port 0" "$(grep '^icp_port' <<<"$c")"
eq "allow CONNECT before the port check gone" 0 "$(grep -c '^http_access allow CONNECT' <<<"$c")"
eq "the port checks stay" 2 "$(grep -cE '^http_access deny (!Safe_ports|CONNECT !SSL_ports)$' <<<"$c")"
eq "squid.conf not writable by others" 0 "$(( 8#$(/usr/bin/stat -c %a $SQ) & 8#022 ))"
eq "cache not open to others" 0 "$(( 8#$(/usr/bin/stat -c %a /var/squid/cache) & 8#027 ))"
eq "reloaded, still running" "yes yes" "$(grep -q 'service squid reload' "$W/calls" && echo yes) $([[ -e $W/svc/squid ]] && echo yes)"
[[ -n $real ]] && { squid -k parse -f $SQ >/dev/null 2>&1; eq "the real squid takes the result" 0 $?; }
s=$(cat $SQ); bsd_run 110-apps-desktop apply; eq "a second run changes nothing" "$s" "$(cat $SQ)"
# squid refuses the edit: everything is put back
plant; sed -i 's/^icp_port 3130/icp_port bad/' $SQ; s=$(cat $SQ)
if [[ -n $real ]]; then eq "a file squid refuses is not edited" "$s" "$(bsd_run 110-apps-desktop apply; cat $SQ)"
else bsd_run 110-apps-desktop apply; eq "a refused edit is put back" "$s" "$(cat $SQ)"; fi
eq "and said why" 1 "$(grep -cE 'squid refuses its settings|squid -k parse refused' "$W/out" | sed 's/^[1-9][0-9]*$/1/')"
# the README names the resolver squid must use, and one tunnel that names where it goes: both stay
plant; sed -i 's/^dns_nameservers 192.0.2.8$/dns_nameservers 192.0.2.8 192.0.2.53/' $SQ
sed -i '/^http_access deny CONNECT !SSL_ports/i acl vpn_port port 1194\nhttp_access allow CONNECT localnet vpn_port' $SQ
bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd squid)' 'SQUID_DNS_KEEP=(192.0.2.53)'
bsd_run 110-apps-desktop apply; c=$(grep -v '^#' $SQ)
eq "SQUID_DNS_KEEP: the README's resolver stays, the other goes" "dns_nameservers 192.0.2.53" "$(grep -o '^dns_nameservers [0-9. ]*[0-9]' <<<"$c")"
eq "the report names the option" 1 "$(grep -c 'stays (SQUID_DNS_KEEP)' "$W/out")"
eq "a tunnel that names where it goes stays, and is reported" "1 1" "$(grep -cx 'http_access allow CONNECT localnet vpn_port' <<<"$c") $(grep -c 'may be one the README asks for' "$W/out")"
eq "the who-only tunnel still goes" 0 "$(grep -cx 'http_access allow CONNECT' <<<"$c")"
[[ -n $real ]] && { squid -k parse -f $SQ >/dev/null 2>&1; eq "the real squid takes that result" 0 $?; }
# not required and not enabled: the settings are not edited
plant; bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd)'; s=$(cat $SQ)
bsd_run 110-apps-desktop apply; eq "a squid nobody needs is left alone" "$s" "$(cat $SQ)"
rm -rf "$W" /usr/local/etc/squid /var/squid /usr/local/libexec/qa
echo "freebsd-squid: $pass passed, $fail failed"; (( fail == 0 ))
