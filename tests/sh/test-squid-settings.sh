#!/usr/bin/env bash
# 110-apps-desktop.sh, squid settings: the version, the client's address and a host name that names the program are hidden,
# logs leave /tmp, request bodies get a limit, an outside name server and an unused ICP port go, an "allow CONNECT" before the
# port check is commented out, and the settings and cache get safe modes. squid -k parse checks it when squid is installed.
# Offline part: the helpers. Root part (a container): a whole run, a second run, and a refused edit put back.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
( export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
  cat >"$T/a.conf" <<'C'
acl SSL_ports port 443
acl CONNECT method CONNECT
acl tunnel method CONNECT
http_access allow tunnel
http_access deny CONNECT !SSL_ports
http_access allow CONNECT localnet
access_log daemon:/tmp/sq-access.log squid
cache_log /var/log/squid/cache.log
forwarded_for on
visible_hostname squid-5.7-proxy
forwarded_for off # later wins
C
  echo "last=$(squid_last forwarded_for "$T/a.conf")"
  echo "host=$(squid_last visible_hostname "$T/a.conf")"
  echo "none=[$(squid_last icp_port "$T/a.conf")]"
  echo "tmp=$(squid_tmp_logs "$T/a.conf" | cut -f1 | paste -sd,)"
  echo "early=$(squid_early_connect "$T/a.conf" | cut -f1 | paste -sd,)"
  echo "log=$(squid_log_stream "$T/a.conf" 7 | sed -n 8p)"
  echo "set=$(squid_set_stream "$T/a.conf" forwarded_for delete | grep -c '^forwarded_for delete$')"
  cat >"$T/b.conf" <<'C'
acl SSL_ports port 443
acl CONNECT method CONNECT
acl office src 10.60.0.0/16
acl staff proxy_auth REQUIRED
acl vpn_port port 1194
acl vendor dstdomain .vendor.example
http_access allow CONNECT office
http_access allow CONNECT staff
http_access allow CONNECT office vpn_port
http_access allow CONNECT !vendor office
http_access deny CONNECT !SSL_ports
dns_nameservers 192.0.2.8 203.0.113.9
C
  echo "how=$(squid_early_connect "$T/b.conf" | cut -f1,2 | tr '\t' : | paste -sd,)"
  echo "plan0=$(squid_settings_plan "$T/b.conf" /dev/null | awk -F'\t' '$1 != "set" { print $1 ":" $3 }' | paste -sd,)"
  SQUID_DNS_KEEP=(203.0.113.9)
  echo "plan1=$(squid_settings_plan "$T/b.conf" /dev/null | awk -F'\t' '$1 ~ /^(repl|note)$/ && $3 == 12 { print $1 ":" $4 }' | paste -sd'|')"
  SQUID_DNS_KEEP=(192.0.2.8 203.0.113.9)
  echo "plan2=$(squid_settings_plan "$T/b.conf" /dev/null | awk -F'\t' '$3 == 12 { print $1 }' | paste -sd,)"
  SQUID_DNS_KEEP=(203.0.113.9); cp "$T/b.conf" "$T/c.conf"; squid_settings_plan "$T/c.conf" /dev/null >"$T/plan"
  squid_settings_write "$T/c.conf" "$T/plan" >/dev/null 2>&1
  echo "dns=$(grep -c '^dns_nameservers 203.0.113.9   # cp-linux-hardening (was: ' "$T/c.conf")"
  echo "lines=$(sed -n '7p;8p;12p' "$T/c.conf" | cut -c1-27 | sed 's/ *$//' | paste -sd'|')"
  echo "kept=$(grep -cE '^http_access allow CONNECT (office vpn_port|!vendor office)$' "$T/c.conf")"
  echo "gone=$(grep -cE '^# disabled by cp scripts: http_access allow CONNECT (office|staff)$' "$T/c.conf")"
) >"$T/o" 2>&1
eq "the last line wins, a comment after it ignored" "last=off" "$(grep '^last=' "$T/o")"
eq "a one-value directive" "host=squid-5.7-proxy" "$(grep '^host=' "$T/o")"
eq "a directive nobody sets" "none=[]" "$(grep '^none=' "$T/o")"
eq "only the log under /tmp" "tmp=7" "$(grep '^tmp=' "$T/o")"
eq "only the allow CONNECT before the port check" "early=4" "$(grep '^early=' "$T/o")"
eq "the log moves, module and format kept" "log=access_log daemon:/var/log/squid/sq-access.log squid" "$(grep '^log=' "$T/o")"
eq "every line of the key set" "set=2" "$(grep '^set=' "$T/o")"
eq "who-only CONNECT lines off, ones that name where kept" "how=7:off,8:off,9:keep,10:keep" "$(grep '^how=' "$T/o")"
eq "plan: who-only lines off, the others reported, outside DNS off" "plan0=off:7,off:8,note:9,note:10,off:12" "$(grep '^plan0=' "$T/o")"
eq "SQUID_DNS_KEEP: the kept server stays, the other goes, said which option" "plan1=note:dns_nameservers 203.0.113.9 stays (SQUID_DNS_KEEP)|repl:dns_nameservers 203.0.113.9" "$(grep '^plan1=' "$T/o")"
eq "SQUID_DNS_KEEP with both: the line is left" "plan2=note" "$(grep '^plan2=' "$T/o")"
eq "the line keeps only the kept server, old value noted on it" "dns=1" "$(grep '^dns=' "$T/o")"
eq "each edit stays on its own line (the line numbers hold)" "lines=# disabled by cp scripts: h|# disabled by cp scripts: h|dns_nameservers 203.0.113.9" "$(grep '^lines=' "$T/o")"
eq "CONNECT lines that name where stay" "kept=2" "$(grep '^kept=' "$T/o")"
eq "who-only CONNECT lines commented out" "gone=2" "$(grep '^gone=' "$T/o")"
# An edit whose awk dies, or prints nothing, leaves the settings as they were; a file without a last newline gets the new line on its own.
( export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
  mkdir -p "$T/dead"; printf '#!/bin/sh\nexit 2\n' >"$T/dead/awk"; chmod 755 "$T/dead/awk"
  for k in off log repl set; do
    printf 'http_port 3128\nforwarded_for on\naccess_log /tmp/a.log\n' >"$T/w.conf"; cp "$T/w.conf" "$T/w.was"; squid_files() { echo "$T/w.conf"; }
    case $k in off) printf 'off\t%s\t2\tx\n' "$T/w.conf" ;; log) printf 'log\t%s\t3\tx\n' "$T/w.conf" ;; repl) printf 'repl\t%s\t2\tforwarded_for delete\tx\n' "$T/w.conf" ;; set) printf 'set\tforwarded_for\tdelete\tx\n' ;; esac >"$T/w.plan"
    PATH=$T/dead:$PATH squid_settings_write "$T/w.conf" "$T/w.plan" >/dev/null 2>&1; echo "dead $k rc=$? $(cmp -s "$T/w.conf" "$T/w.was" && echo same)"
  done
  printf 'http_port 3128' >"$T/w.conf"; printf 'set\thttpd_suppress_version_string\ton\tx\n' >"$T/w.plan"; squid_settings_write "$T/w.conf" "$T/w.plan"; echo "nl $(head -1 "$T/w.conf")|$(sed -n 2p "$T/w.conf" | cut -c1-32)"
) >"$T/o2" 2>&1
eq "awk dies: every kind of edit fails and the file stays" "dead off rc=1 same|dead log rc=1 same|dead repl rc=1 same|dead set rc=1 same" "$(grep '^dead' "$T/o2" | paste -sd '|')"
eq "a new setting after a last line without a newline" "nl http_port 3128|httpd_suppress_version_string on" "$(grep '^nl ' "$T/o2")"
if (( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]]; then
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/squid /var/spool/squid /var/log/squid
  printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
  command -v squid >/dev/null || printf '#!/bin/sh\n! grep -q "^icp_port bad" /etc/squid/squid.conf\n' >"$W/stub/squid"
  chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
  run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(squid)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
          (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
  S=/etc/squid/squid.conf
  plant() { cat >$S <<'C'
acl localnet src 10.60.0.0/16
acl SSL_ports port 443
acl Safe_ports port 80
acl Safe_ports port 443
acl CONNECT method CONNECT
http_access allow CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost
http_access allow localnet
http_access deny all
http_port 3128
httpd_suppress_version_string off
forwarded_for on
visible_hostname squid-5.7-debian12-proxy
access_log daemon:/tmp/sq-a.log squid
request_body_max_size 0 KB
dns_nameservers 192.0.2.8 192.0.2.9
icp_port 3130
cache_dir ufs /var/spool/squid 100 16 256
C
    chmod 664 $S; chmod 777 /var/spool/squid; }
  plant; run s1
  c=$(grep -v '^#' $S)
  eq "version hidden" "httpd_suppress_version_string on" "$(grep '^httpd_suppress_version_string' <<<"$c")"
  eq "client address not passed on" "forwarded_for delete" "$(grep '^forwarded_for' <<<"$c")"
  eq "host name no longer names the program" 0 "$(grep '^visible_hostname' <<<"$c" | grep -ciE 'squid|[0-9]+\.[0-9]+|debian')"
  eq "access log under /var/log/squid" "access_log daemon:/var/log/squid/sq-a.log squid" "$(grep '^access_log' <<<"$c")"
  eq "request bodies limited" "request_body_max_size 8 MB" "$(grep '^request_body_max_size' <<<"$c")"
  eq "outside name servers gone" 0 "$(grep -c '^dns_nameservers' <<<"$c")"
  eq "ICP port closed" "icp_port 0" "$(grep '^icp_port' <<<"$c")"
  eq "allow CONNECT before the port check gone" 0 "$(grep -c '^http_access allow CONNECT' <<<"$c")"
  eq "the port check and the network stay" "2" "$(grep -cE '^http_access (deny CONNECT !SSL_ports|allow localnet)$' <<<"$c")"
  eq "http_port stays" "http_port 3128" "$(grep '^http_port' <<<"$c")"
  eq "squid.conf not writable by others" "0" "$(( 8#$(stat -c %a $S) & 8#022 ))"
  eq "cache not open to others" "0" "$(( 8#$(stat -c %a /var/spool/squid) & 8#027 ))"
  command -v squid >/dev/null && ! [[ -x $W/stub/squid ]] && { squid -k parse -f $S >/dev/null 2>&1; eq "the real squid takes the result" 0 $?; }
  s=$(cat $S); run s2; eq "a second run changes nothing" "$s" "$(cat $S)"
  # a cache_peer that uses ICP: the port stays; a name server that is the system's own: it stays
  plant; sed -i 's/^dns_nameservers.*/dns_nameservers 127.0.0.53/' $S; echo 'cache_peer parent.example parent 3128 3130' >>$S; run s3
  eq "ICP kept for a cache_peer" "icp_port 3130" "$(grep '^icp_port' $S)"
  eq "a local name server stays" "dns_nameservers 127.0.0.53" "$(grep '^dns_nameservers' $S)"
  rm -rf /etc/squid /var/spool/squid; rm -rf "$W"
fi
rm -rf "$T"
echo "squid-settings: $pass passed, $fail failed"; (( fail == 0 ))
