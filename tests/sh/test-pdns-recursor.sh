#!/usr/bin/env bash
# pdns_recursor_stream (lib/common.sh), used by 50-services.sh: allow-from not the whole internet, DNSSEC on, quiet,
# no version, web page off or local, no zone forwarded to an outside name server. Offline; with pdns-recursor
# installed, the Recursor must start with the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^pdns_recursor_stream() {/,/^}/p; /^recursor_yml() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '# qa' 'local-address=0.0.0.0' 'allow-from=0.0.0.0/0, ::/0' 'dnssec=off' 'quiet=no' 'version-string=QA Resolver 4.8.8' \
  'webserver=yes' 'webserver-address=0.0.0.0' 'webserver-allow-from=0.0.0.0/0' >"$T/recursor.conf"
printf '%s\n' 'forward-zones=qa-pay.test=198.51.100.53, corp.qa.test=10.9.0.2' 'forward-zones-recurse=.=192.168.1.1;10.0.0.1' >"$T/70-fwd.conf"
act() { pdns_recursor_stream "$1" | grep -Ev '^[[:space:]]*(#|$)'; }
eq "local-address kept" 1 "$(act "$T/recursor.conf" | grep -cx 'local-address=0.0.0.0')"
eq "allow-from not the whole internet" 0 "$(act "$T/recursor.conf" | grep '^allow-from' | grep -cE '0\.0\.0\.0/0|::/0')"
eq "allow-from from PDNS_ALLOW_FROM" "allow-from=127.0.0.0/8, 10.9.0.0/16" "$(PDNS_ALLOW_FROM='127.0.0.0/8, 10.9.0.0/16' act "$T/recursor.conf" | grep '^allow-from')"
printf 'allow-from=0.0.0.0/0, 203.0.113.0/24, 10.0.0.0/8, ::/0\n' >"$T/e0"
eq "every address goes, the line's other networks stay" "allow-from=127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 192.168.0.0/16, 172.16.0.0/12, ::1/128, fc00::/7, fe80::/10, 203.0.113.0/24" "$(act "$T/e0")"
eq "dnssec process" 1 "$(act "$T/recursor.conf" | grep -cx 'dnssec=process')"
eq "quiet yes" 1 "$(act "$T/recursor.conf" | grep -cx 'quiet=yes')"
eq "no version in version-string" 0 "$(act "$T/recursor.conf" | grep '^version-string' | grep -c '[0-9]')"
eq "web page off" 1 "$(act "$T/recursor.conf" | grep -cx 'webserver=no')"
eq "web page on this machine only" 1 "$(act "$T/recursor.conf" | grep -cx 'webserver-address=127.0.0.1')"
eq "web page allow-from local" 1 "$(act "$T/recursor.conf" | grep -cx 'webserver-allow-from=127.0.0.1, ::1')"
eq "outside forward dropped, local one kept" "forward-zones=corp.qa.test=10.9.0.2" "$(act "$T/70-fwd.conf" | grep '^forward-zones=')"
eq "forward to private addresses kept" 1 "$(act "$T/70-fwd.conf" | grep -cx 'forward-zones-recurse=.=192.168.1.1;10.0.0.1')"
PDNS_FORWARD_KEEP=(qa-pay.test); eq "PDNS_FORWARD_KEEP keeps a zone" 1 "$(act "$T/70-fwd.conf" | grep -c 'qa-pay.test=198.51.100.53')"; PDNS_FORWARD_KEEP=()
pdns_recursor_stream "$T/recursor.conf" >"$T/h"; eq "an already hardened file is unchanged" 1 "$(cmp -s <(pdns_recursor_stream "$T/h") "$T/h" && echo 1)"
printf 'allow-from=\n' >"$T/e1"; eq "an empty list answers everyone: replaced" 1 "$(act "$T/e1" | grep -c '^allow-from=127')"
printf 'allow-from=\nallow-from+=10.9.0.0/16\n' >"$T/e2"; eq "an empty list with entries added later stays" "" "$(diff "$T/e2" <(pdns_recursor_stream "$T/e2"))"
printf 'allow-from+=0.0.0.0/0, 10.9.0.0/16\nallow-from +=::/0\n' >"$T/e3"; eq "every address added with +=: only that goes" "allow-from+=10.9.0.0/16" "$(act "$T/e3")"
printf 'allow-from=\nallow-from+=0.0.0.0/0\n' >"$T/e4"; pdns_recursor_stream "$T/e4" >"$T/e5"; eq "an empty list and only every address added: the private networks, in one run" "1 0 " "$(grep -c '^allow-from=127' "$T/e5") $(grep -c '^allow-from+=' "$T/e5") $(diff "$T/e5" <(pdns_recursor_stream "$T/e5"))"
# The README's limits and DNSSEC: a higher or zero value comes down, a lower one stays, a missing one goes into the main file.
printf '%s\n' 'max-tcp-clients=2000' 'max-cache-ttl=0' 'max-negative-ttl=600' 'dnssec=process-no-validate' >"$T/lim"
export PDNS_MAX_TCP_CLIENTS=128 PDNS_MAX_CACHE_TTL=86400 PDNS_MAX_NEGATIVE_TTL=3600 PDNS_UDP_TRUNCATION=1232 PDNS_SPOOF_NEARMISS=20 PDNS_DNSSEC=validate
eq "README limits; a lower one stays; missing ones added in the main file" "dnssec=validate|max-cache-ttl=86400|max-negative-ttl=600|max-tcp-clients=128|spoof-nearmiss-max=20|udp-truncation-threshold=1232" "$(pdns_recursor_stream "$T/lim" main | grep -Ev '^[[:space:]]*(#|$)' | sort | paste -sd'|')"
eq "an include-dir file is only corrected, nothing added" "dnssec=validate|max-cache-ttl=86400|max-negative-ttl=600|max-tcp-clients=128" "$(pdns_recursor_stream "$T/lim" | grep -Ev '^[[:space:]]*(#|$)' | sort | paste -sd'|')"
pdns_recursor_stream "$T/lim" main >"$T/lim2"; eq "a second run changes nothing" 1 "$(cmp -s <(pdns_recursor_stream "$T/lim2" main) "$T/lim2" && echo 1)"
printf 'dnssec=log-fail
' >"$T/lf"; eq "log-fail is kept" "dnssec=log-fail" "$(pdns_recursor_stream "$T/lf" main | grep '^dnssec')"
unset PDNS_MAX_TCP_CLIENTS PDNS_MAX_CACHE_TTL PDNS_MAX_NEGATIVE_TTL PDNS_UDP_TRUNCATION PDNS_SPOOF_NEARMISS PDNS_DNSSEC
eq "no README values: nothing added" "" "$(diff "$T/lf" <(pdns_recursor_stream "$T/lf" main))"
printf 'allow-from=0.0.0.0/0\n' >"$T/all"; for a in '0.0.0.0/0, ::/0' '::/0'; do eq "a README that lets everyone ask ($a): no new copies" "" "$(diff "$T/all" <(PDNS_ALLOW_FROM=$a pdns_recursor_stream "$T/all" main))"; done
# version 5 writes its settings in YAML, in recursor.yml or in recursor.conf itself; version 4 reads only recursor.conf
mkdir -p "$T/y"; cp "$T/recursor.conf" "$T/y/"; v5() { [[ $1 != --version ]] || echo "PowerDNS Recursor 5.2.0"; }
pdns_recursor() { v5 "$@"; }; eq "key=value settings are no YAML" 1 "$(recursor_yml "$T/y" >/dev/null; echo $?)"
printf 'incoming:\n  allow_from: [0.0.0.0/0]\n' >"$T/y/recursor.yml"; eq "recursor.yml counts" "$T/y/recursor.yml" "$(recursor_yml "$T/y")"
pdns_recursor() { echo "PowerDNS Recursor 4.8.8"; }; eq "... not for version 4" 1 "$(recursor_yml "$T/y" >/dev/null; echo $?)"
mv "$T/y/recursor.yml" "$T/y/recursor.conf"; pdns_recursor() { v5 "$@"; }; eq "YAML in recursor.conf counts" "$T/y/recursor.conf" "$(recursor_yml "$T/y")"; unset -f pdns_recursor v5
if command -v pdns_recursor >/dev/null; then
  mkdir -p "$T/run" "$T/cfg/d"; cat "$T/recursor.conf" "$T/lim" | PDNS_MAX_TCP_CLIENTS=128 PDNS_MAX_CACHE_TTL=86400 PDNS_UDP_TRUNCATION=1232 PDNS_SPOOF_NEARMISS=20 PDNS_DNSSEC=validate pdns_recursor_stream /dev/stdin main | grep -v '^dnssec=process$' | sed 's/^local-address=.*/local-address=127.0.0.1/' >"$T/cfg/recursor.conf"
  printf 'local-port=5399\ninclude-dir=%s\n' "$T/cfg/d" >>"$T/cfg/recursor.conf"; pdns_recursor_stream "$T/70-fwd.conf" >"$T/cfg/d/70-fwd.conf"
  timeout 5 pdns_recursor --config-dir="$T/cfg" --socket-dir="$T/run" --daemon=no --setuid=root --setgid=root >"$T/log" 2>&1; rc=$?
  eq "the Recursor runs with the result (killed by timeout, not a config error)" 124 "$rc"; (( rc == 124 )) || tail -3 "$T/log"
fi
echo "pdns-recursor: $pass passed, $fail failed"; (( fail == 0 ))
