#!/usr/bin/env bash
# 100-persistence.sh: a resolved.conf.d drop-in from no package with name servers of its own (DNS=, FallbackDNS=) or a
# routing domain (Domains=~.) has those lines commented out, systemd-resolved restarts and the run shows what resolvectl
# says; the other lines and a drop-in without servers stay. RESOLVED_DNS_KEEP (the README's servers) keeps the file, and
# when systemd-resolved does not come back the file is put back. Runs as root in a container (stand-in systemctl).
if (( EUID != 0 )); then echo "resolved-dns: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); D=/etc/systemd/resolved.conf.d; U=/etc/systemd/system/systemd-resolved.service
trap 'rm -rf "$W" "$D"/office-*.conf; [[ -f $W.unit ]] || rm -f "$U"' EXIT
[[ -f $U ]] && touch "$W.unit"
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$D" /etc/systemd/system
ln -s "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"
printf '#!/bin/sh\necho "Global: from the network"\n' >"$W/stub/resolvectl"; chmod 755 "$W/stub/resolvectl"
export QA_SYS="$W/sys" PATH="$W/stub:$PATH"
[[ -f $U ]] || printf '[Service]\nExecStart=/bin/true\n' >"$U"
systemctl enable systemd-resolved >/dev/null; systemctl start systemd-resolved
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$1 CP_ASSUME_YES=1 bash ./100-persistence.sh "${2:---apply}" </dev/null >"$W/out" 2>&1); }
plant() {
  printf '[Resolve]\nDNS=203.0.113.53#dns.office.example 198.51.100.7:53\nDomains=~.\nCache=yes\n' >"$D/office-dns.conf"
  printf '[Resolve]\nFallbackDNS = 192.0.2.99\n' >"$D/office-fallback.conf"
  printf '[Resolve]\nDNSStubListener=yes\nDNS=\nDomains=office.example\n' >"$D/office-plain.conf"
}
act() { grep -Ev '^[[:space:]]*(#|$)' "$1" | paste -sd' ' -; }
mkdir -p "$W/state"; plant; conf; plain=$(cat "$D/office-plain.conf")
s=$(cat "$D"/office-*.conf); run a1 --audit
eq "audit names the drop-in and its servers" 1 "$(grep -c 'REPORT.*office-dns.conf (from no package) makes systemd-resolved ask its own name servers: DNS=203.0.113.53#dns.office.example 198.51.100.7:53 .*routing domain' "$W/out")"
eq "audit changes nothing" "$s" "$(cat "$D"/office-*.conf)"
: >"$QA_SYS/calls"; run p1
eq "servers and routing domain commented out, the rest stays" "[Resolve] Cache=yes" "$(act "$D/office-dns.conf")"
eq "FallbackDNS too" "[Resolve]" "$(act "$D/office-fallback.conf")"
eq "the lines say why" 3 "$(grep -hc "^# disabled by cp scripts (the network's name servers): " "$D"/office-dns.conf "$D"/office-fallback.conf | awk "{ n += \$1 } END { print n }")"
eq "a drop-in without servers of its own (an empty DNS= reset, a search domain) stays" "$plain" "$(cat "$D/office-plain.conf")"
eq "systemd-resolved restarted" 1 "$(grep -cx 'restart systemd-resolved' "$QA_SYS/calls")"
eq "the run shows what resolvectl says now" 1 "$(grep -c 'systemd-resolved asks now: Global: from the network' "$W/out")"
eq "a copy is kept" 2 "$(ls "$W"/state/cp-backup/*/etc/systemd/resolved.conf.d/office-{dns,fallback}.conf 2>/dev/null | wc -l)"
run p2
eq "second run: nothing to do" "0 1" "$(grep -c 'CHANGED.*resolved' "$W/out") $(grep -c 'OK.*no resolved.conf.d file from no package sets name servers' "$W/out")"
# The README names those servers: the files stay as they are.
plant; conf 'RESOLVED_DNS_KEEP=("203.0.113.53" "198.51.100.7" "192.0.2.99")'; s=$(cat "$D"/office-*.conf); run k1
eq "RESOLVED_DNS_KEEP: the README's servers and their routing domain stay" "$s 0" "$(cat "$D"/office-*.conf) $(grep -c 'CHANGED.*resolved' "$W/out")"
eq "... and the run says so" 1 "$(grep -c "office-dns.conf gives the README's name servers (RESOLVED_DNS_KEEP) - it stays" "$W/out")"
conf 'RESOLVED_DNS_KEEP=("203.0.113.53")'; run k2
eq "a server the README does not name goes, the README's stays on its own line, and so does the routing domain" "[Resolve] DNS=203.0.113.53#dns.office.example Domains=~. Cache=yes" "$(act "$D/office-dns.conf")"
eq "... and a file with no server the README names loses its line" "[Resolve]" "$(act "$D/office-fallback.conf")"
# systemd-resolved does not come back: the files are put back.
plant; conf; printf '#!/bin/sh\nexit 1\n' >"$QA_SYS/start-systemd-resolved"; chmod 755 "$QA_SYS/start-systemd-resolved"
s=$(cat "$D"/office-*.conf); run f1; rm -f "$QA_SYS/start-systemd-resolved"
eq "systemd-resolved does not start: the drop-ins are as they were" "$s 1" "$(cat "$D"/office-*.conf) $(grep -c 'did not come back - the drop-ins are as they were' "$W/state"/cp-log-* 2>/dev/null | awk -F: '{ n += $NF } END { print n + 0 }')"
(( fail )) && grep -A8 'systemd-resolved name servers' "$W/out"
echo "resolved-dns: $pass passed, $fail failed"; (( fail == 0 ))
