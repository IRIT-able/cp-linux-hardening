#!/usr/bin/env bash
# 50-services.sh: nsd through nsd_conf_stream - username nsd, hide-version, hide-identity, refuse-any, no provide-xfr
# or allow-notify for every address without a key, key file 640 - with ip-address, the zone and a keyed transfer
# kept, nsd-checkconf accepting the result, and the old files put back when it does not.
# Runs as root in a container with nsd installed (systemctl is a stub).
if (( EUID != 0 )); then echo "nsd: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v nsd-checkconf >/dev/null || { echo "nsd: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cp -a /etc/nsd /root/qa-nsd; mkdir -p /etc/nsd/nsd.conf.d /etc/nsd/zones
grep -q 'include: "/etc/nsd/nsd.conf.d/\*.conf"' /etc/nsd/nsd.conf || echo 'include: "/etc/nsd/nsd.conf.d/*.conf"' >>/etc/nsd/nsd.conf
printf 'server:\n\tip-address: 0.0.0.0\n\tusername: root\n\thide-version: no\n\tzonesdir: "/etc/nsd/zones"\n' >/etc/nsd/nsd.conf.d/00-qa.conf
printf 'key:\n\tname: "qa-sec"\n\talgorithm: hmac-sha256\n\tsecret: "cWEtc2VjcmV0LWtleS0xMjM0NTY3ODkw"\n' >/etc/nsd/nsd.conf.d/qa-key.conf; chmod 644 /etc/nsd/nsd.conf.d/qa-key.conf
printf 'zone:\n\tname: quill.lan\n\tzonefile: quill.lan.zone\n\tprovide-xfr: 0.0.0.0/0 NOKEY\n\tallow-notify: ::0/0 NOKEY\n\tprovide-xfr: 10.47.0.3 qa-sec\n\trequest-xfr: 10.47.0.3 qa-sec\n' >/etc/nsd/nsd.conf.d/zones.conf
printf '$ORIGIN quill.lan.\n$TTL 3600\n@ IN SOA ns1 hostmaster 1 3600 900 604800 3600\n@ IN NS ns1\nns1 IN A 10.47.0.2\n' >/etc/nsd/zones/quill.lan.zone
eq "nsd-checkconf accepts the planted set-up" 0 "$(nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; echo $?)"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(nsd)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
g() { nsd-checkconf -o "$1" /etc/nsd/nsd.conf 2>/dev/null; }
eq "username nsd" nsd "$(g username)"
eq "hide-version yes" yes "$(g hide-version)"
eq "hide-identity added: yes" yes "$(g hide-identity)"
eq "refuse-any added: yes" yes "$(g refuse-any)"
eq "ip-address kept" 1 "$(grep -c 'ip-address: 0.0.0.0' /etc/nsd/nsd.conf.d/00-qa.conf)"
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
eq "provide-xfr to everyone commented" 0 "$(act /etc/nsd/nsd.conf.d/zones.conf | grep -c 'provide-xfr: 0.0.0.0/0')"
eq "allow-notify from everyone commented" 0 "$(act /etc/nsd/nsd.conf.d/zones.conf | grep -c 'allow-notify: ::0/0')"
eq "keyed transfer kept" 1 "$(act /etc/nsd/nsd.conf.d/zones.conf | grep -c 'provide-xfr: 10.47.0.3 qa-sec')"
eq "key file 640" 640 "$(stat -c %a /etc/nsd/nsd.conf.d/qa-key.conf)"
eq "nsd-checkconf accepts the result" 0 "$(nsd-checkconf /etc/nsd/nsd.conf >/dev/null 2>&1; echo $?)"
eq "the secret is not printed" 0 "$(grep -c cWEtc2VjcmV0 "$W/out")"
eq "a second run: nothing left" 1 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'nsd: own account, version and identity hidden')"
printf '\thide-version: no\n\tbogus-option-qa: 1\n' >>/etc/nsd/nsd.conf.d/00-qa.conf; cp -a /etc/nsd/nsd.conf.d/00-qa.conf $W/before
(cd "$W" && CP_TS=qa2 yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when nsd-checkconf refuses" 1 "$(cmp -s /etc/nsd/nsd.conf.d/00-qa.conf $W/before && echo 1)"
rm -rf /etc/nsd; cp -a /root/qa-nsd /etc/nsd
echo "nsd: $pass passed, $fail failed"; (( fail == 0 ))
