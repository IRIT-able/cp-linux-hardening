#!/usr/bin/env bash
# 110-apps-desktop.sh: a Firefox policy file is merged, never deleted: the README's proxy, home page and certificates stay,
# what weakens Firefox goes and is named, and the second run finds nothing to do. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-firefox: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v python3 >/dev/null || { echo "apps-firefox: python3 not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n%s\n' "$3"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$2 bash ./110-apps-desktop.sh "$1" </dev/null >"$W/out" 2>&1); }
P=/etc/firefox/policies/policies.json; F=/usr/lib/firefox/distribution/policies.json
get() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["policies"]
for k in sys.argv[2].split("/"): d = d.get(k, "-") if isinstance(d, dict) else "-"
print(json.dumps(d))' $P "$1"; }
rm -rf /etc/firefox; mkdir -p /etc/firefox/policies /usr/lib/firefox/distribution
plant() { cat >$P <<'C'
{"policies": {"Proxy": {"Mode": "manual", "HTTPProxy": "proxy.hall.lan:3128"}, "Homepage": {"URL": "http://intranet.hall.lan/"},
 "Certificates": {"Install": ["hall-ca.pem"]}, "DisableAppUpdate": true, "SSLVersionMin": "tls1", "PopupBlocking": {"Allow": ["http://intranet.hall.lan"], "Default": false},
 "Preferences": {"browser.safebrowsing.malware.enabled": {"Value": false, "Status": "locked"}, "browser.tabs.warnOnClose": true}}}
C
}
plant; run --apply q1 'FIREFOX_PROXY_REQUIRED="yes"'
eq "required proxy kept" '"proxy.hall.lan:3128"' "$(get Proxy/HTTPProxy)"
eq "home page kept" '"http://intranet.hall.lan/"' "$(get Homepage/URL)"
eq "certificates kept" '["hall-ca.pem"]' "$(get Certificates/Install)"
eq "pop-ups blocked, the allowed site kept" 'true ["http://intranet.hall.lan"]' "$(get PopupBlocking/Default) $(get PopupBlocking/Allow)"
eq "weakening keys gone, Safe Browsing locked on in their place" '"-" "-" {"Value": true, "Status": "locked"}' "$(get DisableAppUpdate) $(get SSLVersionMin) $(get Preferences/browser.safebrowsing.malware.enabled)"
eq "harmless preference kept" true "$(get Preferences/browser.tabs.warnOnClose)"
eq "wanted policy there" true "$(get DisableTelemetry)"
eq "what was taken out is named at the end of the run" 3 "$(grep -cE 'DisableAppUpdate|SSLVersionMin|safebrowsing' "$W/st/cp-warn-q1.txt")"
s=$(cat $P); run --apply q2 'FIREFOX_PROXY_REQUIRED="yes"'
eq "second run changes nothing" "$s" "$(cat $P)"; eq "and says OK" "1 0" "$(grep -c 'OK\] /etc/firefox' "$W/out") $(grep -c 'CHANGED\].*irefox' "$W/out")"
run --audit q3 'FIREFOX_PROXY_REQUIRED="yes"'; eq "nor does an audit want to" 0 "$(grep -c 'WOULD CHANGE\].*irefox' "$W/out")"
plant; run --apply q4 ''; eq "a proxy the README does not ask for goes, with a line at the end of the run" '"-" 1' "$(get Proxy) $(grep -c 'FIREFOX_PROXY_REQUIRED' "$W/st/cp-warn-q4.txt")"
rm $P; printf '{"policies": {"Homepage": {"URL": "http://desk.hall.lan/"}}}\n' >$F; run --apply q5 ''
eq "settings in the distribution folder are carried over, for Firefox reads only the file in /etc" '"http://desk.hall.lan/" true' "$(get Homepage/URL) $(get DisableTelemetry)"
echo '{ not json' >$P; run --apply q6 ''; eq "a broken file is replaced" true "$(get DisableTelemetry)"
rm -rf /etc/firefox; rm -f $F
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-firefox: $pass passed, $fail failed"; (( fail == 0 ))
