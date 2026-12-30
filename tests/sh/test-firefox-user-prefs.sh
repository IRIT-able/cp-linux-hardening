#!/usr/bin/env bash
# 110-apps-desktop.sh: safety prefs one user's profile turned off (add-on signatures and install prompts, Safe Browsing,
# the pop-up blocker, OCSP) are locked on for everyone in the Firefox policy, and those lines leave the user's user.js
# and prefs.js (a copy kept); other prefs stay. FIREFOX_SITE_ADDONS="yes" leaves xpinstall.whitelist.required to the
# user. Runs as root in a container.
if (( EUID != 0 )); then echo "firefox-user-prefs: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /usr/lib/firefox
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/config.conf"; chmod 600 "$W/config.conf"; }
run() { (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
id office3 >/dev/null 2>&1 || useradd -m office3
D=/home/office3/.mozilla/firefox/x1.default-release; mkdir -p $D; rm -rf /etc/firefox
printf '%s\n' 'user_pref("xpinstall.signatures.required", false);' 'user_pref("browser.safebrowsing.malware.enabled", false);' \
  'user_pref("xpinstall.whitelist.required", false);' 'user_pref("browser.startup.homepage", "https://intranet.example");' >$D/user.js
printf '%s\n' '// Mozilla User Preferences' 'user_pref("browser.safebrowsing.phishing.enabled", false);' 'user_pref("browser.safebrowsing.downloads.enabled", false);' \
  'user_pref("dom.disable_open_during_load", false);' 'user_pref("security.OCSP.enabled", 0);' 'user_pref("browser.tabs.warnOnClose", false);' >$D/prefs.js
chown -R office3: /home/office3/.mozilla
pol() { python3 -I -c 'import json,sys; p=json.load(open("/etc/firefox/policies/policies.json"))["policies"].get("Preferences", {})
print(" ".join("%s=%s/%s" % (k, json.dumps(v.get("Value")), v.get("Status")) for k, v in sorted(p.items())))' 2>&1; }
conf; run f1
eq "the policy locks the seven safety prefs on" 7 "$(pol | tr ' ' '\n' | grep -cE '^(xpinstall\.(signatures|whitelist)\.required|browser\.safebrowsing\.(malware|phishing|downloads)\.enabled|dom\.disable_open_during_load)=true/locked$|^security\.OCSP\.enabled=1/locked$')"
eq "user.js: the unsafe lines are gone, the home page stays" 'user_pref("browser.startup.homepage", "https://intranet.example");' "$(cat $D/user.js)"
eq "prefs.js: the unsafe lines are gone, the rest stays" "$(printf '%s\n' '// Mozilla User Preferences' 'user_pref("browser.tabs.warnOnClose", false);')" "$(cat $D/prefs.js)"
eq "the files keep their owner" "office3 office3" "$(stat -c %U $D/user.js) $(stat -c %U $D/prefs.js)"
eq "a copy of each is kept" 2 "$(ls "$W"/st/cp-backup/f1$D/{user,prefs}.js 2>/dev/null | wc -l)"
s=$(cat $D/*.js /etc/firefox/policies/policies.json); run f2
eq "a second run changes nothing" "$s 0" "$(cat $D/*.js /etc/firefox/policies/policies.json) $(grep -cE 'CHANGED\].*(Firefox|firefox)' "$W/out")"
# The README lets sites offer add-ons: the user's own choice about install prompts stays.
printf '%s\n' 'user_pref("xpinstall.whitelist.required", false);' 'user_pref("xpinstall.signatures.required", false);' >$D/user.js
conf 'FIREFOX_SITE_ADDONS="yes"'; run f3
eq "FIREFOX_SITE_ADDONS=yes: that line stays, the signature line goes" 'user_pref("xpinstall.whitelist.required", false);' "$(cat $D/user.js)"
eq "FIREFOX_SITE_ADDONS=yes: signatures stay locked" 1 "$(pol | grep -c 'xpinstall.signatures.required=true/locked')"
(( fail )) && grep -E 'ERROR|command not found|Firefox' "$W/out"
rm -rf "$W" /home/office3/.mozilla
echo "firefox-user-prefs: $pass passed, $fail failed"; (( fail == 0 ))
