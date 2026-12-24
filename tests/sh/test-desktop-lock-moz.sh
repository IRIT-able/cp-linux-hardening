#!/usr/bin/env bash
# 110-apps-desktop.sh: the locked system dconf database also holds lock-on-suspend (Cinnamon and GNOME), read back
# through dconf itself; and default pref files lose blocklist off, enterprise roots on and cert pinning off.
# Runs as root in a container.
if (( EUID != 0 )); then echo "desktop-lock-moz: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v dconf >/dev/null || { echo "desktop-lock-moz: dconf not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
P=/usr/lib/firefox/defaults/pref; mkdir -p $P; had_pref=0; [[ -e $P/qa-site.js ]] && had_pref=1
printf '%s\n' '// site prefs' 'pref("extensions.blocklist.enabled", false);' 'lockPref("security.enterprise_roots.enabled", true);' \
  'pref("security.cert_pinning.enforcement_level", 0);' 'pref("browser.startup.homepage", "about:blank");' \
  'lockPref("signon.management.page.breach-alerts.enabled", false);' 'pref("security.ssl.enable_ocsp_stapling", false);' \
  'pref("dom.block_download_insecure", false);' 'pref("extensions.autoDisableScopes", 0);' 'pref("extensions.autoDisableScopes", 15);' \
  'pref("media.navigator.permission.disabled", true);' 'pref("permissions.default.camera", 1);' 'pref("permissions.default.camera", 2);' \
  'pref("security.data_uri.block_toplevel_data_uri_navigations", false);' 'pref("app.shield.optoutstudies.enabled", true);' \
  'pref("network.auth.subresource-http-auth-allow", 2);' 'pref("network.auth.subresource-http-auth-allow", 1);' \
  'pref("browser.safebrowsing.blockedURIs.enabled", false);' 'pref("security.fileuri.strict_origin_policy", false);' \
  'pref("browser.safebrowsing.downloads.remote.block_potentially_unwanted", false);' 'pref("network.http.referer.defaultPolicy", 3);' \
  'pref("network.http.referer.defaultPolicy", 2);' 'pref("security.mixed_content.upgrade_display_content", false);' \
  'lockPref("security.tls.hello_downgrade_check", false);' 'pref("security.dialog_enable_delay", 0);' 'pref("security.dialog_enable_delay", 700);' \
  'pref("security.warn_submit_secure_to_insecure", false);' 'pref("security.insecure_field_warning.contextual.enabled", false);' \
  'pref("extensions.update.enabled", false);' 'pref("network.stricttransportsecurity.preloadlist", false);' \
  'pref("security.sandbox.content.level", 1);' 'pref("security.sandbox.content.level", 4);' >$P/qa-site.js
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./110-apps-desktop.sh --apply >"$W/out" 2>&1)
rd() { HOME=$W XDG_RUNTIME_DIR=$W DCONF_PROFILE=user dconf read "$1"; }
eq "Cinnamon lock-on-suspend" true "$(rd /org/cinnamon/settings-daemon/plugins/power/lock-on-suspend)"
eq "GNOME ubuntu-lock-on-suspend" true "$(rd /org/gnome/desktop/screensaver/ubuntu-lock-on-suspend)"
eq "Cinnamon lock screen takes no keyboard shortcuts" false "$(rd /org/cinnamon/desktop/screensaver/allow-keyboard-shortcuts)"
eq "GNOME screen saver starts by itself when idle" true "$(rd /org/gnome/desktop/screensaver/idle-activation-enabled)"
eq "GNOME refuses new USB devices while locked" true "$(rd /org/gnome/desktop/privacy/usb-protection)"
eq "usb-protection-level is the lock screen" "'lockscreen'" "$(rd /org/gnome/desktop/privacy/usb-protection-level)"
eq "usb-protection is locked" 1 "$(grep -cx /org/gnome/desktop/privacy/usb-protection /etc/dconf/db/local.d/locks/00-cp-screenlock)"
eq "idle-activation-enabled is locked" 1 "$(grep -cx /org/gnome/desktop/screensaver/idle-activation-enabled /etc/dconf/db/local.d/locks/00-cp-screenlock)"
eq "lock-enabled still set" true "$(rd /org/gnome/desktop/screensaver/lock-enabled)"
eq "GNOME location services off" false "$(rd /org/gnome/system/location/enabled)"
eq "location services locked" 1 "$(grep -cx /org/gnome/system/location/enabled /etc/dconf/db/local.d/locks/00-cp-location 2>/dev/null)"
eq "lock-on-suspend is locked" 1 "$(grep -cx /org/cinnamon/settings-daemon/plugins/power/lock-on-suspend /etc/dconf/db/local.d/locks/00-cp-screenlock)"
eq "one [org/gnome/desktop/screensaver] group" 1 "$(grep -cx '\[org/gnome/desktop/screensaver\]' /etc/dconf/db/local.d/00-cp-screenlock)"
for k in extensions.blocklist.enabled security.enterprise_roots.enabled security.cert_pinning.enforcement_level \
  signon.management.page.breach-alerts.enabled security.ssl.enable_ocsp_stapling dom.block_download_insecure \
  media.navigator.permission.disabled security.data_uri.block_toplevel_data_uri_navigations app.shield.optoutstudies.enabled \
  browser.safebrowsing.blockedURIs.enabled security.fileuri.strict_origin_policy browser.safebrowsing.downloads.remote.block_potentially_unwanted security.mixed_content.upgrade_display_content \
  security.tls.hello_downgrade_check; do
  eq "$k commented out" 1 "$(grep -c "^// disabled by cp scripts: .*\"$k\"" $P/qa-site.js)"
done
eq "cross-site password prompts (2) commented out, same-site only (1) kept" "1 1" "$(grep -c '^// disabled by cp scripts: .*subresource-http-auth-allow", 2' $P/qa-site.js) $(grep -c '^pref("network.auth.subresource-http-auth-allow", 1)' $P/qa-site.js)"
eq "Firefox policy turns tracking protection on" True "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["policies"]["EnableTrackingProtection"]["Value"])' /etc/firefox/policies/policies.json 2>&1)"
eq "Firefox policy: no saving or filling in of card numbers" False "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["policies"]["AutofillCreditCardEnabled"])' /etc/firefox/policies/policies.json)"
eq "Firefox policy: sites cannot install add-ons" False "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["policies"]["InstallAddonsPermission"]["Default"])' /etc/firefox/policies/policies.json)"
mkdir -p /etc/firefox/policies; printf '{"policies": {"DisableTelemetry": true, "EnableTrackingProtection": {"Value": false, "Locked": true}}}\n' >/etc/firefox/policies/policies.json
(cd "$W" && CP_TS=qa2 yes | bash ./110-apps-desktop.sh --apply >"$W/out2" 2>&1)
eq "a planted policy turning it off ends with it on" True "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["policies"]["EnableTrackingProtection"]["Value"])' /etc/firefox/policies/policies.json 2>&1)"
eq "full-address referrer (3) commented out, the default (2) kept" "1 1" "$(grep -c '^// disabled.*referer.defaultPolicy", 3' $P/qa-site.js) $(grep -c '^pref("network.http.referer.defaultPolicy", 2)' $P/qa-site.js)"
eq "dialog delay 0 commented, 700 kept" "1 1" "$(grep -c '^// disabled.*dialog_enable_delay", 0' $P/qa-site.js) $(grep -c '^pref("security.dialog_enable_delay", 700)' $P/qa-site.js)"
eq "form-to-HTTP and insecure password box warnings no longer turned off" 2 "$(grep -cE '^// disabled.*(warn_submit_secure_to_insecure|insecure_field_warning\.contextual\.enabled)' $P/qa-site.js)"
eq "add-on updates, HSTS preload list and a weakened sandbox no longer turned off" 3 "$(grep -cE '^// disabled.*(extensions\.update\.enabled|stricttransportsecurity\.preloadlist|sandbox\.content\.level", 1)' $P/qa-site.js)"
eq "sandbox level 4 kept" 1 "$(grep -c '^pref("security.sandbox.content.level", 4);' $P/qa-site.js)"
eq "homepage pref kept" 1 "$(grep -c '^pref("browser.startup.homepage"' $P/qa-site.js)"
eq "sideloaded add-ons enabled (0): commented; 15 kept" "1 1" "$(grep -c '^// disabled.*autoDisableScopes", 0' $P/qa-site.js) $(grep -c '^pref("extensions.autoDisableScopes", 15)' $P/qa-site.js)"
eq "camera allowed (1): commented; blocked (2) kept" "1 1" "$(grep -c '^// disabled.*default.camera", 1' $P/qa-site.js) $(grep -c '^pref("permissions.default.camera", 2)' $P/qa-site.js)"
(( had_pref )) || rm -f $P/qa-site.js
echo "desktop-lock-moz: $pass passed, $fail failed"; (( fail == 0 ))
