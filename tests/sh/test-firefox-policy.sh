#!/usr/bin/env bash
# Offline: the Firefox policy 110-apps-desktop.sh writes (WANT_POL) is valid JSON for every option setting, and
# DisablePasswordReveal is always set; HttpsOnlyMode / PasswordManagerEnabled / BlockAboutConfig follow FIREFOX_HTTPS_ONLY, FIREFOX_PASSWORD_MANAGER and
# FIREFOX_BLOCK_ABOUT_CONFIG.  Run: bash tests/sh/test-firefox-policy.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
pol() { # https passwords aboutconfig -> the policy keys that are set
  FIREFOX_HTTPS_ONLY=$1 FIREFOX_PASSWORD_MANAGER=$2 FIREFOX_BLOCK_ABOUT_CONFIG=$3 bash -c \
    'eval "$(sed -n "/^  WANT_POL=/,/\"DisablePasswordReveal\": true}/p" "$0")"; printf "%s" "$WANT_POL"' "$REPO/110-apps-desktop.sh" |
    python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(sorted(k for k in d if k in ("HttpsOnlyMode","PasswordManagerEnabled","BlockAboutConfig","DisablePasswordReveal"))))' 2>&1
}
eq "defaults" "DisablePasswordReveal HttpsOnlyMode PasswordManagerEnabled" "$(pol yes no no)"
eq "HTTPS-only off when asked" "DisablePasswordReveal PasswordManagerEnabled" "$(pol no no no)"
eq "password manager kept" "DisablePasswordReveal HttpsOnlyMode" "$(pol yes yes no)"
eq "about:config blocked" "BlockAboutConfig DisablePasswordReveal HttpsOnlyMode PasswordManagerEnabled" "$(pol yes no yes)"
eq "HttpsOnlyMode value" '"enabled"' "$(FIREFOX_HTTPS_ONLY=yes bash -c 'eval "$(sed -n "/^  WANT_POL=/,/\"DisablePasswordReveal\": true}/p" "$0")"; printf "%s" "$WANT_POL"' "$REPO/110-apps-desktop.sh" | python3 -I -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["HttpsOnlyMode"]))')"
echo "firefox-policy: $pass passed, $fail failed"; (( fail == 0 ))
