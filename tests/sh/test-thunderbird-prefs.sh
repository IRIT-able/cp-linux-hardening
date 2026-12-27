#!/usr/bin/env bash
# 110-apps-desktop.sh: a Thunderbird profile (user.js, prefs.js) that loads remote content in messages
# (mailnews.message_display.disable_remote_image false) is set back to true for every user; other prefs stay, a second run
# changes nothing, THUNDERBIRD_FIX="no" only reports. Runs as root in a container; systemctl is a stand-in.
if (( EUID != 0 )); then echo "thunderbird-prefs: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n%s\n' "${2:-}"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
id qa-mail >/dev/null 2>&1 || useradd -m qa-mail
P=/home/qa-mail/.thunderbird/qa1.default-release; Q=/home/qa-mail/snap/thunderbird/common/.thunderbird/qa2.default; mkdir -p $P $Q
plant() {
  printf '// Mozilla User Preferences\nuser_pref("mail.shell.checkDefaultClient", false);\nuser_pref("mailnews.message_display.disable_remote_image", false);\n' >$P/prefs.js
  printf 'user_pref("mailnews.message_display.disable_remote_image",false);\n' >$P/user.js
  printf '  user_pref("mailnews.message_display.disable_remote_image", false);\n' >$Q/prefs.js
  chown -R qa-mail: /home/qa-mail
}
plant; run t0 'THUNDERBIRD_FIX="no"'
eq "THUNDERBIRD_FIX=no: reported, left" "3 3" "$(grep -c "Thunderbird loads remote content" "$W/out") $(cat $P/prefs.js $P/user.js $Q/prefs.js | grep -cE "disable_remote_image\", *false")"
run t1
eq "remote content blocked in prefs.js, user.js and a snap profile" "3 0" "$(cat $P/prefs.js $P/user.js $Q/prefs.js | grep -cE 'disable_remote_image", *true\)') $(cat $P/prefs.js $P/user.js $Q/prefs.js | grep -cE "disable_remote_image\", *false")"
eq "other prefs and the owner stay" "1 qa-mail" "$(grep -c 'checkDefaultClient", false' $P/prefs.js) $(stat -c %U $P/prefs.js)"
s=$(cat $P/*.js $Q/*.js); run t2; eq "second run changes nothing" "$s 1" "$(cat $P/*.js $Q/*.js) $(grep -c 'no Thunderbird profile loads remote content' "$W/out")"
rm -rf /home/qa-mail/.thunderbird /home/qa-mail/snap
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "thunderbird-prefs: $pass passed, $fail failed"; (( fail == 0 ))
