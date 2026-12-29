#!/usr/bin/env bash
# Container test (Debian 12 with prosody): prosody_stream and the Prosody section of 50-services.sh.
#   Run as root in a container: bash tests/sh/test-prosody.sh
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
command -v prosodyctl >/dev/null || { echo "prosody not installed - skipped"; exit 0; }
# shellcheck source=/dev/null
source "$REPO/lib/common.sh"
T=$(mktemp -d)
cat >"$T/main.lua" <<'LUA'
admins = { }
allow_registration = true;
c2s_require_encryption = false -- tablets
s2s_secure_auth = false
VirtualHost "ferry.qa.lan"
    allow_unencrypted_plain_auth = true
LUA
out=$(prosody_stream "$T/main.lua" main)
eq "registration off, the note on the line above" "-- cp scripts: was true|allow_registration = false;" "$(grep -B1 '^allow_registration' <<<"$out" | paste -sd'|')"
eq "client encryption on (comment dropped, no semicolon as before)" "-- cp scripts: was false|c2s_require_encryption = true" "$(grep -B1 '^c2s_require_encryption' <<<"$out" | paste -sd'|')"
eq "missing server encryption added before the VirtualHost" "-- cp scripts: added|s2s_require_encryption = true" "$(grep -B2 '^VirtualHost' <<<"$out" | head -2 | paste -sd'|')"
eq "plain auth off inside the VirtualHost, indent kept" "    -- cp scripts: was true|    allow_unencrypted_plain_auth = false" "$(grep -B1 '^ *allow_unencrypted_plain_auth' <<<"$out" | paste -sd'|')"
eq "plain auth not added again in the global part" 1 "$(grep -c 'allow_unencrypted_plain_auth' <<<"$out")"
eq "stream is stable" "" "$(diff <(prosody_stream <(echo "$out") main) <(echo "$out"))"
eq "registration kept when the README wants it" 1 "$(PROSODY_REGISTRATION=yes prosody_stream "$T/main.lua" main | grep -c '^allow_registration = true;')"
eq "commented lines left alone" "-- allow_registration = true" "$(printf -- '-- allow_registration = true\n' | prosody_stream /dev/stdin)"

# The section, on the real package's config
P=/etc/prosody/prosody.cfg.lua
sed -i 's/^allow_registration = false/allow_registration = true/; s/^c2s_require_encryption = true/c2s_require_encryption = false/' "$P"
grep -q '^allow_registration = true' "$P" || echo 'allow_registration = true' >>"$P"
mkdir -p /etc/prosody/certs; openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=qa -keyout /etc/prosody/certs/qa.key -out /etc/prosody/certs/qa.crt -days 2 2>/dev/null
chmod 644 /etc/prosody/certs/qa.key
# a key shared through ssl-cert (as Debian's snakeoil key is), loose at 644: it must stay in the ssl-cert group
getent group ssl-cert >/dev/null || groupadd -r ssl-cert
cp /etc/prosody/certs/qa.key /etc/prosody/certs/shared.key; chown root:ssl-cert /etc/prosody/certs/shared.key; chmod 644 /etc/prosody/certs/shared.key
LOG=$T/log; : >"$LOG"
report() { echo "REPORT $*" >>"$LOG"; }; info() { :; }; ok() { echo "OK $*" >>"$LOG"; }; would() { :; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }
section() { :; }; forensics_gate() { return 0; }; is_apply() { return 0; }; backup_file() { :; }
systemctl() { case $1 in is-enabled) return 1 ;; *) return 0 ;; esac; }
eval "$(sed -n '/^CF_DIR=""/,/^# ---------- required services/p' "$REPO/50-services.sh")"
eval "$(sed -n '/^pr_key_mode() {/,/^}$/p' "$REPO/50-services.sh")"
eval "$(sed -n '/^section "Prosody chat server settings/,/^section "apt-cacher-ng settings/p' "$REPO/50-services.sh" | sed '$d')"
eq "registration off in the real file" 1 "$(grep -cE '^allow_registration = false;?$' "$P")"
eq "client encryption on in the real file" 1 "$(grep -cE '^c2s_require_encryption = true;?$' "$P")"
eq "key 640" 640 "$(stat -c %a /etc/prosody/certs/qa.key)"
eq "key group prosody" prosody "$(stat -c %G /etc/prosody/certs/qa.key)"
eq "ssl-cert key: 640" 640 "$(stat -c %a /etc/prosody/certs/shared.key)"
eq "ssl-cert key: stays in group ssl-cert" ssl-cert "$(stat -c %G /etc/prosody/certs/shared.key)"
eq "prosodyctl loads the result" 0 "$(prosodyctl check config 2>&1 | grep -ci "couldn't load\|syntax error\|unexpected symbol\|error loading")"
printf 'allow_registration = = true\n' >"$T/bad.lua"
eq "the load check catches a broken file" 1 "$(prosodyctl --config "$T/bad.lua" check config 2>&1 | grep -ci "couldn't load\|syntax error\|unexpected symbol\|error loading" | sed 's/[2-9]/1/')"
: >"$LOG"
eval "$(sed -n '/^section "Prosody chat server settings/,/^section "apt-cacher-ng settings/p' "$REPO/50-services.sh" | sed '$d')"
eq "second run changes nothing" 0 "$(grep -c '^FIX' "$LOG")"
# no certificate anywhere: with encryption required nobody could log in
eq "a certificate is found" 0 "$(prosody_cert "$P"; echo $?)"
mkdir "$T/certs"; mv /etc/prosody/certs/* "$T/certs/"; sed -i -E 's/^([cs]2s_require_encryption) = true.*/\1 = false/; s/^allow_registration = false/allow_registration = true/' "$P"; : >"$LOG"
eq "none is left" 1 "$(prosody_cert "$P" /etc/prosody/conf.d/*.lua /etc/prosody/conf.avail/*.lua; echo $?)"
sec() { eval "$(sed -n '/^section "Prosody chat server settings/,/^section "apt-cacher-ng settings/p' "$REPO/50-services.sh" | sed '$d')"; }
sec; eq "no certificate: encryption is not required and that is said, the rest is corrected" "0 1 1" "$(grep -c '^[cs]2s_require_encryption = true' "$P") $(grep -c 'REPORT.*there is no certificate yet' "$LOG") $(grep -c '^allow_registration = false' "$P")"
: >"$LOG"; sec; eq "... and the next run changes nothing" 0 "$(grep -c '^FIX' "$LOG")"
mv "$T/certs"/* /etc/prosody/certs/; sec; eq "with one it is required" 1 "$(grep -c '^c2s_require_encryption = true' "$P")"
rm -rf "$T"
echo "prosody: $pass passed, $fail failed"; (( fail == 0 ))
