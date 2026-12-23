#!/usr/bin/env bash
# Offline: app_conf_fix_stream (APP_CONF_FILES): debug off, secure cookies, admin pages local, listen/port untouched.
# Run: bash tests/sh/test-app-conf.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
cat > "$T/app.conf" <<'C'
# tide desk settings
listen = 127.0.0.1:8090
debug = true
secret_key = 9f2c
session_cookie_secure = false
cookie_httponly: no
admin_allow = 0.0.0.0/0
admin_hosts = "*"
log_level = debug
port = 8090
C
out=$(app_conf_fix_stream "$T/app.conf")
eq "debug off" "debug = false" "$(grep '^debug' <<<"$out")"
eq "secure cookie" "session_cookie_secure = true" "$(grep '^session_cookie_secure' <<<"$out")"
eq "httponly with a colon" "cookie_httponly: true" "$(grep '^cookie_httponly' <<<"$out")"
eq "admin allow local" "admin_allow = 127.0.0.1" "$(grep '^admin_allow' <<<"$out")"
eq "quoted admin hosts stay quoted" 'admin_hosts = "127.0.0.1"' "$(grep '^admin_hosts' <<<"$out")"
eq "listen untouched" "listen = 127.0.0.1:8090" "$(grep '^listen' <<<"$out")"
eq "log level is not the debug switch" "log_level = debug" "$(grep '^log_level' <<<"$out")"
eq "comment and secret kept" "2" "$(grep -cE '^(# tide|secret_key = 9f2c)' <<<"$out")"
chmod 644 "$T/app.conf"; app_conf_apply "$T/app.conf"
eq "mode no wider than 640" "640" "$(stat -c %a "$T/app.conf" 2>/dev/null || stat -f %Lp "$T/app.conf")"
eq "file rewritten" "debug = false" "$(grep '^debug' "$T/app.conf")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
