#!/usr/bin/env bash
# README_SETTINGS in a logrotate.d file with a KEY written without its block ("- | /etc/logrotate.d/x | rotate | >=7"):
# taken in every block of the file. A value inside a block that is below the README's minimum (a planted rotate 0) is
# replaced, a block without the key gets it before its closing brace, a value that meets the minimum stays, and nothing
# goes after the last brace. logrotate reads the result. Runs as root in a container.
if (( EUID != 0 )); then echo "readme-set-logrotate: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v logrotate >/dev/null || { echo "readme-set-logrotate: logrotate not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s:\n--- want\n%s\n--- got\n%s\n' "$1" "$2" "$3"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /var/log/shop
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
L=/etc/logrotate.d/shop K=/etc/logrotate.d/shop-kept
cat >$L <<'E'
/var/log/shop/orders.log {
    weekly
    rotate 0
    compress
    postrotate
        [ -f /run/shop.pid ] && kill -USR1 $(cat /run/shop.pid) || { true; }
    endscript
}
/var/log/shop/audit.log /var/log/shop/access.log
{
    daily
}
E
printf '/var/log/shop/kept.log {\n    monthly\n    rotate 12\n}\n' >$K
{ cat "$REPO/config.conf.example"; printf '%s\n' 'FORENSICS_DONE="yes"' 'README_SETTINGS=(' "\"- | $L | rotate | >=7\"" "\"- | $K | rotate | >=7\"" ')'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
run() { (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
run r1
eq "the planted rotate 0 is replaced inside its block" "$(printf '%s\n' '/var/log/shop/orders.log {' '    weekly' '    rotate 7' '    compress')" "$(head -4 $L)"
eq "a block without rotate gets it before its closing brace" "$(printf '%s\n' '{' '    daily' '    rotate 7' '}')" "$(tail -4 $L)"
eq "the script part is left as it was" 1 "$(grep -cF '[ -f /run/shop.pid ] && kill -USR1 $(cat /run/shop.pid) || { true; }' $L)"
eq "rotate stands once in each block, never after the last brace" "2 }" "$(grep -cE '^[[:space:]]*rotate[[:space:]]' $L) $(tail -1 $L)"
eq "a value that meets the minimum stays" 1 "$(grep -cx '    rotate 12' $K)"
touch /var/log/shop/{orders,audit,access}.log
eq "logrotate reads the result, 7 old logs for each block" "0 2" "$(logrotate -d $L >"$W/lr" 2>&1; echo $?) $(grep -c '(7 rotations)' "$W/lr")"
s=$(cat $L $K); run r2
eq "a second run changes nothing" "$s" "$(cat $L $K)"
eq "... and says ok for each block" 3 "$(grep -c 'rotate: now .*- ok' "$W/out")"
(( fail )) && grep -E 'README_SETTINGS|README, ' "$W/out" | head -20
rm -rf "$W" $L $K /var/log/shop
echo "readme-set-logrotate: $pass passed, $fail failed"; (( fail == 0 ))
