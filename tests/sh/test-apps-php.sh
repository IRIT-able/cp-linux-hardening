#!/usr/bin/env bash
# 110-apps-desktop.sh, PHP: a weak line in conf.d, which wins over php.ini, is put right in the real file behind the link, and
# php-cgi's php.ini counts too. PHP itself reads the result when it is installed. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-php: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
V=$(ls /etc/php 2>/dev/null | head -1); REAL=1; [[ -n $V ]] || { V=8.2; REAL=0; }
P=/etc/php/$V; mkdir -p $P/{cli,fpm,cgi}/conf.d $P/mods-available; HAD=0; [[ -f $P/cgi/php.ini ]] && HAD=1
I=$P/mods-available/qa-site.ini
printf '; allow_url_include = On is how it was\nexpose_php = On\n;display_errors = On\ncgi.fix_pathinfo = 1\nsession.cookie_httponly = 0\nmemory_limit = 200M' >$I
ln -sf $I $P/fpm/conf.d/99-qa.ini; ln -sf $I $P/cli/conf.d/99-qa.ini; (( HAD )) || printf 'allow_url_include = On\n' >$P/cgi/php.ini
run q1 ''
eq "weak lines put right, nothing added" "; allow_url_include = On is how it was|expose_php = Off|;display_errors = On|cgi.fix_pathinfo = 0|session.cookie_httponly = 1|memory_limit = 200M" "$(paste -sd'|' $I)"
eq "still a link" "$I" "$(readlink $P/fpm/conf.d/99-qa.ini)"
eq "php-cgi's settings" 0 "$(grep -ciE '^allow_url_include *= *on' $P/cgi/php.ini)"
(( REAL )) && command -v php >/dev/null && eq "PHP reads it" "0 1" "$(php -r 'echo (int)ini_get("expose_php"), " ", (int)ini_get("session.cookie_httponly");')"
s=$(cat $I); run q2 ''; eq "second run changes nothing" "$s 0" "$(cat $I) $(grep -c 'CHANGED\] PHP' "$W/out")"
printf 'expose_php = On\n' >$I; run q3 'PHP_HARDEN="no"'; eq "PHP_HARDEN=no leaves it" "expose_php = On" "$(cat $I)"
rm -f $I $P/*/conf.d/99-qa.ini; (( HAD )) || rm -rf $P/cgi; (( REAL )) || rm -rf /etc/php
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-php: $pass passed, $fail failed"; (( fail == 0 ))
