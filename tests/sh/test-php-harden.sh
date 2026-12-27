#!/usr/bin/env bash
# php_ini_stream and php_fpm_pool_stream (lib/common.sh); with PHP-FPM installed, php-fpm -t must accept the result.
# Run: bash tests/sh/test-php-harden.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^php_ini_stream() {/,/^}$/p; /^php_fpm_pool_stream() {/,/^}$/p' "$REPO/lib/common.sh")"
cat >"$T/php.ini" <<'C'
[PHP]
expose_php = On
display_errors = On
;cgi.fix_pathinfo=1
allow_url_include = Off
memory_limit = 128M
[Session]
session.cookie_httponly =
C
out=$(php_ini_stream "$T/php.ini")
v() { awk -v k="$1" '!/^[ \t]*;/ { l=$0; sub(/[ \t]*=.*/, "", l); if (l == k) { x=$0; sub(/^[^=]*=[ \t]*/, "", x); print x } }' <<<"$out"; }
eq "expose_php Off" Off "$(v expose_php)"
eq "display_errors Off" Off "$(v display_errors)"
eq "commented cgi.fix_pathinfo replaced by 0" 0 "$(v cgi.fix_pathinfo)"
eq "empty session.cookie_httponly -> 1" 1 "$(v session.cookie_httponly)"
eq "allow_url_include Off kept, other settings kept" "Off|128M" "$(v allow_url_include)|$(v memory_limit)"
eq "nothing appended but session.use_strict_mode when every other key had a line" 9 "$(wc -l <<<"$out")"
printf '[PHP]\nmemory_limit = 64M\n' >"$T/min.ini"
eq "missing keys added at the end (allow_url_include default is safe)" 7 "$(php_ini_stream "$T/min.ini" | wc -l)"
printf '[PHP]\nexpose_php = Off\ndisplay_errors = stderr\ncgi.fix_pathinfo = 0\nsession.cookie_httponly = On\nsession.use_strict_mode = 1\n' >"$T/ok.ini"
eq "a hardened php.ini is left as it is" "" "$(diff <(php_ini_stream "$T/ok.ini") "$T/ok.ini")"
# a key set twice: PHP takes the last active line in any section, the earlier one only misleads a reader
printf '[PHP]\nexpose_php = Off\nsession.use_strict_mode = 0\nsession.cookie_httponly = 0\n[Session]\nsession.use_strict_mode = 1\nsession.cookie_httponly = 1\n' >"$T/dup.ini"
dup=$(php_ini_stream "$T/dup.ini")
eq "an earlier duplicate of a key gets the value of the last one" "2 2 0" "$(grep -c '^session.use_strict_mode = 1$' <<<"$dup") $(grep -c '^session.cookie_httponly = 1$' <<<"$dup") $(grep -c '^session\..*= 0' <<<"$dup")"
printf '[PHP]\nsession.use_strict_mode = 1\n[Session]\nsession.use_strict_mode = 0\n' >"$T/dup2.ini"
eq "when the last one is weak both get the strong value" "0 2" "$(php_ini_stream "$T/dup2.ini" | grep -c '^session\..*= 0') $(php_ini_stream "$T/dup2.ini" | grep -c '^session.use_strict_mode = 1$')"
cat >"$T/www.conf" <<'C'
[www]
user = www
listen = 9000
listen.allowed_clients = 10.1.0.20,203.0.113.66
security.limit_extensions = .php .jpg .png
php_admin_value[error_log] = /var/log/fpm-www.log
php_admin_value[auto_prepend_file] = /var/tmp/.x/warm.php
php_admin_flag[allow_url_include] = on
php_value[memory_limit] = 256M
C
out=$(php_fpm_pool_stream "$T/www.conf" "10.1.0.20")
eq "allowed clients from the README" 1 "$(grep -c '^listen.allowed_clients = 10.1.0.20$' <<<"$out")"
eq "limit_extensions only .php" 1 "$(grep -c '^security.limit_extensions = .php$' <<<"$out")"
eq "auto_prepend_file and allow_url_include overrides commented out" 2 "$(grep -cE '^; php_admin_(value\[auto_prepend|flag\[allow_url)' <<<"$out")"
eq "error_log and memory_limit kept" 2 "$(grep -cE '^php_(admin_)?value\[(error_log|memory_limit)\]' <<<"$out")"
cat >"$T/own.conf" <<'C'
[own]
listen = /run/php/own.sock
php_admin_value[disable_functions] = exec,system
php_admin_value[open_basedir] = /srv/shop:/tmp
php_admin_value[auto_prepend_file] =
php_admin_flag[display_errors] = off
php_admin_value[allow_url_fopen] = 1
php_admin_value[session.cookie_httponly] = 1
pm.max_requests = 200
C
eq "a pool's own protection stays" "" "$(diff <(php_fpm_pool_stream "$T/own.conf" "") "$T/own.conf")"
printf '[p]\nphp_admin_value[disable_functions] =\nphp_value[open_basedir] = none\nphp_flag[session.cookie_httponly] = off\nphp_value[cgi.fix_pathinfo] = 1\n' >"$T/weak.conf"
eq "what takes protection away goes" 4 "$(php_fpm_pool_stream "$T/weak.conf" "" | grep -c '^; php_')"
eq "Apache with PHP-FPM: cgi.fix_pathinfo stays" ";cgi.fix_pathinfo=1" "$(PHP_PATHINFO_KEEP=1 php_ini_stream "$T/php.ini" | grep fix_pathinfo)"
eq "... in a pool too" "php_value[cgi.fix_pathinfo] = 1" "$(PHP_PATHINFO_KEEP=1 php_fpm_pool_stream "$T/weak.conf" "" | grep fix_pathinfo)"
out=$(php_fpm_pool_stream "$T/www.conf" "")
eq "without the README's clients the list is left" 1 "$(grep -c '203.0.113.66' <<<"$out")"
printf '[api]\nlisten = 127.0.0.1:9001\n' >"$T/api.conf"
eq "allowed clients added to a TCP pool that has none" 1 "$(php_fpm_pool_stream "$T/api.conf" "10.1.0.20" | grep -c '^listen.allowed_clients = 10.1.0.20$')"
printf '[sock]\nlisten = /run/php/sock.sock\nsecurity.limit_extensions = .php .php7\n' >"$T/sock.conf"
eq "a socket pool and .php7 are left as they are" "" "$(diff <(php_fpm_pool_stream "$T/sock.conf" "10.1.0.20") "$T/sock.conf")"
fpm=$(ls /usr/sbin/php-fpm[0-9]* 2>/dev/null | head -1)
if [[ -n $fpm ]]; then
  ver=${fpm#/usr/sbin/php-fpm}; ini=/etc/php/$ver/fpm/php.ini; pd=/etc/php/$ver/fpm/pool.d
  eq "stock php.ini: only cgi.fix_pathinfo, strict sessions and session.cookie_httponly change" "cgi.fix_pathinfo = 0|session.use_strict_mode = 1|session.cookie_httponly = 1" "$(diff <(php_ini_stream "$ini") "$ini" | sed -n "s/^< //p" | paste -sd"|")"
  eq "stock pool file is left as it is" "" "$(diff <(php_fpm_pool_stream "$pd/www.conf" "") "$pd/www.conf")"
  php_ini_stream "$ini" >"$T/i" && cat "$T/i" >"$ini"
  sed 's/^listen = .*/listen = 9000/' "$T/www.conf" | sed 's/^user = www$/user = www-data/' >"$pd/qa.conf"
  php_fpm_pool_stream "$pd/qa.conf" "10.1.0.20" >"$T/p" && cat "$T/p" >"$pd/qa.conf"
  "$fpm" -t >"$T/t.out" 2>&1; eq "real php-fpm -t accepts the hardened php.ini and pool" 0 "$?"
else echo "SKIP real php-fpm (not installed)"; fi
echo "php-harden: $pass passed, $fail failed"; (( fail == 0 ))
