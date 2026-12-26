#!/usr/bin/env bash
# php_ini_stream / php_fpm_pool_stream (lib/common.sh): session.use_strict_mode 1, no-limit execution time and memory in the
# web php.ini (not the CLI one), the README's PHP_URL_FOPEN, PHP_FILE_UPLOADS, PHP_DISABLE_FUNCTIONS, PHP_MAX_EXECUTION_TIME,
# PHP_MEMORY_LIMIT, a prepend file from no package emptied; pools: pm.max_requests 0 -> 500, clear_env no out and clear_env yes in, the README's
# PHPFPM_MAX_CHILDREN, PHPFPM_TERMINATE_TIMEOUT, PHPFPM_OPEN_BASEDIR. With PHP-FPM installed, php-fpm -t must accept the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^php_ini_stream() {/,/^}$/p; /^php_fpm_pool_stream() {/,/^}$/p; /^php_fpm_env_needed() {/,/^}$/p' "$REPO/lib/common.sh")"
is_pkg_file() { [[ $1 == /usr/share/* ]]; }; is_protected_path() { [[ $1 == /srv/keep/* ]]; }
v() { awk -v k="$1" '!/^[ \t]*;/ { l=$0; sub(/[ \t]*=.*/, "", l); if (l == k) { x=$0; sub(/^[^=]*=[ \t]*/, "", x); print x } }' <<<"$out"; }
mkdir -p "$T/fpm" "$T/cli" "$T/x"; echo '<?php' >"$T/x/warm.php"
cat >"$T/fpm/php.ini" <<C
[PHP]
max_execution_time = 0
memory_limit = -1
allow_url_fopen = On
file_uploads = On
disable_functions = pcntl_fork
auto_prepend_file = $T/x/warm.php
[Session]
session.use_strict_mode = 0
C
cp "$T/fpm/php.ini" "$T/cli/php.ini"
out=$(php_ini_stream "$T/fpm/php.ini")
eq "no README values: strict sessions, 30 s, 128M" "1 30 128M" "$(v session.use_strict_mode) $(v max_execution_time) $(v memory_limit)"
eq "no README values: allow_url_fopen, file_uploads, disable_functions left" "On On pcntl_fork" "$(v allow_url_fopen) $(v file_uploads) $(v disable_functions)"
eq "a prepend file from no package is emptied" "" "$(v auto_prepend_file)"
eq "no setting twice" "" "$(grep -vE '^[[:space:]]*(;|\[|$)' <<<"$out" | sed 's/[[:space:]]*=.*//' | sort | uniq -d)"
out=$(php_ini_stream "$T/cli/php.ini")
eq "the CLI php.ini keeps no time and memory limit" "0 -1" "$(v max_execution_time) $(v memory_limit)"
out=$(PHP_DISABLE_FUNCTIONS=(exec shell_exec); PHP_URL_FOPEN=off PHP_FILE_UPLOADS=off PHP_MAX_EXECUTION_TIME=20 PHP_MEMORY_LIMIT=96M php_ini_stream "$T/fpm/php.ini")
eq "README values" "Off Off pcntl_fork,exec,shell_exec 20 96M" "$(v allow_url_fopen) $(v file_uploads) $(v disable_functions) $(v max_execution_time) $(v memory_limit)"
printf '[PHP]\nmax_execution_time = 45\nmemory_limit = 1G\ndisable_functions = exec,system\n' >"$T/fpm/b.ini"
out=$(PHP_DISABLE_FUNCTIONS=(exec); PHP_MAX_EXECUTION_TIME=30 PHP_MEMORY_LIMIT=128M php_ini_stream "$T/fpm/b.ini")
eq "higher limits come down, a function already off is not added twice" "30 128M exec,system" "$(v max_execution_time) $(v memory_limit) $(v disable_functions)"
out=$(PHP_MAX_EXECUTION_TIME=60 php_ini_stream "$T/fpm/b.ini"); eq "a lower limit than the README's stays" 45 "$(v max_execution_time)"
printf '[PHP]\nauto_prepend_file = /usr/share/php/init.php\n' >"$T/fpm/c.ini"; : >"$T/fpm/c.ini.x"
mkdir -p "$T/srv"; printf '[PHP]\nauto_append_file = /srv/keep/footer.php\n' >"$T/fpm/d.ini"
eq "a missing packaged prepend file stays" 1 "$(php_ini_stream "$T/fpm/c.ini" | grep -c '^auto_prepend_file = /usr/share/php/init.php')"
cat >"$T/www.conf" <<'C'
[global]
pid = /run/php-fpm.pid
[club]
listen = 9000
pm.max_children = 500
pm.max_requests = 0
request_terminate_timeout = 0
clear_env = no
php_admin_value[open_basedir] = /
php_admin_value[memory_limit] = -1
php_admin_flag[allow_url_fopen] = on
[other]
listen = /run/php/other.sock
php_admin_value[open_basedir] = /srv/other
C
out=$(php_fpm_pool_stream "$T/www.conf" "")
eq "no README values: recycling on, clear_env no out and clear_env yes written, the -1 memory override off" "500 1 1 1" \
  "$(grep -c '^pm.max_requests = 500' <<<"$out" | sed 's/^1$/500/') $(grep -c '^; clear_env = no' <<<"$out") $(grep -c '^clear_env = yes$' <<<"$out") $(grep -c '^; php_admin_value\[memory_limit\]' <<<"$out")"
eq "no README values: children, timeout, basedir, allow_url_fopen left" "500 0 / on" "$(v pm.max_children) $(v request_terminate_timeout) $(v 'php_admin_value[open_basedir]' | head -1) $(v 'php_admin_flag[allow_url_fopen]')"
eq "[global] and a pool without the line get no pm.max_requests" 1 "$(grep -c 'max_requests' <<<"$out")"
out=$(PHPFPM_CE_KEEP=1 php_fpm_pool_stream "$T/www.conf" "")
eq "the environment is needed: clear_env no stays, no clear_env yes added" "1 0" "$(grep -c '^clear_env = no' <<<"$out") $(grep -c '^clear_env = yes' <<<"$out")"
eq "no reason to keep the environment: nothing named" "" "$(PHPFPM_CLEAR_ENV= php_fpm_env_needed)"
eq "PHPFPM_CLEAR_ENV=no keeps it" 'PHPFPM_CLEAR_ENV="no"' "$(PHPFPM_CLEAR_ENV=no php_fpm_env_needed)"
if [[ $(id -u) == 0 ]]; then
  dd=/etc/systemd/system/php9.9-fpm.service.d; mkdir -p $dd
  printf '[Service]\nCPUQuota=50%%\n' >$dd/zz-test.conf
  eq "a drop-in without its own environment: may be turned round" "" "$(PHPFPM_CLEAR_ENV= php_fpm_env_needed)"
  printf '[Service]\nEnvironment=APP_SETTINGS=/srv/x/app.ini\n' >$dd/zz-test.conf
  eq "a drop-in with Environment=: kept" 1 "$(PHPFPM_CLEAR_ENV= php_fpm_env_needed | grep -c "sets its own environment ($dd/zz-test.conf)")"
  rm -rf $dd
  if [[ ! -e /etc/rc.conf ]]; then
    echo 'php_fpm_env="APP_SETTINGS=/srv/x/app.ini"' >/etc/rc.conf
    eq "FreeBSD php_fpm_env in rc.conf: kept" 1 "$(PHPFPM_CLEAR_ENV= php_fpm_env_needed | grep -c 'php_fpm_env in /etc/rc.conf')"
    rm -f /etc/rc.conf
  fi
fi
out=$(PHPFPM_MAX_CHILDREN=10 PHPFPM_TERMINATE_TIMEOUT=60s PHPFPM_OPEN_BASEDIR=/srv/club:/tmp PHP_URL_FOPEN=off php_fpm_pool_stream "$T/www.conf" "")
eq "README values in the pool" "10 60s /srv/club:/tmp" "$(v pm.max_children) $(v request_terminate_timeout | head -1) $(sed -n '/^\[club\]/,/^\[other\]/p' <<<"$out" | awk -F' = ' '/^php_admin_value\[open_basedir\]/ {print $2}')"
eq "the other pool keeps its own basedir and gets the timeout" "/srv/other 60s" "$(sed -n '/^\[other\]/,$p' <<<"$out" | awk -F' = ' '/^php_admin_value\[open_basedir\]/ {a=$2} /^request_terminate_timeout/ {b=$2} END {print a, b}')"
eq "allow_url_fopen on in the pool goes with PHP_URL_FOPEN=off" 1 "$(grep -c '^; php_admin_flag\[allow_url_fopen\]' <<<"$out")"
b=$(ls /usr/sbin/php-fpm[0-9]* /usr/local/sbin/php-fpm 2>/dev/null | head -1)
if [[ -n $b && -d /etc/php ]]; then
  d=$(ls -d /etc/php/*/fpm | head -1); cp -a "$d" "$T/real"
  PHP_DISABLE_FUNCTIONS=(exec); PHP_URL_FOPEN=off PHP_FILE_UPLOADS=off php_ini_stream "$T/real/php.ini" >"$T/real/php.ini.new" && mv "$T/real/php.ini.new" "$T/real/php.ini"
  for f in "$T"/real/pool.d/*.conf; do PHPFPM_MAX_CHILDREN=10 PHPFPM_TERMINATE_TIMEOUT=60s PHPFPM_OPEN_BASEDIR=/srv/club php_fpm_pool_stream "$f" "" >"$f.new" && mv "$f.new" "$f"; done
  sed -i "s|^include=.*|include=$T/real/pool.d/*.conf|" "$T/real/php-fpm.conf"
  eq "php-fpm -t accepts the result" 0 "$("$b" -t -y "$T/real/php-fpm.conf" -c "$T/real/php.ini" >/dev/null 2>&1; echo $?)"
else echo "SKIP real php-fpm (not installed)"; fi
echo "php-settings: $pass passed, $fail failed"; (( fail == 0 ))
