#!/usr/bin/env bash
# lib/apps/web-content.sh with the package wordpress on a real MariaDB: a weak site is repaired, its pages, its login and its
# settings page work afterwards, and new accounts are no administrators any more.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /usr/share/wordpress/wp-settings.php --no-install-recommends wordpress php-cli php-mysql curl
command -v mariadbd mysqld /usr/sbin/mariadbd >/dev/null || apps_need mariadbd --no-install-recommends mariadb-server
trap 'kill ${WEB:-} ${DB:-} 2>/dev/null; apps_stop; rm -rf "$HW"' EXIT
OS=linux; mkdir -p /run/mysqld; chown mysql /run/mysqld; mariadbd --user=mysql --skip-networking >"$HW/db.log" 2>&1 & DB=$!
q() { mysql --protocol=socket -uroot -N -B -e "$1" 2>&1; }
for i in $(seq 40); do q 'select 1' >/dev/null && break; sleep 0.5; done
[[ $(q 'select 1') == 1 ]] || { echo "SKIP MariaDB did not start: $(tail -1 "$HW/db.log")"; exit 0; }
pw=j4-Truhe-Wolke-88; q "CREATE DATABASE blog; CREATE USER blog@localhost IDENTIFIED BY '$pw'; GRANT ALL ON blog.* TO blog@localhost"
C=/etc/wordpress/config-default.php
cat >$C <<E
<?php
define('DB_NAME', 'blog');
define('DB_USER', 'blog');
define('DB_PASSWORD', '$pw');
define('DB_HOST', 'localhost');
define('WP_CONTENT_DIR', '/var/lib/wordpress/wp-content');
$(for k in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do echo "define('$k', 'put your unique phrase here');"; done)
\$table_prefix = 'wp_';
define('WP_DEBUG', true);
E
cat >>$C <<'E'

define('WP_ALLOW_REPAIR', true);
define('DISALLOW_FILE_EDIT', false);
E
chmod 644 $C; chown root:root $C
su -s /bin/bash www-data -c "exec php -S 127.0.0.1:8099 -t /usr/share/wordpress" >"$HW/web.log" 2>&1 </dev/null & WEB=$!; sleep 1
url=http://127.0.0.1:8099
curl -s -m 60 -o "$HW/inst" -d "weblog_title=Blog&user_name=boss&admin_password=$pw&admin_password2=$pw&admin_email=boss@example.com&blog_public=0" "$url/wp-admin/install.php?step=2"
[[ $(q "SELECT COUNT(*) FROM blog.wp_users") == 1 ]] || { echo "SKIP WordPress could not be set up: $(sed 's/<[^>]*>//g' "$HW/inst" | tr -s '\n ' ' ' | tail -c 300)"; exit 0; }
q "UPDATE blog.wp_options SET option_value='administrator' WHERE option_name='default_role'; UPDATE blog.wp_options SET option_value='1' WHERE option_name='users_can_register'"
code() { curl -s -m 30 -o "$HW/page" -w '%{http_code}' "$@"; }
signin() { rm -f "$HW/jar"; code -L -b "$HW/jar" -c "$HW/jar" -H "Cookie: wordpress_test_cookie=WP+Cookie+check" -d "log=boss&pwd=$pw&testcookie=1&redirect_to=$url/wp-admin/options-general.php" "$url/wp-login.php" >/dev/null; grep -c 'id="default_role"\|name="default_role"' "$HW/page"; }
eq "weak: the repair page is open" 1 "$(code "$url/wp-admin/maint/repair.php" >/dev/null; grep -c 'repair=1' "$HW/page")"

apps_env linux web-content; apps_conf 'REQUIRED_SERVICES=(wordpress apache2)'
app_cycle $C; sleep 3   # PHP's cache looks at a changed file again after two seconds
eq "the site answers" 200 "$(code "$url/")"; eq "the administrator signs in and sees the settings" 1 "$(signin)"
eq "the repair page is closed" 0 "$(code "$url/wp-admin/maint/repair.php" >/dev/null; grep -c 'repair=1' "$HW/page")"
eq "the theme editor is closed" 1 "$(code -b "$HW/jar" "$url/wp-admin/theme-editor.php" >/dev/null; grep -ci 'not allowed' "$HW/page")"
eq "new accounts are subscribers" subscriber "$(q "SELECT option_value FROM blog.wp_options WHERE option_name='default_role'")"
eq "open registration is reported, not changed" "1 1" "$(has 'anybody can make an account') $(q "SELECT option_value FROM blog.wp_options WHERE option_name='users_can_register'")"
apps_conf 'WEB_SIGNUP="no"'; app_run --apply; app_run --apply
eq "WEB_SIGNUP=no closes it, once" "0 0 0" "$(q "SELECT option_value FROM blog.wp_options WHERE option_name='users_can_register'") $(has 'anybody can make an account') $(grep -c CHANGED "$OUT")"
eq "administrators are listed" 1 "$(has 'administrators of the site blog: boss')"
eq "own keys, private" "8 640 root:www-data" "$(grep -cE "'[A-Z_]+_(KEY|SALT)', +'[A-Za-z0-9]{64}'" $C) $(mode $C)"
eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -c 'Truhe-Wolke')"
eq "the package's own wp-config.php is untouched" "" "$(dpkg -V wordpress 2>/dev/null | grep wp-config.php)"
apps_end
