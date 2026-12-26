#!/usr/bin/env bash
# lib/apps/web-content.sh on settings files written here, as Linux and as FreeBSD: WordPress, and what all the web
# applications share (which account needs a file, files PHP cannot read). PHP reads every file before and after.
# The real programs are in test-app-web-content-real-*.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need php php-cli
id www >/dev/null 2>&1 || useradd -r www; id www-data >/dev/null 2>&1 || useradd -r www-data; id editor >/dev/null 2>&1 || useradd -m -u 1400 editor
val() { php -n -r 'error_reporting(0); define("MEDIAWIKI", 1); $i = 0; $app_root = "/x"; $site_path = "y"; include $argv[1]; echo json_encode(eval("return " . $argv[2] . ";"), JSON_UNESCAPED_SLASHES);' "$1" "$2"; }   # FILE EXPRESSION: what PHP sees
logs() { cat "$OUT" "$LOG" "$HW/audit" | grep -cE "$1"; }

for sys in linux freebsd; do
  R=/var/www/html; A=www-data; [[ $sys == freebsd ]] && { R=/usr/local/www; A=www; }
  rm -rf /var/www /usr/local/www; mkdir -p $R

  # ---------- WordPress ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(wordpress)'
  W=$R/wordpress; C=$W/wp-config.php; mkdir -p $W/wp-includes; echo '<?php' >$W/wp-settings.php
  cat >$C <<'E'
<?php
/** Settings */
define( 'DB_NAME', 'site' );
define( 'DB_USER', 'site' );
define( 'DB_PASSWORD', 'Truhe-Wolke-88-Dachs' );
define( 'DB_HOST', 'localhost' );
define( 'AUTH_KEY',         'put your unique phrase here' );
define( 'SECURE_AUTH_KEY',  'x7$G(k~2#Lw9!pQz4&Vb8*Nm1^Rt6)Hy3_Jd5+Fs0=Cg' );
define( 'LOGGED_IN_KEY',    'x7$G(k~2#Lw9!pQz4&Vb8*Nm1^Rt6)Hy3_Jd5+Fs0=Cg' );
define( 'NONCE_KEY',        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' );
define( 'AUTH_SALT',        'kurz' );
define( 'SECURE_AUTH_SALT', getenv('SALT') );
$table_prefix = 'wp_';
// define( 'WP_DEBUG', true ); an old note
define( 'WP_DEBUG', true );
define('WP_DEBUG_LOG', '/tmp/debug.log');
defined('WP_ALLOW_REPAIR') || define('WP_ALLOW_REPAIR', TRUE);
if ( ! defined( 'ALLOW_UNFILTERED_UPLOADS' ) ) { define( 'ALLOW_UNFILTERED_UPLOADS', 1 ); }
const SAVEQUERIES = true;
@ini_set( 'display_errors', 1 ); error_reporting( E_ALL );
define( 'WP_ENVIRONMENT_TYPE', 'development' );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
define( 'FORCE_SSL_ADMIN', false );
define( 'WP_HOME', 'http://www.example.com' );
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once __DIR__ . '/wp-config-local.php';
require_once ABSPATH . 'wp-settings.php';
E
  printf "<?php\ndefine('SCRIPT_DEBUG', true);\n" >$W/wp-config-local.php
  cp $C $C.bak; chmod 666 $C; chmod 644 $C.bak; chown editor:editor $C
  eq "wp: the weak file is PHP" 0 "$(php -l $C >/dev/null 2>&1; echo $?)"
  app_cycle $C $C.bak $W/wp-config-local.php
  eq "wp: debugging and repair off" "[false,false,false,false,false]" "$(val $C '[WP_DEBUG,WP_DEBUG_LOG,WP_ALLOW_REPAIR,ALLOW_UNFILTERED_UPLOADS,SAVEQUERIES]')"
  eq "wp: the included file too" 1 "$(grep -c "define('SCRIPT_DEBUG', false)" $W/wp-config-local.php)"
  eq "wp: no code editing, updates, production" '[true,false,"production"]' "$(val $C '[DISALLOW_FILE_EDIT,AUTOMATIC_UPDATER_DISABLED,WP_ENVIRONMENT_TYPE]')"
  eq "wp: display_errors off, the rest of the line stays" 1 "$(grep -c "ini_set( 'display_errors', 0 ); error_reporting" $C)"
  eq "wp: weak, short and repeated keys are new" "[64,64,64,64]" "$(val $C '[strlen(AUTH_KEY),strlen(LOGGED_IN_KEY),strlen(NONCE_KEY),strlen(AUTH_SALT)]')"
  eq "wp: all different" 4 "$(val $C 'count(array_unique([AUTH_KEY,LOGGED_IN_KEY,NONCE_KEY,AUTH_SALT]))')"
  eq "wp: a good key and one from elsewhere stay" "1 1" "$(grep -cF "SECURE_AUTH_KEY',  'x7\$G(k" $C) $(grep -c "getenv('SALT')" $C)"
  eq "wp: database, address and comment stay" "3 1" "$(grep -cE "'(DB_USER', 'site|DB_PASSWORD', 'Truhe-Wolke-88-Dachs|WP_HOME', 'http://www.example.com)'" $C) $(grep -c 'an old note' $C)"
  eq "wp: private, its editor keeps it" "640 editor:$A" "$(mode $C)"; eq "wp: the copy only for root" "600 root:root" "$(mode $C.bak)"
  eq "wp: plain http is reported" 1 "$(has 'FORCE_SSL_ADMIN is false')"
  eq "wp: no password or key in output or log" 0 "$(logs "Truhe-Wolke|$(val $C 'AUTH_KEY' | tr -d '"')")"
  eq "wp: a strong database password is not reported" 0 "$(has 'the database password in')"
  eq "wp: PHP reads it" 0 "$(php -l $C >/dev/null 2>&1; echo $?)"
  sed -i "s/'DB_USER', 'site'/'DB_USER', 'root'/; s/Truhe-Wolke-88-Dachs/wordpress/" $C; app_run --audit
  eq "wp: root and a weak password are reported" "1 1" "$(has "uses the database's root account") $(has 'the database password in')"
  printf "<?php\nconst DISALLOW_FILE_EDIT = false;\ndefine('DB_NAME', 'site');\n" >$C; app_run --apply
  eq "wp: set by const: once, and on" "1 true" "$(grep -c DISALLOW_FILE_EDIT $C) $(val $C DISALLOW_FILE_EDIT)"
  rm -f $C $C.bak; app_run --audit; eq "wp: an open setup page is reported" 1 "$(has "$W has no wp-config.php")"
  apps_env $sys web-content; app_run --audit; eq "wp: not required, not reviewed" 1 "$(has 'WordPress is installed but not in REQUIRED_SERVICES')"
  rm -rf $W

  # ---------- a required web server is enough; a file PHP cannot read is left; several accounts ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(apache2)'
  W=$R/a/b; mkdir -p "$W"; echo '<?php' >$W/wp-settings.php; printf "<?php\ndefine('WP_DEBUG', true);\nif (\n" >$W/wp-config.php; chmod 644 $W/wp-config.php; a=$(cat $W/wp-config.php)
  app_run --apply; eq "a broken file is left as it was" "$a" "$(cat $W/wp-config.php)"; eq "a broken file is named" 1 "$(has 'already fails with the settings as they are')"
  printf "<?php\ndefine('WP_DEBUG', true);\ndefine('DB_PASSWORD', 'Truhe-Wolke-88-Dachs');\n" >$W/wp-config.php
  P=/etc/php/8.2/fpm/pool.d; [[ $sys == freebsd ]] && P=/usr/local/etc/php-fpm.d; keep=$(ls $P 2>/dev/null); mkdir -p $P; printf '[a]\nuser = games\n' >$P/qa1.conf; printf '[b]\nuser = news\n' >$P/qa2.conf
  app_run --apply; eq "two accounts: the mode is reported, the rest is done" "1 1 644" "$(has 'not clear which account needs it') $(grep -c "'WP_DEBUG', false" $W/wp-config.php) $(mode $W/wp-config.php | cut -d' ' -f1)"
  chown news $W/wp-config.php; app_run --apply; eq "two accounts: the file's owner is one of them" "640 news:root" "$(mode $W/wp-config.php)"
  apps_conf 'WORDPRESS_FIX="no"'; sed -i "s/'WP_DEBUG', false/'WP_DEBUG', true/" $W/wp-config.php; app_run --apply; eq "WORDPRESS_FIX=no only reports" "1 1" "$(grep -c "'WP_DEBUG', true" $W/wp-config.php) $(has 'left as they are (WORDPRESS_FIX=no)')"
  rm -f $P/qa1.conf $P/qa2.conf; groupadd -f webteam; usermod -aG webteam editor; chown root:webteam $W/wp-config.php; chmod 664 $W/wp-config.php; app_run --apply
  eq "a group with people in it keeps its rights: reported" "664 root:webteam 1" "$(mode $W/wp-config.php) $(has 'the group webteam works on it')"
  rm -rf $R/a
done
apps_end
