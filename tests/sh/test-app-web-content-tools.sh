#!/usr/bin/env bash
# lib/apps/web-content.sh on settings files written here, as Linux and as FreeBSD: phpMyAdmin, Adminer, Roundcube, Drupal.
# The real programs are in test-app-web-content-real-*.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need php php-cli
id www >/dev/null 2>&1 || useradd -r www; id www-data >/dev/null 2>&1 || useradd -r www-data; id editor >/dev/null 2>&1 || useradd -m -u 1400 editor
val() { php -n -r 'error_reporting(0); define("MEDIAWIKI", 1); $i = 0; $app_root = "/x"; $site_path = "y"; include $argv[1]; echo json_encode(eval("return " . $argv[2] . ";"), JSON_UNESCAPED_SLASHES);' "$1" "$2"; }   # FILE EXPRESSION: what PHP sees
logs() { cat "$OUT" "$LOG" "$HW/audit" | grep -cE "$1"; }

for sys in linux freebsd; do
  R=/var/www/html; A=www-data; [[ $sys == freebsd ]] && { R=/usr/local/www; A=www; }
  rm -rf /var/www /usr/local/www; mkdir -p $R

  # ---------- phpMyAdmin ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(phpMyAdmin)'
  W=$R/phpMyAdmin; C=$W/config.inc.php; mkdir -p $W/libraries $W/themes; echo '<?php' >$W/libraries/config.default.php; echo '<?php' >$W/index.php
  cat >$C <<'E'
<?php
$cfg['blowfish_secret'] = ''; /* YOU MUST FILL IN THIS FOR COOKIE AUTH! */
$i = 0;
$i++;
$cfg['Servers'][$i]['auth_type'] = 'config';
$cfg['Servers'][$i]['host'] = 'localhost';
$cfg['Servers'][$i]['user'] = 'shop';
$cfg['Servers'][$i]['password'] = 'Truhe-Wolke-88-Dachs';
$cfg['Servers'][$i]['AllowNoPassword'] = true;
$i++;
$cfg['Servers'][$i]['auth_type'] = 'cookie';
$cfg['Servers'][$i]['host'] = 'db2.example.com';
$cfg['Servers'][$i]['AllowNoPassword'] = true;
$cfg['AllowArbitraryServer'] = true;
$cfg['ShowPhpInfo'] = true;
$cfg['DBG']['demo'] = true;
$cfg['LoginCookieValidity'] = 864000;
$cfg['UploadDir'] = '';
E
  chmod 644 $C; app_cycle $C
  eq "pma: a login on every server" '["cookie","cookie",null,false]' "$(val $C '[$cfg["Servers"][1]["auth_type"] ?? "cookie",$cfg["Servers"][2]["auth_type"],$cfg["Servers"][1]["password"],($cfg["Servers"][1]["AllowNoPassword"] ?? false) || ($cfg["Servers"][2]["AllowNoPassword"] ?? false)]')"
  eq "pma: both servers stay, no third" '[2,"localhost","db2.example.com"]' "$(val $C '[count($cfg["Servers"]),$cfg["Servers"][1]["host"],$cfg["Servers"][2]["host"]]')"
  eq "pma: options" "[false,false,false,1440,32]" "$(val $C '[$cfg["AllowArbitraryServer"],$cfg["ShowPhpInfo"],$cfg["DBG"]["demo"],$cfg["LoginCookieValidity"],strlen($cfg["blowfish_secret"])]')"
  eq "pma: private" "640 root:$A" "$(mode $C)"; eq "pma: no password or key shown" 0 "$(logs "Truhe-Wolke|$(val $C '$cfg["blowfish_secret"]' | tr -d '"')")"
  apps_conf 'PHPMYADMIN_ALLOW_ROOT="no"'; app_run --apply; app_run --apply
  eq "pma: root shut out on every server, once" "[false,false] 2" "$(val $C '[$cfg["Servers"][1]["AllowRoot"],$cfg["Servers"][2]["AllowRoot"]]') $(grep -c AllowRoot $C)"
  printf '<?php\n/** Adminer - Compact database management\n* @version 4.8.1\n*/\n' >$R/adminer.php; app_run --audit
  eq "adminer: a copy in a web folder is reported" 1 "$(has "Adminer 4.8.1 lies in a web folder ($R/adminer.php)")"
  eq "pma: named in the README's list" 0 "$(has "the README's list does not name it")"
  # What the FreeBSD package installs as config.inc.php: nothing between the PHP marks.
  printf '<?php\n?>\n' >$C; app_cycle $C; eq "pma: an empty settings file gets a key" "32 1" "$(val $C 'strlen($cfg["blowfish_secret"])') $(grep -c '^\$' $C)"
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(apache2)'; app_run --audit; eq "pma: a README without it" 1 "$(has "the README's list does not name it")"
  rm -rf $W $R/adminer.php

  # ---------- Roundcube ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(roundcube)'
  W=$R/roundcube; C=$W/config/config.inc.php; mkdir -p $W/config $W/program $W/plugins/password; echo '<?php' >$W/index.php
  cat >$C <<'E'
<?php
$config = [];
$config['db_dsnw'] = 'mysql://roundcube:pass@localhost/roundcubemail';
$config['imap_host'] = 'mail.example.com:143';
$config['smtp_host'] = 'tls://mail.example.com:587';
$config['des_key'] = 'rcmail-!24ByteDESkey*Str';
$config['enable_installer'] = true;
$config['imap_debug'] = true;
$config['login_rate_limit'] = 0;
$config['x_frame_options'] = false;
$config['cipher_method'] = 'DES-CBC';
$config['session_lifetime'] = 1440;
$config['plugins'] = [
    'archive',
    'password',
];
E
  printf "<?php\n\$config['password_confirm_current'] = false;\n\$config['password_minimum_length'] = 0;\n" >$W/plugins/password/config.inc.php
  chmod 644 $C; app_cycle $C $W/plugins/password/config.inc.php
  eq "rc: installer, debugging, limits" '[false,false,3,"sameorigin",30,true]' "$(val $C '[$config["enable_installer"],$config["imap_debug"],$config["login_rate_limit"],$config["x_frame_options"],$config["session_lifetime"],$config["log_logins"]]')"
  eq "rc: key and cipher" "[24,null]" "$(val $C '[strlen($config["des_key"]),$config["cipher_method"]]')"
  eq "rc: mail servers and plugins stay" '["mail.example.com:143",["archive","password"]]' "$(val $C '[$config["imap_host"],$config["plugins"]]')"
  eq "rc: password plugin" "[true,8]" "$(val $W/plugins/password/config.inc.php '[$config["password_confirm_current"],$config["password_minimum_length"]]')"
  eq "rc: weak password and plain mail reported" "1 1 0" "$(has 'the database password in') $(has 'imap_host is another machine without encryption') $(has 'smtp_host is another')"
  eq "rc: private" "640 root:$A" "$(mode $C)"; eq "rc: the new key is not shown" 0 "$(logs "$(val $C '$config["des_key"]' | tr -d '"')")"
  rm -rf $W

  # ---------- Drupal ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(drupal)'
  W=$R/drupal10; D=$W/sites/default; C=$D/settings.php; mkdir -p $D $W/core; echo '<?php' >$W/index.php
  cat >$C <<'E'
<?php
$databases = [];
$settings['hash_salt'] = 'short';
$settings['update_free_access'] = TRUE;
$settings['container_yamls'][] = $app_root . '/' . $site_path . '/services.yml';
if (file_exists($app_root . '/' . $site_path . '/settings.local.php')) {
  include $app_root . '/' . $site_path . '/settings.local.php';
}
$databases['default']['default'] = array (
  'database' => 'drupal',
  'username' => 'drupal',
  'password' => 'Truhe-Wolke-88-Dachs',
  'host' => 'localhost',
);
E
  cat >$D/settings.local.php <<'E'
<?php
$settings['container_yamls'][] = DRUPAL_ROOT . '/sites/development.services.yml';
$config['system.logging']['error_level'] = 'verbose';
$settings['rebuild_access'] = TRUE;
$settings['skip_permissions_hardening'] = TRUE;
E
  printf 'parameters:\n  twig.config:\n    debug: true\n    cache: true\n  cors.config:\n    enabled: true\n    allowedOrigins: ["*"]\n' >$D/services.yml
  chown $A $D/*; chmod 644 $D/*; app_cycle $C $D/settings.local.php $D/services.yml
  eq "dr: update page closed, salt new" "[false,64]" "$(val $C '[$settings["update_free_access"],strlen($settings["hash_salt"])]')"
  eq "dr: settings for developers off" '["hide",false,false,null]' "$(val $D/settings.local.php '[$config["system.logging"]["error_level"],$settings["rebuild_access"],$settings["skip_permissions_hardening"],$settings["container_yamls"]]')"
  eq "dr: templates" "1 1" "$(grep -c 'debug: false' $D/services.yml) $(grep -c 'cache: true' $D/services.yml)"
  eq "dr: database stays" '"Truhe-Wolke-88-Dachs"' "$(val $C '$databases["default"]["default"]["password"]')"
  eq "dr: read-only and private" "440 $A" "$(mode $C | cut -d: -f1)"
  eq "dr: open host names and origins reported" "1 1" "$(has 'the site answers to every host name') $(has 'every other web site may read this one')"
  eq "dr: no password or salt shown" 0 "$(logs "Truhe-Wolke|$(val $C '$settings["hash_salt"]' | tr -d '"')")"
  apps_conf 'DRUPAL_HOSTS=(www.example.com)'; app_run --apply; app_run --apply
  eq "dr: DRUPAL_HOSTS" '["^localhost$","^www\\.example\\.com$"] 0' "$(val $C '$settings["trusted_host_patterns"]') $(has 'answers to every host name')"
  rm -rf $W

done
apps_end
