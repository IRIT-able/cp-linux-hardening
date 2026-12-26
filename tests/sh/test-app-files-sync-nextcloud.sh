#!/usr/bin/env bash
# lib/apps/files-sync.sh, Nextcloud, with the real program from Alpine's packages (it is in none of Debian or Ubuntu), set up as an
# administrator would do it by hand: in /var/www, with its settings in config/. It is installed with SQLite, weak settings are planted and repaired, PHP reads the result and Nextcloud answers as before.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need curl curl ca-certificates; apps_need php php-cli
M=/etc/php/$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;')/mods-available
for m in pdo_sqlite gd simplexml mbstring zip curl; do apps_need $M/$m.ini php-sqlite3 php-gd php-curl php-xml php-mbstring php-zip; done
N=/var/www/nextcloud; C=$N/config/config.php; mkdir -p /var/www
# Nextcloud 32 is the last for PHP 8.1 (Ubuntu 22.04) and runs with 8.2 (Debian 12) too.
A=https://dl-cdn.alpinelinux.org/alpine/v3.23/community/x86_64; mkdir -p "$HW/nc"
curl -sSf -m 30 $A/ 2>"$HW/dl" | grep -oE 'href="nextcloud32-(([0-9]|occ|sqlite|password_policy|files_sharing|logreader)[^"]*)\.apk"' | cut -d'"' -f2 | while read -r p; do
  curl -sSf -m 100 "$A/$p" 2>>"$HW/dl" | tar -xz -C "$HW/nc" --exclude='*/l10n/*' --exclude='*.map' --exclude='*.license' 2>/dev/null; done
if [[ -d $HW/nc/usr/share/webapps/nextcloud ]]; then mv "$HW/nc/usr/share/webapps/nextcloud" $N; rm -f $N/config $N/apps-appstore; mkdir -p $N/config; : >$N/config/CAN_INSTALL; fi
[[ -f $N/occ ]] || { echo "SKIP Nextcloud could not be fetched: $(tail -1 "$HW/dl")"; exit 0; }
chown -R www-data: $N
occ() { setpriv --reuid www-data --regid www-data --clear-groups php $N/occ "$@"; }
occ maintenance:install --admin-user boss --admin-pass 'Qa-Wolke-4711' >"$HW/inst" 2>&1 </dev/null || { echo "SKIP Nextcloud did not install here: $(tail -2 "$HW/inst" | tr '\n' ' ')"; exit 0; }
chmod 750 $N/data; cp -p $C "$HW/stock.php"
weak() {
  cp -p "$HW/stock.php" $C
  sed -i "/^);/d" $C; cat >>$C <<'X'
  'debug' => true,
  'auth.bruteforce.protection.enabled' => false,
  'auth.bruteforce.protection.testing' => true,
  'ratelimit.protection.enabled' => false,
  'csrf.disabled' => true,
  'integrity.check.disabled' => true,
  'check_data_directory_permissions' => false,
  'loglevel' => 4,
  'logfile' => '/dev/null',
  'query_log_file' => '/tmp/queries.log',
  'mail_smtpdebug' => true,
  'log_query' => true,
  'profiler' => true,
  'ldap_log_file' => '/tmp/ldap.log',
  'hashingCost' => 4,
  'allowed_no_password_confirmation_ranges' => ['0.0.0.0/0'],
  'forbidden_filenames' => ['desktop.ini'],
  'localstorage.allowsymlinks' => true,
  'localstorage.umask' => 0000,
  'configfilemode' => 0644,
  'preview_ffmpeg_path' => '/usr/local/bin/qa-ffmpeg',
  'allow_local_remote_servers' => true,
  'appstoreurl' => 'http://192.0.2.7/apps',
  'updater.server.url' => 'https://updates.nextcloud.com/updater_server/',
  'trusted_proxies' => 
  array (
    0 => '0.0.0.0/0',
  ),
  'memcache.local' => '\\OC\\Memcache\\ArrayCache',
);
X
  sed -i "s/0 => 'localhost',/0 => 'localhost',\n    1 => '*',/" $C
  chmod 644 $C; chmod 755 $N/data; rm -f $N/data/.htaccess; }
printf '#!/bin/sh\n' >/usr/local/bin/qa-ffmpeg; chmod 755 /usr/local/bin/qa-ffmpeg
pv() { php -r 'include $argv[1]; echo json_encode($CONFIG[$argv[2]] ?? null, JSON_UNESCAPED_SLASHES);' $C "$1"; }

occ config:app:set bruteForce whitelist_0 --value 0.0.0.0/0 >/dev/null </dev/null; occ app:disable password_policy >/dev/null </dev/null
apps_env linux files-sync; apps_conf 'REQUIRED_SERVICES=(apache2)'; weak
app_cycle $C $N/data $N/data/.htaccess 2>/dev/null   # md5sum grumbles about the folder
eq "PHP reads it: debug and test settings off, protection on" "false true false true false false true" "$(for k in debug auth.bruteforce.protection.enabled auth.bruteforce.protection.testing ratelimit.protection.enabled csrf.disabled integrity.check.disabled check_data_directory_permissions; do pv $k; echo; done | paste -sd' ' -)"
eq "logging back" "2 null null false" "$(pv loglevel) $(pv logfile) $(pv query_log_file) $(pv mail_smtpdebug)"
eq "no profiling, no logs of queries or LDAP, cost of password hashes" "false false null 10" "$(pv profiler) $(pv log_query) $(pv ldap_log_file) $(pv hashingCost)"
eq "reported: no password asked, .htaccess files, no limit for anybody, no password rules" "1 1 1 1" "$(has 'allowed_no_password_confirmation_ranges takes everyone') $(has 'users may upload .htaccess files (forbidden_filenames') $(has 'may guess passwords without a limit') $(has 'password_policy is off')"
eq "no links, umask, mode, no foreign program" "false 18 416 null" "$(pv localstorage.allowsymlinks) $(pv localstorage.umask) $(pv configfilemode) $(pv preview_ffmpeg_path)"
eq "other settings kept" "$(php -r 'include $argv[1]; echo $CONFIG["secret"].$CONFIG["instanceid"].$CONFIG["dbtype"];' "$HW/stock.php")" "$(php -r 'include $argv[1]; echo $CONFIG["secret"].$CONFIG["instanceid"].$CONFIG["dbtype"];' $C)"
eq "settings and data private, still its own" "640 www-data:www-data 750 www-data:www-data" "$(mode $C) $(mode $N/data)"
eq "the web server is kept out of the data folder" 1 "$(grep -c 'Require all denied' $N/data/.htaccess)"
eq "reported: apps from a strange address, not the project's own" "1 0" "$(has 'appstoreurl is http://192.0.2.7/apps') $(has 'updater.server.url is')"
eq "reported: any host, any proxy, internal pages, data in the web folder" "1 1 1 1" "$(has "trusted_domains has '*'") $(has 'trusted_proxies takes everyone') $(has 'allow_local_remote_servers') $(has 'is inside the web folder')"
eq "Nextcloud works with it" "true boss" "$(occ status --output=json 2>/dev/null </dev/null | php -r '$j = json_decode(stream_get_contents(STDIN), true); echo json_encode($j["installed"]);') $(occ user:list --output=json 2>/dev/null </dev/null | php -r 'echo array_key_first(json_decode(stream_get_contents(STDIN), true));')"
setpriv --reuid www-data --regid www-data --clear-groups php -S 127.0.0.1:8089 -t $N >/dev/null 2>&1 & W=$!; sleep 1
eq "its login page answers" 200 "$(curl -sSL -m 20 -o /dev/null -w '%{http_code}' http://localhost:8089/index.php/login 2>/dev/null)"; kill $W
eq "it can still write its settings" 0 "$(occ config:system:set qatest --value 1 >/dev/null 2>&1 </dev/null; echo $?)"
eq "no secret in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cF "$(php -r 'include $argv[1]; echo $CONFIG["secret"];' "$HW/stock.php")")"

# settings that belong to root: Nextcloud could not write them; links in use
weak; chown root:root $C; chmod 666 $C; ln -sfn /srv $N/data/boss-link; mkdir -p "${M%/*}/apache2/conf.d"; echo 'opcache.validate_timestamps = 0' >"${M%/*}/apache2/conf.d/99-qa.ini"; app_cycle $C
eq "PHP that never looks at changed files: told" 1 "$(has 'opcache.validate_timestamps=0')"; rm -f "${M%/*}/apache2/conf.d/99-qa.ini"
eq "root's file goes to the web account" "640 www-data:www-data" "$(mode $C)"; eq "links in use: left and reported" "true 1" "$(pv localstorage.allowsymlinks) $(has 'links in the data folder are followed')"; rm -f $N/data/boss-link
eq "Nextcloud works with it" 0 "$(occ status >/dev/null 2>&1 </dev/null; echo $?)"

# a data folder that is root's and works only because everyone may use it
weak; chmod 777 $N/data; chown root:root $N/data; eq "before: it works" 0 "$(occ user:list >/dev/null 2>&1 </dev/null; echo $?)"; app_cycle $C $N/data 2>/dev/null
eq "the data folder goes to the web account, Nextcloud still works" "750 www-data:www-data 0" "$(mode $N/data) $(occ user:list >/dev/null 2>&1 </dev/null; echo $?)"
# PHP that runs as an account of its own, while the folder of the settings is root's
id qacloud >/dev/null 2>&1 || useradd -r qacloud; chown -R qacloud: $N/data; chown root:root $N/config; weak; chown root:root $C; chmod 755 $N/data; app_run --apply
eq "that account gets the settings, not the usual one" "640 qacloud:qacloud 750 qacloud:qacloud" "$(mode $C) $(mode $N/data)"; chown -R www-data: $N

# the installer's own settings
cp -p "$HW/stock.php" $C; chmod 640 $C; app_cycle $C; eq "stock settings stay" "" "$(diff "$HW/stock.php" $C)"
# not installed yet
printf '<?php\n$CONFIG = array (\n);\n' >$C; app_run --audit; eq "not installed: reported" 1 "$(has 'whoever opens it first becomes its administrator')"
apps_env linux files-sync; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Nextcloud is installed but not in REQUIRED_SERVICES')"

# FreeBSD: another folder and account
id www >/dev/null 2>&1 || useradd -r www; mkdir -p /usr/local/www; weak; mv $N /usr/local/www/nextcloud; N=/usr/local/www/nextcloud C=$N/config/config.php; sed -i "s,/var/www/nextcloud,$N,g" $C; chown -R www: $N
apps_env freebsd files-sync; apps_conf 'REQUIRED_SERVICES=(nextcloud-php84)'; app_cycle $C $N/data 2>/dev/null
eq "FreeBSD: repaired" "false true 2 640 www:www" "$(pv debug) $(pv auth.bruteforce.protection.enabled) $(pv loglevel) $(mode $C)"
mkdir /tmp/qawww; chown www /tmp/qawww   # Nextcloud keeps a folder of the other account in /tmp
eq "FreeBSD: Nextcloud works with it" 0 "$(TMPDIR=/tmp/qawww setpriv --reuid www --regid www --clear-groups php $N/occ status >/dev/null 2>&1 </dev/null; echo $?)"
apps_end
