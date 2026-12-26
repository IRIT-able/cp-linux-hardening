#!/usr/bin/env bash
# lib/apps/web-content.sh with Drupal 10 from the project's archive (no package in Debian or Ubuntu): installed on SQLite by its
# own command, weakened, repaired; the site and its login work afterwards and the pages for developers are closed.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /var/lib/dpkg/info/php-sqlite3.list --no-install-recommends php-cli php-sqlite3 php-gd php-xml php-mbstring php-curl curl ca-certificates
W=/var/www/html/drupal; V=10.6.15; mkdir -p $W   # php itself may be there without its modules
curl -sf -m 60 "https://ftp.drupal.org/files/projects/drupal-$V.tar.gz" | tar -xz -C $W --strip-components=1 2>/dev/null
[[ -f $W/core/scripts/drupal ]] || { echo "SKIP drupal-$V.tar.gz could not be fetched"; exit 0; }
trap 'kill ${WEB:-} 2>/dev/null; apps_stop; rm -rf "$HW"' EXIT
OS=linux; D=$W/sites/default; C=$D/settings.php; chown -R www-data $W/sites
apps_env linux web-content; apps_conf 'REQUIRED_SERVICES=(drupal nginx)'; app_run --audit
eq "a site nobody set up is reported" 1 "$(has "$W has no settings.php")"
(cd $W && su -s /bin/bash www-data -c 'php -d memory_limit=512M core/scripts/drupal install minimal --site-name Site') >"$HW/inst" 2>&1
[[ -s $C ]] || { echo "SKIP Drupal could not be set up: $(tail -3 "$HW/inst")"; exit 0; }
su -s /bin/bash www-data -c "cd $W && exec php -d memory_limit=512M -S 127.0.0.1:8099 -t $W $W/.ht.router.php" >"$HW/web.log" 2>&1 </dev/null & WEB=$!; sleep 1
code() { curl -s -m 40 -o "$HW/page" -w '%{http_code}' "http://127.0.0.1:8099/$1"; }

cp $C "$HW/stock"; app_cycle $C
eq "the installer's own settings stay" "" "$(diff "$HW/stock" $C)"; eq "read-only and private" "440 www-data" "$(mode $C | cut -d: -f1)"
eq "the site answers" 200 "$(code user/login)"
chmod 644 $C
cat >>$C <<'E'
$settings['update_free_access'] = TRUE;
$settings['rebuild_access'] = TRUE;
$settings['container_yamls'][] = DRUPAL_ROOT . '/sites/development.services.yml';
$config['system.logging']['error_level'] = 'verbose';
E
sed 's/^\( *\)debug: false/\1debug: true/' $D/default.services.yml >$D/services.yml; chown www-data $D/services.yml
sleep 3   # PHP looks at a changed file again after two seconds
eq "weak: update.php answers strangers" 200 "$(code update.php)"
app_cycle $C $D/services.yml; rm -rf $D/files/php; sleep 3
eq "the site still answers with its login" "200 1" "$(code user/login) $(grep -c 'name="pass"' "$HW/page")"
eq "update.php is closed" 403 "$(code update.php)"
eq "no template notes in the page" 0 "$(code user/login >/dev/null; grep -c 'THEME DEBUG' "$HW/page")"
eq "services.yml: debug off" "0 2" "$(grep -c '^ *debug: true' $D/services.yml) $(grep -c '^ *debug: false' $D/services.yml)"
eq "open host names are reported" 1 "$(has 'the site answers to every host name')"
apps_conf 'DRUPAL_HOSTS=(www.example.com 127.0.0.1)'; app_run --apply; sleep 3
eq "DRUPAL_HOSTS: its own names, no others" "200 400" "$(code user/login) $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example.net' http://127.0.0.1:8099/user/login)"
apps_end
