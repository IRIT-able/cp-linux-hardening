#!/usr/bin/env bash
# lib/apps/web-content.sh with the packages phpmyadmin, adminer and roundcube: their stock settings need next to nothing, weak
# ones are repaired, and the login pages come up over HTTP afterwards.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /usr/share/phpmyadmin/index.php --no-install-recommends phpmyadmin adminer roundcube-core roundcube-sqlite3 php-cli php-sqlite3 curl
web() { # FOLDER
  [[ -n ${WEB:-} ]] && { kill "$WEB"; wait "$WEB"; } 2>/dev/null
  su -s /bin/bash www-data -c "exec php -S 127.0.0.1:8099 -t $1" >"$HW/web.log" 2>&1 </dev/null & WEB=$!
  local i; for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.3; done; }
get() { curl -sL -m 30 "http://127.0.0.1:8099/$1"; }
trap 'kill ${WEB:-} 2>/dev/null; apps_stop; rm -rf "$HW"' EXIT
OS=linux

# ---------- phpMyAdmin ----------
C=/etc/phpmyadmin/config.inc.php; N=/etc/phpmyadmin/conf.d/site.php; cp $C "$HW/pma"
apps_env linux web-content; apps_conf 'REQUIRED_SERVICES=(phpmyadmin)'; chmod 644 $C
app_cycle $C /var/lib/phpmyadmin/blowfish_secret.inc.php; eq "phpMyAdmin, stock: settings stay" "" "$(diff "$HW/pma" $C)"; eq "phpMyAdmin, stock: private" "640 root:www-data" "$(mode $C)"
web /usr/share/phpmyadmin; eq "phpMyAdmin asks for a login" 1 "$(get index.php | grep -c 'name="pma_username"' | sed 's/[1-9][0-9]*/1/')"
cat >$N <<'E'
<?php
$cfg['Servers'][1]['auth_type'] = 'config';
$cfg['Servers'][1]['user'] = 'root';
$cfg['Servers'][1]['password'] = '';
$cfg['Servers'][1]['AllowNoPassword'] = true;
$cfg['AllowArbitraryServer'] = true;
$cfg['blowfish_secret'] = 'abc';
$cfg['ShowPhpInfo'] = true;
E
chmod 644 $N; web /usr/share/phpmyadmin; eq "phpMyAdmin, weak: no login asked" 0 "$(get index.php | grep -c 'name="pma_username"')"
app_cycle $C $N; web /usr/share/phpmyadmin; get index.php >"$HW/page"
eq "phpMyAdmin asks for a login again" 1 "$(grep -c 'name="pma_username"' "$HW/page" | sed 's/[1-9][0-9]*/1/')"; eq "phpMyAdmin: no field for another server" 0 "$(grep -c 'name="pma_servername"' "$HW/page")"
eq "phpMyAdmin has nothing to say about its key" 0 "$(grep -ciE 'blowfish_secret|secret passphrase' "$HW/page")"
eq "phpMyAdmin: files in conf.d private too" "640 root:www-data" "$(mode $N)"
apps_conf 'PHPMYADMIN_ALLOW_ROOT="no"'; app_run --apply; app_run --apply
eq "phpMyAdmin: AllowRoot belongs to a server of its own list" 1 "$(php -r 'error_reporting(0); include $argv[1]; $n = 0; foreach ($cfg["Servers"] as $s) $n += isset($s["auth_type"]) || isset($s["host"]) || isset($s["user"]) ? 0 : 1; echo $n ? "stray server" : (int)($cfg["Servers"][1]["AllowRoot"] === false);' $C)"

# ---------- Adminer ----------
A=/etc/adminer/conf.php; eq "Adminer, stock: nothing to do" 1 "$(has "$A: Adminer's settings need no change")"
sed -i 's,^\( *\)//new AdminerLoginServers(\[,\1new AdminerLoginPasswordLess(password_hash("YOUR_PASSWORD_HERE"\, PASSWORD_DEFAULT)),;' $A; app_run --audit
eq "Adminer: the plugin's sample password is reported" 1 "$(has 'sample password of the plugin')"

# ---------- Roundcube ----------
R=/var/lib/roundcube; C=/etc/roundcube/config.inc.php; P=$R/public_html; [[ -d $P ]] || P=$R
mkdir -p /var/lib/rcdb; cat >>$C <<'E'
$config['db_dsnw'] = 'sqlite:////var/lib/rcdb/mail.db?mode=0640';
E
s=$(ls -d /usr/share/roundcube/SQL /usr/share/dbconfig-common/data/roundcube/install/sqlite3 2>/dev/null | tail -1); [[ -d $s ]] && s=$s/sqlite.initial.sql
php -r '$d = new PDO("sqlite:/var/lib/rcdb/mail.db"); $d->exec(file_get_contents($argv[1]));' "$s"; chown -R www-data /var/lib/rcdb
cp $C "$HW/rc"; apps_env linux web-content; apps_conf 'REQUIRED_SERVICES=(roundcube)'; chmod 644 $C
app_cycle $C; eq "Roundcube, stock: only the login log is added" "> \$config['log_logins'] = true;" "$(diff "$HW/rc" $C | grep '^[<>]')"; eq "Roundcube: private" "640 root:www-data" "$(mode $C)"
web $P; eq "Roundcube shows its login" 1 "$(get '' | grep -c 'name="_user"')"
printf "\$config['enable_installer'] = true;\n\$config['des_key'] = 'rcmail-!24ByteDESkey*Str';\n\$config['smtp_debug'] = true;\n\$config['x_frame_options'] = false;\n" >>$C
app_cycle $C; web $P; get '' >"$HW/page"
eq "Roundcube still shows its login" 1 "$(grep -c 'name="_user"' "$HW/page")"; eq "Roundcube sends its frame rule" 1 "$(curl -sI http://127.0.0.1:8099/ | grep -ci '^x-frame-options: sameorigin')"
tok=$(curl -s -c "$HW/jar" http://127.0.0.1:8099/ | grep -oE 'name="_token" value="[^"]*"' | cut -d'"' -f4)
curl -s -b "$HW/jar" -o /dev/null -d "_token=$tok&_task=login&_action=login&_user=anna&_pass=Wolke-Truhe-7" 'http://127.0.0.1:8099/?_task=login'
eq "Roundcube logs a failed login, without the password" "1 0" "$(cat /var/log/roundcube/userlogins* 2>/dev/null | grep -c anna) $(cat /var/log/roundcube/* 2>/dev/null | grep -c Wolke-Truhe)"
apps_end
