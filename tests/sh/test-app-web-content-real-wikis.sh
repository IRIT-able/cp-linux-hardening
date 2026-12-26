#!/usr/bin/env bash
# lib/apps/web-content.sh with the packages mediawiki and dokuwiki: the settings the programs themselves write need next to
# nothing; weak ones are repaired, and the wikis then answer over HTTP and give strangers no more than they should.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /usr/share/mediawiki/index.php --no-install-recommends mediawiki dokuwiki php-cli php-sqlite3 curl
web() { # FOLDER [URL PATH]: PHP's own web server as www-data
  [[ -n ${WEB:-} ]] && { kill "$WEB"; wait "$WEB"; } 2>/dev/null
  su -s /bin/bash www-data -c "exec php -S 127.0.0.1:8099 -t $1" >"$HW/web.log" 2>&1 </dev/null & WEB=$!
  local i; for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.3; done; }
get() { curl -s -m 20 "http://127.0.0.1:8099/$1"; }
trap '[[ -n ${WEB:-} ]] && kill $WEB 2>/dev/null; apps_stop; rm -rf "$HW"' EXIT
OS=linux

# ---------- MediaWiki ----------
M=/usr/share/mediawiki; C=/etc/mediawiki/LocalSettings.php; mkdir -p /var/lib/wikidb; pw=j4-Truhe-Wolke-88
php $M/maintenance/install.php --dbtype sqlite --dbpath /var/lib/wikidb --confpath /etc/mediawiki --scriptpath "" --server http://127.0.0.1:8099 --pass $pw Wiki Boss >"$HW/inst" 2>&1
[[ -s $C ]] || { echo "SKIP MediaWiki could not be set up: $(tail -2 "$HW/inst")"; exit 0; }
chown -R www-data /var/lib/wikidb; cp $C "$HW/stock"
rights() { get "api.php?action=query&meta=userinfo&uiprop=rights&format=json" | grep -oE '"(userrights|upload|editinterface|read|edit)"' | sort | tr -d '"\n' | sed 's/$/ /'; }
apps_env linux web-content; apps_conf 'REQUIRED_SERVICES=(mediawiki)'
chmod 644 $C; app_cycle $C
eq "MediaWiki: the installer's own settings stay" "" "$(diff "$HW/stock" $C)"; eq "MediaWiki: they are private" "640 root:www-data" "$(mode $C)"
web /var/lib/mediawiki; eq "MediaWiki answers" 1 "$(get 'index.php/Main_Page' | grep -c '<title>.*Wiki')"
cat >>$C <<'E'
$wgShowExceptionDetails = true;
$wgRawHtml = true;
$wgSecretKey = "secret";
$wgEnableUploads = true;
$wgFileExtensions[] = 'php';
$wgProhibitedFileExtensions = [];
$wgFileBlacklist = [];
$wgGroupPermissions['*']['userrights'] = true;
$wgGroupPermissions['*']['upload'] = true;
$wgGroupPermissions['*']['editinterface'] = true;
$wgGroupPermissions['*']['edit'] = false;
E
chmod 644 $C; web /var/lib/mediawiki; eq "MediaWiki, weak: strangers administer" "editinterfacereaduploaduserrights " "$(rights)"
app_cycle $C; web /var/lib/mediawiki
eq "MediaWiki: strangers only read, as the wiki was set up" "read " "$(rights)"
eq "MediaWiki still answers" 1 "$(get 'index.php/Main_Page' | grep -c '<title>.*Wiki')"
conf() { php $M/maintenance/getConfiguration.php --conf $C --format json --settings "$1" 2>/dev/null; }
eq "MediaWiki itself sees them" '{"wgEnableUploads":true,"wgRawHtml":false}' "$(conf 'wgRawHtml wgEnableUploads')"
eq "MediaWiki: no error details" 1 "$(grep -c '^$wgShowExceptionDetails = false;' $C)"   # its command line always shows them
eq "MediaWiki: php is no upload type" "0 0" "$(conf wgFileExtensions | grep -c '"php"') $(grep -cE '^\$wg(ProhibitedFileExtensions|FileBlacklist)' $C)"
tok=$(curl -s -c "$HW/jar" "http://127.0.0.1:8099/api.php?action=query&meta=tokens&type=login&format=json" | grep -oE '"logintoken":"[^"]*"' | cut -d'"' -f4 | sed 's/\\\\/\\/g')
eq "MediaWiki: its administrator signs in" 1 "$(curl -s -b "$HW/jar" -c "$HW/jar" --data-urlencode lgname=Boss --data-urlencode lgpassword=$pw --data-urlencode "lgtoken=$tok" 'http://127.0.0.1:8099/api.php?action=login&format=json' | grep -c '"result":"Success"')"

# ---------- DokuWiki ----------
D=/etc/dokuwiki; C=$D/local.php; A=/var/lib/dokuwiki/acl/acl.auth.php; U=/var/lib/dokuwiki/acl/users.auth.php
apps_env linux web-content; apps_conf 'REQUIRED_SERVICES=(dokuwiki)'; cp -p $C "$HW/dw"; cp -p $A "$HW/acl"
app_cycle $C $A $U $D/dokuwiki.php
eq "DokuWiki, stock: at most the password format is added" "" "$(diff "$HW/dw" $C | grep '^[<>]' | grep -v passcrypt)"; eq "DokuWiki, stock: access lists stay" "" "$(diff "$HW/acl" $A)"
eq "DokuWiki: the package's sample password is found" 1 "$(has 'well-known password')"
web /usr/share/dokuwiki; get 'doku.php?id=start' >/dev/null
# Ubuntu 22.04's package is older than its PHP 8.1 and does not run on it, with any settings: only the files are checked there.
RUNS=1; grep -q 'PHP Fatal error: .*/usr/share/dokuwiki/inc/' "$HW/web.log" && { RUNS=0; echo "SKIP the DokuWiki pages: this package does not run on $(php -r 'echo "PHP ", PHP_VERSION;')"; }
page() { if (( RUNS )); then eq "$1" "$2" "$(get "$3" | grep -c "$4")"; fi; }   # NAME WANT URL PATTERN
page "DokuWiki answers" 1 'doku.php?id=start' '<title>'; page "DokuWiki: strangers do not edit" 0 'doku.php?id=new&do=edit' 'name="do\[save\]"'
printf "\$conf['phpok'] = 1;\n\$conf['htmlok'] = 1;\n\$conf['allowdebug'] = 1;\n\$conf['useacl'] = 0;\n" >>$C; printf '*\t@ALL\t16\n' >>$A
web /usr/share/dokuwiki; page "DokuWiki, weak: strangers edit" 1 'doku.php?id=new&do=edit' 'name="do\[save\]"'
sed -i '/@ALL *1$/d' $A; apps_conf 'WIKI_ANON_EDIT="no"'; app_cycle $C $A $U; web /usr/share/dokuwiki
page "DokuWiki still answers" 1 'doku.php?id=start' '<title>'; page "DokuWiki: strangers do not edit any more" 0 'doku.php?id=new&do=edit' 'name="do\[save\]"'
page "DokuWiki: no debug page" 0 'doku.php?do=debug' 'PHP Version\|phpversion'
eq "DokuWiki: PHP and HTML in pages off" "0 0" "$(php -r 'error_reporting(0); include "/etc/dokuwiki/local.php"; echo (int)$conf["phpok"], " ", (int)$conf["htmlok"];')"
apps_end
