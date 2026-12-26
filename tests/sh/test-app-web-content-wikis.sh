#!/usr/bin/env bash
# lib/apps/web-content.sh on settings files written here, as Linux and as FreeBSD: MediaWiki and DokuWiki.
# The real programs are in test-app-web-content-real-*.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need php php-cli
id www >/dev/null 2>&1 || useradd -r www; id www-data >/dev/null 2>&1 || useradd -r www-data; id editor >/dev/null 2>&1 || useradd -m -u 1400 editor
val() { php -n -r 'error_reporting(0); define("MEDIAWIKI", 1); $i = 0; $app_root = "/x"; $site_path = "y"; include $argv[1]; echo json_encode(eval("return " . $argv[2] . ";"), JSON_UNESCAPED_SLASHES);' "$1" "$2"; }   # FILE EXPRESSION: what PHP sees
logs() { cat "$OUT" "$LOG" "$HW/audit" | grep -cE "$1"; }

for sys in linux freebsd; do
  R=/var/www/html; A=www-data; [[ $sys == freebsd ]] && { R=/usr/local/www; A=www; }
  rm -rf /var/www /usr/local/www; mkdir -p $R

  # ---------- MediaWiki ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(mediawiki)'
  W=$R/wiki; C=$W/LocalSettings.php; mkdir -p $W/includes
  cat >$C <<'E'
<?php
if ( !defined( 'MEDIAWIKI' ) ) {
	exit;
}
$wgSitename = "Wiki";
$wgServer = "http://wiki.example.com";
$wgDBtype = "mysql";
$wgDBuser = "wiki";
$wgDBpassword = "Truhe-Wolke-88-Dachs";
$wgEnableUploads = true;
$wgSecretKey = "changeme";
$wgUpgradeKey = "b00ff3e5587c7984";
$wgShowExceptionDetails = true; # for now
$wgDebugLogFile = "/var/www/debug.log";
$wgRawHtml = true;
$wgFileExtensions[] = 'pdf';
$wgFileExtensions[] = 'php';
$wgProhibitedFileExtensions = [];
$wgVerifyMimeType = false;
$wgGroupPermissions['*']['userrights'] = true;
$wgGroupPermissions["*"]["upload"] = true;
$wgGroupPermissions['user']['editinterface'] = true;
$wgGroupPermissions['user']['delete'] = true;
$wgGroupPermissions['sysop']['userrights'] = true;
$wgGroupsAddToSelf['user'] = [ 'sysop' ];
$wgPasswordDefault = 'A';
$wgPasswordPolicy['policies']['default']['MinimalPasswordLength'] = 1;
$wgPasswordPolicy['policies']['sysop']['MinimalPasswordLength'] = 3;
$wgCookieSecure = false;
E
  chmod 644 $C; app_cycle $C
  eq "mw: no debugging, no raw HTML" "[false,false,null]" "$(val $C '[$wgShowExceptionDetails,$wgRawHtml,$wgDebugLogFile]')"
  eq "mw: uploads on, but no programs" '[true,["pdf"],true,null]' "$(val $C '[$wgEnableUploads,$wgFileExtensions,$wgVerifyMimeType,$wgProhibitedFileExtensions]')"
  eq "mw: rights of strangers and members" "[false,false,false,true,true]" "$(val $C '[$wgGroupPermissions["*"]["userrights"],$wgGroupPermissions["*"]["upload"],$wgGroupPermissions["user"]["editinterface"],$wgGroupPermissions["user"]["delete"],$wgGroupPermissions["sysop"]["userrights"]]')"
  eq "mw: nobody promotes himself" null "$(val $C '$wgGroupsAddToSelf')"
  eq "mw: passwords, cookies" '["pbkdf2",8,"detect"]' "$(val $C '[$wgPasswordDefault,$wgPasswordPolicy["policies"]["default"]["MinimalPasswordLength"],$wgCookieSecure]')"
  eq "mw: administrators need longer ones" 10 "$(val $C '$wgPasswordPolicy["policies"]["sysop"]["MinimalPasswordLength"]')"
  eq "mw: sign-up is only reported" "1 null" "$(has 'anybody can make an account') $(val $C '$wgGroupPermissions["*"]["createaccount"]')"
  eq "mw: new secret, good upgrade key stays" '[64,"b00ff3e5587c7984"]' "$(val $C '[strlen($wgSecretKey),$wgUpgradeKey]')"
  eq "mw: editing without an account is only reported" "1 null" "$(has 'everybody can edit pages without an account') $(val $C '$wgGroupPermissions["*"]["edit"]')"
  eq "mw: private" "640 root:$A" "$(mode $C)"; eq "mw: no password or key shown" 0 "$(logs "Truhe-Wolke|$(val $C '$wgSecretKey' | tr -d '"')")"
  apps_conf 'WIKI_ANON_EDIT="no"' 'WEB_SIGNUP="no"'; app_run --apply; eq "mw: WIKI_ANON_EDIT=no" "false 0" "$(val $C '$wgGroupPermissions["*"]["edit"]') $(has 'without an account - set')"
  eq "mw: WEB_SIGNUP=no" "false 0" "$(val $C '$wgGroupPermissions["*"]["createaccount"]') $(has 'anybody can make an account')"
  sed -i "s/\['\*'\]\['edit'\] = false/['*']['edit'] = true/; s/\[\"upload\"\] = false/[\"upload\"] = true/; s/\['createaccount'\] = false/['createaccount'] = true/" $C; apps_conf 'WIKI_ANON_EDIT="yes"' 'WEB_SIGNUP="yes"'; app_run --apply
  eq "mw: sign-up of the README stays" "true 0" "$(val $C '$wgGroupPermissions["*"]["createaccount"]') $(has 'anybody can make an account')"
  eq "mw: an open wiki of the README stays open" "[true,true]" "$(val $C '[$wgGroupPermissions["*"]["edit"],$wgGroupPermissions["*"]["upload"]]')"
  rm -rf $W

  # ---------- DokuWiki ----------
  apps_env $sys web-content; apps_conf 'REQUIRED_SERVICES=(dokuwiki)'
  W=$R/dokuwiki; D=$W/conf; C=$D/local.php; mkdir -p $D; echo '<?php' >$W/doku.php
  printf "<?php\n\$conf['useacl']      = 0;                //lists\n\$conf['superuser']   = '!!not set!!';\n\$conf['passcrypt']   = 'smd5';\n\$conf['allowdebug']  = 0;\n\$conf['defaultgroup']= 'user';\n\$conf['dmode'] = 0755;\n" >$D/dokuwiki.php
  printf "<?php\n\$conf['title'] = 'Wiki';\n\$conf['superuser'] = '@admin,@user';\n\$conf['phpok'] = 1;\n\$conf['allowdebug'] = 1;\n\$conf['dmode'] = 0777;\n" >$C
  printf '# acl.auth.php\n# <?php exit()?>\n*               @ALL          16\nstaff:*  @user  8\n' >$D/acl.auth.php
  printf '# users.auth.php\n# <?php exit()?>\nboss:%s:Boss:boss@example.com:admin,user\nanna:%s:Anna:anna@example.com:user\n' "$(printf changeme | md5sum | cut -c1-32)" "$(printf j4-Truhe-Wolke-88 | md5sum | cut -c1-32)" >$D/users.auth.php
  printf '# own types\nodt  !application/vnd.oasis.opendocument.text\nphp text/plain\nhtml !text/html\njs   text/javascript\n' >$D/mime.local.conf
  chown $A $D/*; chmod 664 $D/*; b=$(cat $D/dokuwiki.php $D/users.auth.php); app_cycle $C $D/acl.auth.php $D/users.auth.php $D/dokuwiki.php
  eq "dw: debugging and PHP in pages off, lists on" '["0","0","1","bcrypt","493","Wiki"]' "$(val $C 'array_map("strval", [$conf["phpok"],$conf["allowdebug"],$conf["useacl"],$conf["passcrypt"],$conf["dmode"],$conf["title"]])')"
  eq "dw: only administrators administer" '"@admin"' "$(val $C '$conf["superuser"]')"
  eq "dw: strangers neither upload nor delete, members still do" "* @ALL 4|* @user 16|staff:* @user 8" "$(grep -v '^#' $D/acl.auth.php | awk '{$1=$1; print}' | paste -sd'|' -)"
  eq "dw: the defaults and the users stay" "$b" "$(cat $D/dokuwiki.php $D/users.auth.php)"
  eq "dw: private, the wiki still writes them" "660 $A 660 $A" "$(mode $D/users.auth.php | cut -d: -f1) $(mode $D/acl.auth.php | cut -d: -f1)"
  eq "dw: sample password reported, the good one not" 1 "$(has 'well-known password ('$D'/users.auth.php): boss -')"
  eq "dw: no programs as uploads, downloads stay" "odt html" "$(awk '!/^#/ { print $1 }' $D/mime.local.conf | paste -sd' ' -)"; eq "dw: sign-up is reported" 1 "$(has 'anybody can make an account')"
  sed -i "\$a \$conf['disableactions'] = 'rss';" $C; apps_conf 'WEB_SIGNUP="no"'; app_run --apply; app_run --apply; eq "dw: WEB_SIGNUP=no" '"rss,register" 0' "$(val $C '$conf["disableactions"]') $(has 'anybody can make an account')"
  apps_conf 'WIKI_ANON_EDIT="no"'; app_run --apply; eq "dw: WIKI_ANON_EDIT=no" "@ALL 1" "$(awk '$2 == "@ALL" { print $2, $3 }' $D/acl.auth.php)"
  rm -f $D/users.auth.php; sed -i '/useacl/d' $C; app_run --apply; eq "dw: lists without users are not turned on" "1 0" "$(has 'no access lists (useacl) and no users') $(grep -c useacl $C)"
  rm -rf $W

done
apps_end
