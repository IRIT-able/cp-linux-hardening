#!/usr/bin/env bash
# lib/apps/directory.sh, the web front ends LDAP Account Manager and phpLDAPadmin with the files of their packages; PHP reads the
# result, and LAM's own code checks the new password. FreeBSD's LAM writes JSON: tested with a file of that form.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need /usr/share/ldap-account-manager/lib/config.inc ldap-account-manager phpldapadmin php-cli openssl
M=/etc/ldap-account-manager/config.cfg; L=/var/lib/ldap-account-manager/config/lam.conf; A=/etc/ldap-account-manager/apache.conf; P=/etc/phpldapadmin/config.php
cp -L $M "$HW/m"; cp $L "$HW/l"; cp $A "$HW/a"; cp -p $P "$HW/p"
known() { # FILE KEY PASSWORD: the way LAM compares it
  php -r '$v = ""; $t = file_get_contents($argv[1]); $j = json_decode($t, true); if ($j) $v = $j[$argv[2]]; else foreach (explode("\n", $t) as $l) if (stripos($l, $argv[2] . ": ") === 0) $v = trim(substr($l, strlen($argv[2]) + 2));
    if (strpos($v, "{SSHA}") !== 0) { echo $v === $argv[3] ? 1 : 0; exit; } $p = explode(" ", substr($v, 6)); echo "{SSHA}" . base64_encode(hex2bin(sha1($argv[3] . base64_decode($p[1])))) . " " . $p[1] === $v ? 1 : 0;' "$1" "$2" "$3"; }
saved() { sed -n 's/.*lam-configuration://p' "$HW/state/cp-state/generated-passwords.txt" | tail -1; }
pla() { # FILE SERVER GROUP/NAME...: settings the way PHP reads them
  php -r 'class S { public $v = []; public $i = 0; function newServer($t) { $this->i++; } function setValue($a, $b, $c) { $this->v[$this->i][$a][$b] = $c; } } $config = new stdClass; $config->custom = new stdClass; foreach (["debug","session","appearance","jpeg","password","commands","confirm","modify_member"] as $k) $config->custom->$k = []; if (!defined("DEBUG_ENABLED")) define("DEBUG_ENABLED", 0);
    foreach (["TMPDIR"] as $x) if (!defined($x)) define($x, "/tmp"); $s = preg_replace(["/new Datastore\(\)/i"], ["new S()"], file_get_contents($argv[1])); eval("?>" . $s); $r = $servers->v[$argv[2]] ?? []; foreach (array_slice($argv, 3) as $k) { [$a, $b] = explode("/", $k); $x = $r[$a][$b] ?? "unset"; echo var_export($x, true), " "; }' "$@" 2>/dev/null; }

# ---------- LDAP Account Manager ----------
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(apache2)' 'REQUIRED_PACKAGES=(ldap-account-manager)'
eq "the package's passwords are \"lam\"" "1 1" "$(known $M password lam) $(known $L Passwd lam)"
printf 'sessionTimeout: 0\nerrorReporting: all\n' >>$M; sed -i 's/^logLevel: .*/logLevel: 0/; s/^logDestination: .*/logDestination: NONE/' $M; chmod 644 $M $L
sed -i '/<Directory \/var\/lib\/ldap-account-manager\/config>/,/<\/Directory>/s/denied/granted/' $A
app_cycle $M $L $A
new=$(saved); eq "new password, the same for both, kept for the player" "24 1 1 0 0" "${#new} $(known $M password "$new") $(known $L Passwd "$new") $(known $M password lam) $(known $L Passwd lam)"
eq "password not shown" 0 "$(cat "$OUT" "$LOG" | grep -cF "$new")"
eq "settings" "4 SYSLOG 30 default" "$(app_v logLevel $M) $(app_v logDestination $M) $(app_v sessionTimeout $M) $(app_v errorReporting $M)"
eq "private, LAM can still save" "600 www-data" "$(mode $M | sed 's/^640/600/; s/:.*//')"
eq "settings folder is not served, the pages are" "$(grep -c denied "$HW/a") $(grep -c granted "$HW/a")" "$(grep -c denied $A) $(grep -c granted $A)"
eq "the rest of the profile stays" "$(grep -v '^Passwd' "$HW/l" | md5sum)" "$(grep -v '^Passwd' $L | md5sum)"
apps_conf 'LAM_PASSWORD="Neue-Kiste-12"'; app_cycle $M $L; eq "LAM_PASSWORD" "1 1 0" "$(known $M password Neue-Kiste-12) $(known $L Passwd Neue-Kiste-12) $(cat "$OUT" "$LOG" | grep -c Neue-Kiste)"

apps_env freebsd directory; apps_conf 'REQUIRED_PACKAGES=(ldap-account-manager)'; W=/usr/local/www/lam; mkdir -p $W/lib $W/config; : >$W/lib/config.inc; id www >/dev/null 2>&1 || useradd -r www
app_run --apply; eq "FreeBSD: not set up yet is reported" 1 "$(has 'whoever opens its page first')"
printf '{\n  "password": "lam",\n  "default": "lam",\n  "sessionTimeout": "300",\n  "logLevel": "0",\n  "logDestination": "SYSLOG",\n  "passwordMinLength": "0",\n  "errorReporting": "all"\n}\n' >$W/config/config.cfg
printf '{\n  "ServerURL": "ldap:\\/\\/ldap.example.test:389",\n  "useTLS": "no",\n  "Passwd": "%s",\n  "scriptPath": ""\n}\n' "$(sed -n 's/^password: //p' "$HW/m" | sed 's,/,\\/,g')" >$W/config/lam.conf; chown www $W/config/*; chmod 644 $W/config/*
app_cycle $W/config/config.cfg $W/config/lam.conf; new=$(saved)
eq "FreeBSD: JSON" "1 1 30 4 10 default" "$(known $W/config/config.cfg password "$new") $(known $W/config/lam.conf Passwd "$new") $(php -r '$j = json_decode(file_get_contents($argv[1])); echo "$j->sessionTimeout $j->logLevel $j->passwordMinLength $j->errorReporting";' $W/config/config.cfg)"
eq "FreeBSD: open connection to another machine is reported" 1 "$(has 'passwords go to ldap://ldap.example.test:389 unencrypted')"
rm -f $W/lib/config.inc

# ---------- phpLDAPadmin ----------
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(phpldapadmin)'
app_cycle $P; eq "stock: signs in by session, not anonymously" "'session' false 'ssha' " "$(pla $P 1 login/auth_type login/anon_bind appearance/pla_password_hash)"
eq "stock: only two lines more" "2 0" "$(diff "$HW/p" $P | grep -c '^>') $(diff "$HW/p" $P | grep -c '^<')"; eq "still private" "640 root:www-data" "$(mode $P)"
sed -e "s/setValue('login','auth_type','session')/setValue('login','auth_type','config')/; s/^\/\/ \(\$servers->setValue('login','bind_pass',\)''/\1'Kiste-Zange-77'/; s/^\/\/ \(\$servers->setValue('login','anon_bind',true)\)/\1/; s/^#  \(\$config->custom->debug\)/\1/" "$HW/p" >$P
printf '%s\n' "\$servers->newServer('ldap_pla');" "\$servers->setValue('server','host','192.0.2.9');" "\$servers->setValue('login','attr','uid');" "\$servers->setValue('login','bind_id','cn=reader,dc=example,dc=test');" "\$servers->setValue('login','bind_pass','Regen-Tonne-31');" "\$servers->setValue('appearance','pla_password_hash','clear');" "\$config->custom->appearance['show_clear_password'] = true;" >"$HW/more"
if grep -q '?>' $P; then sed -i "/^?>/{
r $HW/more
}" $P; awk '/^\?>/ { next } { print }' $P >"$HW/x"; cat "$HW/x" >$P; else cat "$HW/more" >>$P; fi
chmod 644 $P; eq "before: no sign-in needed" "'config' 'Kiste-Zange-77' true " "$(pla $P 1 login/auth_type login/bind_pass login/anon_bind)"
app_cycle $P
eq "server 1: everybody signs in, the password is out of the file" "'session' 'unset' false " "$(pla $P 1 login/auth_type login/bind_pass login/anon_bind)"
eq "server 2: the account that looks up names stays" "'Regen-Tonne-31' false 'ssha' '192.0.2.9' " "$(pla $P 2 login/bind_pass login/anon_bind appearance/pla_password_hash server/host)"
eq "no debug output, no clear passwords" "0 1" "$(grep -c '^\$config->custom->debug' $P) $(grep -c "^\$config->custom->appearance\['show_clear_password'\] = false" $P)"
eq "PHP accepts it, private, password not shown" "0 640 0" "$(php -l $P >/dev/null 2>&1; echo $?) $(/usr/bin/stat -c %a $P) $(cat "$OUT" "$LOG" | grep -cE 'Kiste|Regen')"
apps_conf 'PHPLDAPADMIN_ANONYMOUS="yes"'; cp -p "$HW/p" $P; app_run --apply; eq "option: use without a login stays" "'unset' " "$(pla $P 1 login/anon_bind)"
apps_env linux directory; app_run --audit; eq "not required: not reviewed" "1 1" "$(has 'phpLDAPadmin is installed but not in') $(has 'LDAP Account Manager is installed but not in')"
apps_end
