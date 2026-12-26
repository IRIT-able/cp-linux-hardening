#!/usr/bin/env bash
# lib/apps/directory.sh, OpenLDAP with the real slapd: weak cn=config folders (Debian's way) and a weak slapd.conf (FreeBSD's way) are
# repaired, slapd accepts and starts with them, and an LDAP client sees the difference: no writing and no password hashes
# without a login, while reading, logging in and changing one's own password work as before.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need slapd slapd ldap-utils openssl
id ldap >/dev/null 2>&1 || useradd -r ldap
B=dc=example,dc=test; URL=ldap://127.0.0.1; H=/etc/ldap/slapd.d; DB=/var/lib/ldap; BDB=/var/db/openldap-data
tree() { printf 'dn: %s\nobjectClass: dcObject\nobjectClass: organization\ndc: example\no: Example\n\ndn: uid=anna,%s\nobjectClass: inetOrgPerson\nuid: anna\ncn: Anna\nsn: A\nuserPassword: Truhe-Wolke-88\n\ndn: uid=sync,%s\nobjectClass: inetOrgPerson\nuid: sync\ncn: Sync\nsn: S\nuserPassword: Regen-Tonne-31\n' $B $B $B; }
search() { ldapsearch -x -LLL -o ldif-wrap=no -H $URL -b $B "$@" 2>&1; }
write() { printf 'dn: uid=anna,%s\nchangetype: modify\nreplace: description\ndescription: %s\n' $B "$1" | ldapmodify -x -H $URL "${@:2}" >/dev/null 2>&1; echo $?; }
denied() { [[ $(write "$@") == 0 ]] && echo 0 || echo 1; }
hashes() { search "$@" userPassword | grep -c '^userPassword'; }
run_slapd() { # options
  svc slapd 389; svc_hook slapd "slapd -h 'ldap://127.0.0.1/ ldapi:///' $1 -d 0 & echo \$! >\$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10; do sleep 0.3; ldapsearch -x -H $URL -b '' -s base >/dev/null 2>&1; [ \$? = 255 ] || break; done; kill -0 \$!"; "$FAKE/svc-do" restart slapd; : >"$SD/calls"; }
runs_as() { ps -o user= -p "$(cat "$SD/pid/slapd")"; }
checks() { # administrator password: what a client sees after the repair
  local a=(-D "uid=anna,$B" -w Truhe-Wolke-88)
  eq "reading without a login still works" 1 "$(search uid=anna cn | grep -c '^cn: Anna')"
  eq "no hashes and no writing without a login" "0 1" "$(hashes) $(denied x)"
  eq "anna logs in, sees no foreign hash" "1 0" "$(search "${a[@]}" uid=anna cn | grep -c '^cn: Anna') $(hashes "${a[@]}" uid=sync)"
  eq "one account does not write into another" 1 "$(denied x -D "uid=sync,$B" -w Regen-Tonne-31)"
  eq "the administrator logs in as before and may write" 0 "$(write y -D "cn=admin,$B" -w "$1")"
  ldappasswd -x -H $URL "${a[@]}" -s Truhe-Wolke-89 "uid=anna,$B" >/dev/null 2>&1; eq "anna changes her own password" 0 $?
  eq "a name without a password is no login" 53 "$(ldapwhoami -x -H $URL -D "uid=anna,$B" -w '' >/dev/null 2>&1; echo $?)"
}
OS=linux; eq "stock settings are there" 1 "$(find "$H/cn=config.ldif" 2>/dev/null | wc -l)"
cp -a "$H" "$HW/stock"; cp -a /etc/default/slapd "$HW/default"

# ---------- the package's own settings: only logging is switched on ----------
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(slapd)'; run_slapd "-F $H -u openldap -g openldap"
app_cycle "$H"/cn=config.ldif "$H"/cn=config/*.ldif /etc/default/slapd
eq "stock: one setting" "1 1" "$(grep -c 'INFO.*OpenLDAP: /' "$OUT") $(grep -c '^olcLogLevel: stats' "$H/cn=config.ldif")"
eq "stock: checksum of the file is right" 0 "$(slaptest -u -F $H 2>&1 | grep -c checksum)"
eq "stock: the rest untouched" "" "$(diff -r "$HW/stock/cn=config" "$H/cn=config")"
eq "stock: reading without a login is reported" 1 "$(has 'answers without a login')"
apps_env linux directory; app_run --audit; eq "not required: not reviewed" 1 "$(has 'OpenLDAP is installed but not in REQUIRED_SERVICES')"

# ---------- a weak cn=config ----------
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(openldap)'
find "${H:?}" "${DB:?}" -mindepth 1 -delete
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=ldap.example.test -days 30 -keyout /etc/ldap/key.pem -out /etc/ldap/cert.pem 2>/dev/null; chmod 644 /etc/ldap/key.pem
cp -L /usr/lib/ldap/auditlog.so /usr/local/lib/extra.so
{ printf 'dn: cn=config\nobjectClass: olcGlobal\ncn: config\nolcPidFile: /run/slapd/slapd.pid\nolcLogLevel: none\nolcAllows: bind_v2 bind_anon_cred bind_anon_dn update_anon\nolcTLSCertificateFile: /etc/ldap/cert.pem\nolcTLSCertificateKeyFile: /etc/ldap/key.pem\n\n'
  printf 'dn: cn=module{0},cn=config\nobjectClass: olcModuleList\ncn: module{0}\nolcModulePath: /usr/lib/ldap\nolcModuleLoad: /usr/local/lib/extra.so\nolcModuleLoad: back_mdb\n\ndn: cn=schema,cn=config\nobjectClass: olcSchemaConfig\ncn: schema\n\n'
  for x in core cosine nis inetorgperson; do cat /etc/ldap/schema/$x.ldif; echo; done
  printf 'dn: olcDatabase={-1}frontend,cn=config\nobjectClass: olcDatabaseConfig\nobjectClass: olcFrontendConfig\nolcDatabase: {-1}frontend\nolcPasswordHash: {CLEARTEXT}\nolcAccess: to dn.exact="" by * read\nolcAccess: to * by * read\n\n'
  printf 'dn: olcDatabase={0}config,cn=config\nobjectClass: olcDatabaseConfig\nolcDatabase: {0}config\nolcAccess: to * by dn.exact=gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth manage by users manage by * break\n\n'
  printf 'dn: olcDatabase={1}mdb,cn=config\nobjectClass: olcDatabaseConfig\nobjectClass: olcMdbConfig\nolcDatabase: {1}mdb\nolcDbDirectory: /var/lib/ldap\nolcSuffix: %s\nolcRootDN: cn=admin,%s\nolcRootPW: Kiste-Zange-77\nolcAccess: to dn.subtree="ou=notes,%s" by users write by * read\nolcAccess: to * by dn.exact="uid=sync,%s" read by self write by users write by * write\n\ndn: olcDatabase={2}monitor,cn=config\nobjectClass: olcDatabaseConfig\nolcDatabase: {2}monitor\nolcAccess: to * by * read\n' $B $B $B $B
} >"$HW/weak.ldif"
slapadd -n0 -F $H -l "$HW/weak.ldif" >"$HW/slapadd" 2>&1 || cat "$HW/slapadd"; tree | slapadd -F $H -n1 2>&1 | grep -v 'progress'
chmod -R o+rX $H; sed -i 's/^SLAPD_USER=.*/SLAPD_USER=""/; s/^SLAPD_GROUP=.*/SLAPD_GROUP=""/' /etc/default/slapd
run_slapd "-F $H \$(sed -n 's/^SLAPD_USER=.\\([a-z][a-z]*\\).*/-u \\1/p' /etc/default/slapd)"
eq "before: anybody writes and reads hashes, as root" "0 2 root" "$(write a) $(hashes) $(runs_as)"
conf() { ldapsearch -x -LLL -H $URL -b 'olcDatabase={1}mdb,cn=config' olcRootPW 2>/dev/null | grep -c '^olcRootPW'; }; was=$(conf)
app_cycle "$H"/cn=config.ldif "$H"/cn=config/*.ldif /etc/default/slapd
checks Kiste-Zange-77
eq "sync still reads hashes" 2 "$(hashes -D "uid=sync,$B" -w Regen-Tonne-31)"
eq "before the repair the settings were open, now they are closed" "1 0" "$was $(conf)"
eq "runs as openldap" openldap "$(runs_as)"
eq "the module of no package is out, the other stays" "0 1" "$(grep -c extra.so "$H/cn=config/cn=module{0}.ldif") $(grep -c 'olcModuleLoad: {0}back_mdb' "$H/cn=config/cn=module{0}.ldif")"
eq "LDAPv2 stays, with a report" "bind_v2 1" "$(sed -n 's/^olcAllows: //p' $H/cn=config.ldif) $(has 'old protocol LDAPv2')"
eq "a narrow rule for all accounts is reported and stays" "1 1" "$(has 'every account that can log in may write: to dn.subtree="ou=notes') $(grep -c 'by users write' "$H/cn=config/olcDatabase={1}mdb.ldif")"
eq "TLS 1.1 refused, 1.2 accepted" "0 1" "$(for v in tls1_1 tls1_2; do openssl s_client -connect 127.0.0.1:389 -starttls ldap -$v -cipher 'DEFAULT@SECLEVEL=0' </dev/null 2>&1 | grep -cE '^ *Cipher *: *[A-Z]+.*-'; done | paste -sd' ')"
eq "files private" "0 640 root:openldap" "$(find $H/cn=config* -perm /007 | wc -l) $(mode /etc/ldap/key.pem)"
eq "slapd is content, checksums too" "0 0" "$(slaptest -u -F $H >/dev/null 2>&1; echo $?) $(slaptest -u -F $H 2>&1 | grep -c checksum)"
eq "no password shown" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -cE "Kiste|$(printf Kiste-Zange-77 | base64)")"

eq "the status database is open: reported" 1 "$(has 'the status database (cn=Monitor)')"
eq "whoever lost the general right to write is named" 1 "$(has 'could write the whole directory')"

# the options
: >"$SD/calls"; apps_conf 'SLAPD_ANONYMOUS="no"' 'SLAPD_REQUIRE_TLS="yes"' 'SLAPD_ADMIN_PASSWORD="Neue-Kiste-12"'
app_cycle "$H"/cn=config.ldif "$H"/cn=config/*.ldif
eq "options: no reading without a login, no password on an open line" "0 13" "$(search uid=anna cn | grep -c '^cn') $(ldapwhoami -x -H $URL -D "uid=anna,$B" -w Truhe-Wolke-89 >/dev/null 2>&1; echo $?)"
eq "options: over TLS the new administrator password works" 0 "$(LDAPTLS_REQCERT=never ldapwhoami -ZZ -x -H $URL -D "cn=admin,$B" -w Neue-Kiste-12 >/dev/null 2>&1; echo $?)"
eq "options: password not shown" 0 "$(cat "$OUT" "$LOG" | grep -c 'Neue-Kiste')"
apps_stop; cp -a "$HW/default" /etc/default/slapd

# ---------- slapd.conf, from the sample file of FreeBSD's package ----------
apps_env freebsd directory; apps_conf 'REQUIRED_SERVICES=(slapd)' 'REQUIRED_PACKAGES=(openldap26-server)'
E=/usr/local/etc/openldap; C=$E/slapd.conf; mkdir -p $E/schema $BDB /var/run/openldap; cp /etc/ldap/schema/*.schema $E/schema/
stock() { printf '%s\n' '# This file should NOT be world readable.' "include		$E/schema/core.schema" "include		$E/schema/cosine.schema" "include		$E/schema/inetorgperson.schema" '' '#referral	ldap://root.openldap.org' '' 'pidfile		/var/run/openldap/slapd.pid' 'argsfile	/var/run/openldap/slapd.args' '' 'modulepath	/usr/lib/ldap' 'moduleload	back_mdb' '# moduleload	back_ldap' '' '# access to *' '#	by self write' '#	by users read' '#	by anonymous auth' '' 'database config' '# rootpw secret' '' 'database	mdb' 'maxsize		1073741824' "suffix		\"$B\"" "rootdn		\"cn=admin,$B\"" 'rootpw		secret' "directory	$BDB" 'index	objectClass	eq' '' 'database monitor' >$C; chmod 600 $C; chown ldap:ldap $C; }
pkgs() { _stand_in pkg 'case "$*" in "query -a %Fp") echo /usr/local/bin/bash ;; esac'; }   # the module below belongs to no package
printf 'slapd_enable="YES"\n' >/etc/rc.conf
stock; tree | slapadd -f $C -n1 2>&1 | grep -v progress; chown -R ldap: $BDB /var/run/openldap; run_slapd "-f $C -u ldap"
eq "before: the sample shows hashes to everybody" 2 "$(hashes)"
app_cycle $C /etc/rc.conf
checks secret
eq "the known password is hashed and reported" "1 0 1" "$(grep -c '^rootpw	{SSHA}' $C) $(grep -c '^rootpw.*secret' $C) $(has 'password of the database mdb is well known')"
eq "comments and the rest stay" "3 1" "$(grep -cE '^(# access to|#referral|# rootpw secret)' $C) $(grep -c '^index	objectClass	eq$' $C)"

stock; sed -i "s/^pidfile/allow bind_anon_dn update_anon\nloglevel 0\npassword-hash {MD5}\nTLSCertificateFile \/etc\/ldap\/cert.pem\nTLSCertificateKeyFile \/etc\/ldap\/key.pem\n&/; s/^index/access to attrs=userPassword\n\tby * read\naccess to *\n\tby dn.exact=\"uid=sync,$B\" read\n\tby anonymous write\n\tby users write\n&/" $C
sed -i "s,^modulepath.*,modulepath	/usr/lib/ldap:/usr/local/lib,; s,^# moduleload.*,moduleload extra.so," $C
chmod 644 $C; printf 'slapd_enable="YES"\nslapd_owner="root:wheel"\n' >/etc/rc.conf; pkgs; run_slapd "-f $C"
eq "before: weak slapd.conf" "0 2" "$(write b) $(hashes)"
app_cycle $C /etc/rc.conf
eq "slapd.conf: rc.conf names ldap" 'slapd_owner="ldap:ldap"' "$(grep slapd_owner /etc/rc.conf)"
eq "slapd.conf: settings" "0 stats {SSHA} 640" "$(grep -c '^allow' $C) $(app_v loglevel $C) $(app_v password-hash $C) $(/usr/bin/stat -c %a $C)"
eq "slapd.conf: no hashes, no writing" "0 1" "$(hashes) $(denied x)"
eq "slapd.conf: the module of no package is out" 1 "$(grep -c '^# disabled by cp scripts: moduleload extra.so' $C)"
eq "slapd.conf: status database, general right to write" "1 1" "$(has 'the status database (cn=Monitor)') $(has 'could write the whole directory')"
eq "slapd.conf: accepted" 0 "$(slaptest -u -f $C >/dev/null 2>&1; echo $?)"
# rc.conf can also choose the folder; rc.d takes TRUE, ON and 1 for yes
cp -a $H $E/slapd.d; printf 'slapd_enable="YES"\nslapd_cn_config="TRUE"\n' >/etc/rc.conf; app_run --audit
eq "cn=config on FreeBSD: the folder is looked at" 1 "$(has "($E/slapd.d/cn=config/olcDatabase={2}monitor.ldif)")"
apps_end
