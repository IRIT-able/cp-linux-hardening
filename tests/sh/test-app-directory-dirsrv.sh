#!/usr/bin/env bash
# lib/apps/directory.sh, 389 Directory Server with the real ns-slapd: a weak instance is repaired although the running server writes its
# settings file itself, access rules inside the database too; it starts, and logins work as before. The FreeBSD part edits
# the file of a stopped instance: that port has no rc.d script.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export DEBIAN_FRONTEND=noninteractive
apps_need ns-slapd --no-install-recommends 389-ds-base python3-lib389 ldap-utils openssl
B=dc=example,dc=test; URL=ldap://127.0.0.1; I=main; D=/etc/dirsrv/slapd-$I; F=$D/dse.ldif; PIDF=/run/dirsrv/slapd-$I.pid; CM="cn=Directory Manager"; PW=Kiste-Zange-77
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(389-ds)'
svc dirsrv@$I; rm -f "$SD/active/dirsrv@$I"
# The server goes into the background by itself. A stop must end the real one, which writes dse.ldif once more then.
cat >"$SD/hook/dirsrv@$I" <<E
[ -s $PIDF ] && kill \$(cat $PIDF) 2>/dev/null; for i in \$(seq 40); do pgrep -x ns-slapd >/dev/null || break; sleep 0.25; done
rm -f $PIDF; ns-slapd -D $D -i $PIDF || exit 1
for i in \$(seq 60); do ldapsearch -x -H $URL -b '' -s base dn >/dev/null 2>&1; r=\$?; [ \$r = 255 ] || [ \$r = 254 ] || break; sleep 0.25; done
[ -s $PIDF ] && cp $PIDF "\$PIDFILE" && kill -0 \$(cat $PIDF)
E
{ printf '#!/bin/bash\n[[ $1 == stop ]] && [[ -s %s ]] && { kill "$(cat %s)" 2>/dev/null; while pgrep -x ns-slapd >/dev/null; do sleep 0.25; done; }\nexec %s "$@"\n' $PIDF $PIDF "$FAKE/svc-do.plain"; } >"$FAKE/svc-new"; mv "$FAKE/svc-do" "$FAKE/svc-do.plain"; mv "$FAKE/svc-new" "$FAKE/svc-do"; chmod 755 "$FAKE/svc-do"
printf '[general]\nconfig_version = 2\nfull_machine_name = ldap.example.test\nstrict_host_checking = False\nstart = True\n[slapd]\ninstance_name = %s\nroot_password = %s\nport = 389\nself_sign_cert = True\n[backend-userroot]\nsuffix = %s\ncreate_suffix_entry = True\n' $I $PW $B >"$HW/inf"
PATH=$FAKE:$PATH dscreate from-file "$HW/inf" >"$HW/dscreate" 2>&1 || tail -5 "$HW/dscreate"; : >"$SD/calls"
adm() { ldapmodify -x -H $URL -D "$CM" -w $PW "$@" >/dev/null 2>"$HW/err" || cat "$HW/err"; }
printf 'dn: uid=anna,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: anna\ncn: Anna\nsn: A\nuserPassword: Truhe-Wolke-88\n' $B | adm
search() { ldapsearch -x -LLL -o ldif-wrap=no -H $URL -b $B "$@" 2>&1; }
hashes() { search "$@" userPassword | grep -c '^userPassword'; }
write() { printf 'dn: uid=anna,%s\nchangetype: modify\nreplace: description\ndescription: %s\n' $B "$1" | ldapmodify -x -H $URL "${@:2}" >/dev/null 2>&1; echo $?; }
get() { awk -v k="$1" 'tolower($1) == tolower(k) ":" { print $2 }' $F | tail -1; }

# ---------- as dscreate makes it ----------
cp $F "$HW/stock"; app_run --audit; eq "a new instance: nothing to change" "0 1" "$(grep -c 'WOULD CHANGE' "$OUT") $(has 'answers without a login')"

# ---------- weak ----------
printf 'dn: %s\nchangetype: modify\nadd: aci\naci: (targetattr="*")(version 3.0; acl "open house"; allow (all) userdn="ldap:///anyone";)\naci: (targetattr="*")(version 3.0; acl "sync reads"; allow (read, search) userdn="ldap:///uid=sync,%s";)\n' $B $B | adm
printf 'dn: cn=config\nchangetype: modify\nreplace: nsslapd-allow-unauthenticated-binds\nnsslapd-allow-unauthenticated-binds: on\n-\nreplace: nsslapd-accesslog-logging-enabled\nnsslapd-accesslog-logging-enabled: off\n-\nreplace: passwordStorageScheme\npasswordStorageScheme: CLEAR\n\ndn: cn=encryption,cn=config\nchangetype: modify\nreplace: sslVersionMin\nsslVersionMin: TLS1.0\n-\nreplace: allowWeakCipher\nallowWeakCipher: on\n' | adm
sleep 1; chmod 644 $D/pin.txt
eq "before: anybody writes and reads hashes" "0 1" "$(write a) $(hashes)"
app_cycle $F $D/pin.txt
eq "settings, also after the server wrote its file" "off on PBKDF2_SHA256 TLS1.2 off" "$(get nsslapd-allow-unauthenticated-binds) $(get nsslapd-accesslog-logging-enabled) $(get passwordStorageScheme) $(get sslVersionMin) $(get allowWeakCipher)"
eq "nobody writes or reads hashes without a login" "1 0" "$([[ $(write x) == 0 ]] && echo 0 || echo 1) $(hashes)"
eq "reading without a login still works" 1 "$(search uid=anna cn | grep -c '^cn: Anna')"
eq "logins work" "0 0" "$(ldapwhoami -x -H $URL -D "uid=anna,$B" -w Truhe-Wolke-88 >/dev/null 2>&1; echo $?) $(write y -D "$CM" -w $PW)"
eq "a name without a password is no login" 53 "$(ldapwhoami -x -H $URL -D "uid=anna,$B" -w '' >/dev/null 2>&1; echo $?)"
eq "other access rules stay" 1 "$(ldapsearch -x -LLL -o ldif-wrap=no -H $URL -D "$CM" -w $PW -b $B -s base aci | grep -c 'acl "sync reads"; allow (read, search)')"
eq "pin file private" 640 "$(/usr/bin/stat -c %a $D/pin.txt)"
eq "TLS port still answers" 1 "$(openssl s_client -connect 127.0.0.1:636 -tls1_2 </dev/null 2>&1 | grep -cE '^ *Cipher *: *[A-Z]+.*-')"
eq "no password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Kiste|Truhe')"
apps_conf 'DIRSRV_ANONYMOUS="no"' 'DIRSRV_REQUIRE_TLS="yes"'; app_run --apply
eq "options: no reading without a login, no password on an open line" "0 13" "$(search uid=anna cn | grep -c '^cn') $(ldapwhoami -x -H $URL -D "uid=anna,$B" -w Truhe-Wolke-88 >/dev/null 2>&1; echo $?)"
# a server that does not come up with a setting gets its old file back, whatever it wrote itself
sed -i '2i grep -qi "^nsslapd-errorlog-logging-enabled: on" '$F' \&\& exit 1' "$SD/hook/dirsrv@$I"
printf 'dn: cn=config\nchangetype: modify\nreplace: nsslapd-errorlog-logging-enabled\nnsslapd-errorlog-logging-enabled: off\n' | ldapmodify -Q -Y EXTERNAL -H "ldapi://%2frun%2fslapd-$I.socket" >/dev/null 2>&1; sleep 1
app_run --apply; eq "refused: old file back, server runs" "off 1" "$(get nsslapd-errorlog-logging-enabled) $(pgrep -xc ns-slapd)"
PATH=$FAKE:$PATH systemctl stop dirsrv@$I

# ---------- FreeBSD ----------
apps_env freebsd directory; apps_conf 'REQUIRED_PACKAGES=(389-ds-base)'; E=/usr/local/etc/dirsrv/slapd-$I; mkdir -p $E; F=$E/dse.ldif
sed "s/^nsslapd-localuser:.*/nsslapd-localuser: root/; s/^nsslapd-rootpw:.*/nsslapd-rootpw: $PW/; s,$D,$E,g" "$HW/stock" >$F; chmod 644 $F
app_cycle $F
eq "FreeBSD: own account, manager password hashed, file private" "dirsrv 1 640" "$(get nsslapd-localuser) $(grep -cE '^nsslapd-rootpw: \{(PBKDF2|SSHA512)' $F) $(/usr/bin/stat -c %a $F)"
eq "FreeBSD: no password shown" 0 "$(cat "$OUT" "$LOG" | grep -c Kiste)"
apps_env linux directory; app_run --audit; eq "not required: not reviewed" 1 "$(has '389 Directory Server is installed but not in REQUIRED_SERVICES')"
apps_end
