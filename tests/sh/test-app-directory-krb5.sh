#!/usr/bin/env bash
# lib/apps/directory.sh, Kerberos with the real krb5kdc and kadmind: weak kdc.conf, krb5.conf, kadm5.acl and accounts are
# repaired, both programs start with them, and logins work as before. FreeBSD: the same programs with the folders of its base system.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need krb5kdc krb5-kdc krb5-admin-server krb5-user
R=EXAMPLE.TEST
cp /etc/krb5kdc/kdc.conf "$HW/stock.kdc"
run_kdc() { # unit names
  svc "$1" 88; svc "$2" 749; svc_hook "$1" "krb5kdc -n & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; svc_hook "$2" "kadmind -nofork & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"
  "$FAKE/svc-do" restart "$1"; "$FAKE/svc-do" restart "$2"; }
login() { echo "$2" | kinit -c "$HW/cc" "$1" >/dev/null 2>&1; echo $?; }
flag() { kdb5_util tabdump -H princ_flags | awk -F'\t' -v p="$1@$R" '$1 == p && $2 == "REQUIRES_PRE_AUTH" { print $3 }'; }
for sys in linux freebsd; do
  apps_env $sys directory
  if [[ $sys == linux ]]; then D=/etc/krb5kdc; P=/var/lib/krb5kdc; K=krb5-kdc; A=krb5-admin-server; apps_conf 'REQUIRED_SERVICES=(krb5-kdc krb5-admin-server)'
  else D=/var/db/krb5kdc; P=$D; K=kdc; A=kadmind; mkdir -p $D /usr/libexec; ln -sf "$(command -v krb5kdc)" /usr/libexec/krb5kdc; printf 'kdc_enable="YES"\nkadmind_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(kerberos)'
    _stand_in pkg 'case "$*" in "query -a %Fp") echo /usr/local/bin/bash ;; esac'; fi   # a package list that knows bash, not the plug-in below
  C=$D/kdc.conf; M=/etc/krb5.conf; X=$D/kadm5.acl; export KRB5_KDC_PROFILE=$C
  printf '[libdefaults]\n\tdefault_realm = %s\n\tallow_weak_crypto = true\n\tdns_lookup_kdc = false\n[realms]\n\t%s = {\n\t\tkdc = 127.0.0.1\n\t\tadmin_server = 127.0.0.1\n\t}\n[logging]\n\tkdc = FILE:/dev/null\n\tadmin_server = SYSLOG:INFO:DAEMON\n[plugins]\n\tpwqual = {\n\t\tmodule = extra:/usr/local/lib/extra.so\n\t}\n' $R $R >$M
  mkdir -p /etc/krb5.conf.d; printf '[realms]\n\t%s = {\n\t\treject_bad_transit = no\n\t}\n' $R >/etc/krb5.conf.d/site; printf '[libdefaults]\n\tallow_weak_crypto = true\n' >/etc/krb5.conf.d/not.read
  sed -i '1i includedir /etc/krb5.conf.d' $M; chmod 644 /etc/krb5.conf.d/*
  cp -L "$(find /usr/lib -path '*krb5/plugins/*' -name '*.so' | head -1)" /usr/local/lib/extra.so
  printf '[kdcdefaults]\n    kdc_ports = 750,88\n\n[realms]\n    %s = {\n        database_name = %s/principal\n        admin_keytab = FILE:%s/kadm5.keytab\n        acl_file = %s\n        key_stash_file = %s/stash\n        max_life = 10h 0m 0s # a day at work\n        supported_enctypes = aes256-cts:normal arcfour-hmac:normal des3-cbc-sha1:normal\n        default_principal_flags = -preauth,+renewable\n        reject_bad_transit = false\n    }\n    OTHER.TEST = {\n        supported_enctypes = rc4-hmac:normal\n    }\n' $R $P $D $X $D >$C
  printf '# administrators\n*/admin@%s *\n*@%s *\n* cil\n*/*@%s i\n*@%s c *1/device@%s\nboss@%s *\n' $R $R $R $R $R $R >$X
  kdb5_util create -s -r $R -P Main-Key-4711 >/dev/null 2>&1; eq "database made" 0 $?
  for p in 'anna Truhe-88' 'root/admin Kiste-77'; do kadmin.local addprinc -pw ${p#* } -requires_preauth ${p% *} >/dev/null 2>&1; done
  kadmin.local addprinc -randkey -requires_preauth host/web.example.test >/dev/null 2>&1; kadmin.local addprinc -pw Alt-1 -e arcfour-hmac:normal old >/dev/null 2>&1
  chmod 644 $D/stash $P/principal $X; chmod 666 $C; run_kdc $K $A
  eq "before: anna logs in, without having to prove her password first" "0 0" "$(login anna Truhe-88) $(flag anna)"
  app_cycle $C $M /etc/krb5.conf.d/site $X $D/stash $P/principal
  eq "administrators: the general rules are out, the usual ones stay" "*/admin@$R *|*/*@$R i|*@$R c *1/device@$R|boss@$R *" "$(grep -v '^#' $X | paste -sd'|')"
  eq "an administrator without /admin is reported" 1 "$(has "'boss@$R' has administrator rights")"
  eq "new accounts: pre-authentication in both realms" "+preauth,+renewable +preauth" "$(sed -n 's/.*default_principal_flags = //p' $C | paste -sd' ')"
  eq "new keys: AES only" " aes256-cts:normal 1" "$(sed -n 's/^ *supported_enctypes =//p' $C) $(grep -c 'disabled by cp scripts: .*rc4-hmac' $C)"
  eq "settings" "true false SYSLOG:NOTICE:AUTH 1" "$(app_v reject_bad_transit $C) $(app_v allow_weak_crypto $M) $(app_v kdc $M | tail -1) $(grep -c 'admin_server = SYSLOG:INFO:DAEMON' $M)"
  eq "included files too, others not" "true true" "$(app_v reject_bad_transit /etc/krb5.conf.d/site) $(app_v allow_weak_crypto /etc/krb5.conf.d/not.read)"
  eq "the plug-in of no package is out" 1 "$(grep -c 'disabled by cp scripts:.*extra.so' $M)"
  eq "ports, folders and ticket life stay" 6 "$(grep -cE 'kdc_ports = 750,88|database_name = |acl_file = |key_stash_file = |admin_keytab = |max_life = 10h' $C)"
  eq "accounts of people, not of services" "1 1 0" "$(flag anna) $(flag root/admin) $(flag host/web.example.test)"
  eq "an account with only an RC4 key is reported" 1 "$(has "only DES or RC4 keys: old@$R")"
  eq "keys and database private" "640 640" "$(/usr/bin/stat -c %a $D/stash $P/principal | paste -sd' ')"; eq "settings only for root to write" "644 644" "$(/usr/bin/stat -c %a $C $X | paste -sd' ')"
  eq "logins work, a wrong password does not" "0 0 1" "$(login anna Truhe-88) $(login root/admin Kiste-77) $([[ $(login anna falsch) == 0 ]] && echo 0 || echo 1)"
  eq "kadmin over the network" 1 "$(kadmin -p root/admin -w Kiste-77 getprinc anna 2>/dev/null | grep -c "^Principal: anna@$R")"
  eq "no password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Truhe|Kiste|4711')"
  # a broken file is not made worse, and the running service is not restarted into it
  printf '[realms\n' >>$C; sed -i 's/+preauth,/-preauth,/' $C; : >"$SD/calls"; a=$(md5sum <$C); app_run --apply; eq "broken settings: nothing changed, no restart, said so" "$a 0 1" "$(md5sum <$C) $(svc_calls | grep -c restart) $(grep -qE 'already fails|refuses' "$OUT" && echo 1 || echo 0)"
  apps_stop; find "${D:?}" "${P:?}" -mindepth 1 -delete
done

# ---------- the KDC of FreeBSD's port reads two krb5.conf files and has folders of its own (edits only) ----------
apps_env freebsd directory; apps_conf 'REQUIRED_SERVICES=(kerberos)'; printf 'kdc_enable="YES"\nkdc_program="/usr/local/sbin/krb5kdc"\n' >/etc/rc.conf; mkdir -p /usr/local/var/krb5kdc /usr/local/etc
for f in /etc/krb5.conf /usr/local/etc/krb5.conf; do printf '[libdefaults]\n\tdefault_realm = %s\n\tallow_weak_crypto = yes\n' $R >$f; done; printf '[realms]\n    %s = {\n        max_life = 10h\n    }\n' $R >/usr/local/var/krb5kdc/kdc.conf
KRB5_KDC_PROFILE=/usr/local/var/krb5kdc/kdc.conf app_cycle /etc/krb5.conf /usr/local/etc/krb5.conf /usr/local/var/krb5kdc/kdc.conf
eq "port: all three files" "false false +preauth" "$(app_v allow_weak_crypto /etc/krb5.conf) $(app_v allow_weak_crypto /usr/local/etc/krb5.conf) $(app_v default_principal_flags /usr/local/var/krb5kdc/kdc.conf)"

# ---------- the package's own file, without a database yet ----------
apps_env linux directory; apps_conf 'REQUIRED_SERVICES=(krb5-kdc)'; unset KRB5_KDC_PROFILE; mkdir -p /etc/krb5kdc; cp "$HW/stock.kdc" /etc/krb5kdc/kdc.conf; printf '[libdefaults]\n\tdefault_realm = %s\n' $R >/etc/krb5.conf
app_run --apply; eq "stock file: untouched" "" "$(diff "$HW/stock.kdc" /etc/krb5kdc/kdc.conf)"; eq "stock file: nothing to do" 1 "$(has 'administrator rights only for administrators')"
apps_env linux directory; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Kerberos KDC is installed but not in REQUIRED_SERVICES')"
apps_end
