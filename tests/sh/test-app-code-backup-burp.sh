#!/usr/bin/env bash
# lib/apps/code-backup.sh, the Burp backup server with the real program, on a stand-in Linux and a stand-in FreeBSD.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need burp burp
mkdir -p "$HW/stock"; cp -a /etc/burp/. "$HW/stock"
for sys in linux freebsd; do
  E=$([[ $sys == linux ]] && echo /etc || echo /usr/local/etc)/burp; C=$E/burp-server.conf; SP=/var/spool/burp-$sys
  mkdir -p $SP $E/conf.d /opt/x; cp -a "$HW/stock/." $E; printf '#!/bin/sh\nexit 0\n' >/opt/x/pre.sh; chmod 777 /opt/x/pre.sh
  sed -E "s,/etc/burp,$E,g; s,^directory = .*,directory = $SP,; s,^umask = .*,umask = 0000,; s,^syslog = 1,syslog = 0,; s,^ca_crl_check = 1,ca_crl_check = 0,; s,^pidfile = .*,pidfile = /run/burp-$sys.pid," "$HW/stock/burp-server.conf" >$C; sed -i "s,/etc/burp,$E,g" $E/CA.cnf
  printf 'listen_status = 0.0.0.0:4972\nmax_status_children = 5\npassword_check = 0\nssl_ciphers = ALL:!ADH:RC4\nsuper_client = roamer\nsuper_client = office\nserver_script_pre = /opt/x/pre.sh\n. conf.d/*.conf\n' >>$C
  printf 'version_warn = 1\nsuper_client = other\n' >$E/conf.d/10.conf
  printf 'password = shed\n' >$E/clientconfdir/shed; printf 'password = q7-Kiste-Nebel-4\npassword_check = 0\n' >$E/clientconfdir/office
  chmod 755 $E/clientconfdir $SP; chmod 644 $C $E/clientconfdir/shed $E/clientconfdir/office $E/clientconfdir/testclient
  apps_env $sys code-backup; apps_conf 'REQUIRED_SERVICES=(burp)' 'BURP_STATUS_OPEN="no"'; svc burp
  # the first start makes its certificates and takes a while
  svc_hook burp "burp -F -c $C & echo \$! >\$PIDFILE; for i in \$(seq 40); do sleep 1; ss -H -lnt | grep -q ':4971 ' && break; done; kill -0 \$!"
  "$FAKE/svc-do" restart burp; eq "the weak server runs, its status port is open" "1 1" "$(ss -H -lnt | grep -c '0\.0\.0\.0:4971 ') $(ss -H -lnt | grep -c '0\.0\.0\.0:4972 ')"
  chmod 644 $E/ssl_cert-server.key 2>/dev/null
  app_cycle $C $E/conf.d/10.conf $E/clientconfdir/{shed,office,testclient}
  eq "settings" "127.0.0.1:4972 0027 1 1 1" "$(app_v listen_status $C) $(app_v umask $C) $(app_v syslog $C) $(app_v ca_crl_check $C) $(app_v password_check $C)"
  eq "weak ciphers off, the client's own exception too" "1 1" "$(grep -c '^# disabled by cp scripts: ssl_ciphers' $C) $(app_v password_check $E/clientconfdir/office)"
  eq "files private" "640 640 640 640 750 755" "$(for f in $C $E/clientconfdir/shed $E/clientconfdir/office $E/ssl_cert-server.key $SP /opt/x/pre.sh; do mode "$(readlink -f $f)" | cut -d' ' -f1; done | paste -sd' ' -)"
  eq "reports" "1 0 1 1 1" "$(has "client 'shed' has a weak password") $(has "client 'office' has a weak") $(has "client 'roamer' may read the backups of all others") $(has "client 'other' may read") $(has 'it runs /opt/x/pre.sh')"
  eq "the example client has a new password" "1 0" "$(app_v password $E/clientconfdir/testclient | grep -cE '^[A-Za-z0-9]{24}$') $(grep -c abcdefgh $E/clientconfdir/testclient)"
  eq "the others keep theirs, nothing shown" "shed q7-Kiste-Nebel-4 0" "$(app_v password $E/clientconfdir/shed) $(app_v password $E/clientconfdir/office) $(cat "$OUT" "$LOG" | grep -c 'Kiste')"
  eq "it runs with the new settings" "1 1 0" "$(ss -H -lnt | grep -c '0\.0\.0\.0:4971 ') $(ss -H -lnt | grep -c '127\.0\.0\.1:4972 ') $(burp -t -c $C >/dev/null 2>&1; echo $?)"
  apps_conf 'BURP_SUPER_CLIENTS=(office)'; app_run --apply; eq "only the README's client sees the others" "office" "$(grep -hE '^super_client' $C $E/conf.d/10.conf | sed 's/.*= //')"
done
apps_stop

apps_env linux code-backup; apps_conf 'REQUIRED_SERVICES=(burp)'; cp -a "$HW/stock/burp-server.conf" "$HW/stock/burp.conf" /etc/burp/; cp -a "$HW/stock/clientconfdir/testclient" /etc/burp/clientconfdir/testclient; svc burp; app_run --apply
eq "stock: settings untouched" "" "$(diff "$HW/stock/burp-server.conf" /etc/burp/burp-server.conf)"
# the package's own client on this machine is that example client: it must get in afterwards
eq "stock: the client on this machine has the same new password" "1 $(app_v password /etc/burp/clientconfdir/testclient)" "$(app_v password /etc/burp/burp.conf | grep -cE '^[A-Za-z0-9]{24}$') $(app_v password /etc/burp/burp.conf)"
burp -F -c /etc/burp/burp-server.conf >/dev/null 2>&1 & p=$!; for i in $(seq 40); do sleep 1; ss -H -lnt | grep -q ':4971 ' && break; done
eq "... and the real client signs in with it" 0 "$(burp -a l >"$HW/client" 2>&1; echo $?)"; kill $p; wait $p 2>/dev/null
sed -i 's,^mode = server,&\nssl_ciphers = HIGH RC4 @SECLEVEL=1,' /etc/burp/burp-server.conf; printf 'password =\n' >/etc/burp/clientconfdir/barn; printf 'passwd = %s\n' "$(openssl passwd -6 -stdin <<<barn2)" >/etc/burp/clientconfdir/barn2; chmod 644 /etc/burp/burp.conf; app_run --apply
eq "ciphers with blanks between them" "" "$(app_v ssl_ciphers /etc/burp/burp-server.conf)"
eq "an empty password, and one stored as a hash, are named; the client's file is private" "1 1 640" "$(has "client 'barn' has an empty password") $(has "client 'barn2' has a password everybody tries first") $(mode /etc/burp/burp.conf | cut -d' ' -f1)"; rm /etc/burp/clientconfdir/barn*
printf 'listen_status = 0.0.0.0:4972\n' >>/etc/burp/burp-server.conf; app_run --apply
eq "status port: clients sign in there too, so it is only reported" "0.0.0.0:4972 1" "$(app_v listen_status /etc/burp/burp-server.conf) $(has 'its status port is open to other machines (0.0.0.0:4972')"
apps_conf 'BURP_STATUS_OPEN="yes"'; app_run --apply; eq "... and not when config says it is wanted" 0 "$(has 'its status port')"
useradd -r burpsvc; printf 'user = burpsvc\n' >>/etc/burp/burp-server.conf; chmod 644 /etc/burp/burp-server.conf /etc/burp/clientconfdir/shed; app_run --apply; eq "an own account can still read them" "640 root:burpsvc 640 root:burpsvc" "$(mode /etc/burp/burp-server.conf) $(mode /etc/burp/clientconfdir/shed | sed 's/root:root/not readable/')"
apps_env linux code-backup; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Burp backup server is installed but not in REQUIRED_SERVICES')"
apps_end
