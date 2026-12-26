#!/usr/bin/env bash
# lib/apps/ngircd.sh with the real ngircd: a weak settings file is repaired on a stand-in Linux and a stand-in FreeBSD, the
# program accepts the result, starts with it and listens on the same port; a stock file needs next to nothing.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need ngircd ngircd
STOCK=/etc/ngircd/ngircd.conf; cp $STOCK "$HW/stock"
weak() { # file
  sed -E 's/^([[:space:]]*)Server([UG])ID = .*/\1Server\2ID = root/; s/^([[:space:]]*MaxConnectionsIP) = .*/\1 = 0/; s/^([[:space:]]*Max(Connections)) = .*/\1 = 0/' "$HW/stock" >"$1"
  printf '[Options]\n\tAllowRemoteOper = yes\n\tPAM = no\n[SSL]\n\tCipherList = NORMAL:+ANON-ECDH:+NULL\n[Operator]\n\tName = boss\n\tPassword = boss123\n[Operator]\n\tName = anna\n\tPassword = j4-Truhe-Wolke-88\n\tMask = *!*@192.0.2.*\n' >>"$1"
  chmod 644 "$1"; chown root:root "$1"; }

for sys in linux freebsd; do
  apps_env $sys ngircd; apps_conf 'REQUIRED_SERVICES=(ngircd)'
  E=/etc; [[ $sys == freebsd ]] && E=/usr/local/etc
  C=$E/ngircd/ngircd.conf; D=$E/ngircd/ngircd.conf.d; mkdir -p $D /var/run/ngircd; chown irc: /var/run/ngircd; weak $C
  [[ $sys == freebsd ]] && sed -i "s,^\([[:space:]]*\)MotdFile = .*,\1MotdPhrase = hello," $C
  printf '[Limits]\nMaxConnectionsIP = 5000\n[Global]\nPorts = 6667\n' >$D/10-site.conf
  svc ngircd; svc_hook ngircd "ngircd -n -f $C & echo \$! >\$PIDFILE; sleep 0.5; kill -0 \$!"; "$FAKE/svc-do" restart ngircd
  eq "the weak server runs" 1 "$(ss -H -lnt 2>/dev/null | grep -c '0\.0\.0\.0:6667 ')"
  app_cycle $C $D/10-site.conf
  eq "not root" "$([[ $sys == linux ]] && echo 'irc irc' || echo 'irc irc')" "$(app_v ServerUID $C) $(app_v ServerGID $C)"
  eq "limits, in the file that is read last too" "500 10 10" "$(app_v MaxConnections $C) $(app_v MaxConnectionsIP $C) $(app_v MaxConnectionsIP $D/10-site.conf)"
  eq "no remote operators" no "$(app_v AllowRemoteOper $C)"
  eq "weak ciphers off" 1 "$(grep -c 'disabled by cp scripts.*NORMAL:+ANON' $C)"
  eq "settings private" "640 root:irc 640 root:irc" "$(mode $C) $(mode $D/10-site.conf)"
  eq "weak operator password reported, the good one not" "1 0" "$(has "operator 'boss' has a weak password") $(has "operator 'anna' has a weak")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'boss123|Truhe')"
  eq "operators and port kept" "2 6667" "$(grep -cE 'Name = (boss|anna)' $C) $(app_v Ports $D/10-site.conf)"
  eq "ngircd accepts it" 0 "$(ngircd --configtest -f $C </dev/null >/dev/null 2>&1; echo $?)"
  eq "it runs as irc and listens" "irc 1" "$(ps -o user= -p "$(cat "$SD/pid/ngircd")") $(ss -H -lnt 2>/dev/null | grep -c '0\.0\.0\.0:6667 ')"
done

# the package's own file: only its mode is wrong
apps_env linux ngircd; apps_conf 'REQUIRED_SERVICES=(ngircd)'; cp "$HW/stock" $STOCK; chmod 644 $STOCK; chown root:root $STOCK; rm -rf /etc/ngircd/ngircd.conf.d; svc ngircd
app_run --apply; eq "stock file: settings untouched" "" "$(diff "$HW/stock" $STOCK)"; eq "stock file: private" "640 root:irc" "$(mode $STOCK)"
apps_conf 'NGIRCD_PASSWORD="long enough 1"'; app_run --apply; eq "README password" "long enough 1" "$(app_v Password $STOCK)"; eq "README password not shown" 0 "$(cat "$OUT" "$LOG" | grep -c 'long enough')"
# The README's values: limits and timeouts, two options, a weak operator gets the README's password and a mask; the
# good operator and its own mask stay. A higher limit comes down, a lower one stays; ngircd still accepts the file.
apps_env linux ngircd; C=/etc/ngircd/ngircd.conf; rm -rf /etc/ngircd/ngircd.conf.d; weak $C; mkdir -p /var/run/ngircd; chown irc: /var/run/ngircd; svc ngircd
printf '[Limits]\n\tMaxJoins = 0\n\tPingTimeout = 86400\n\tPongTimeout = 5\n' >>$C
apps_conf 'REQUIRED_SERVICES=(ngircd)' 'NGIRCD_MAX_CONNECTIONS="100"' 'NGIRCD_MAX_CONNECTIONS_IP="5"' 'NGIRCD_MAX_JOINS="10"' \
  'NGIRCD_PING_TIMEOUT="120"' 'NGIRCD_PONG_TIMEOUT="30"' 'NGIRCD_AUTH_PING="yes"' 'NGIRCD_PREDEF_ONLY="yes"' \
  'NGIRCD_OPER_PASSWORD="Kiln-Oper#Sash-2027"' 'NGIRCD_OPER_MASK="*!*@10.20.30.*"'
app_run --apply
eq "README limits (a lower PongTimeout stays)" "100 5 10 120 5" "$(app_v MaxConnections $C) $(app_v MaxConnectionsIP $C) $(app_v MaxJoins $C) $(app_v PingTimeout $C) $(app_v PongTimeout $C)"
eq "README options" "yes yes" "$(app_v RequireAuthPing $C) $(app_v PredefChannelsOnly $C)"
eq "weak operator: README password, good one kept" "1 1 0" "$(grep -c 'Password = Kiln-Oper#Sash-2027' $C) $(grep -c 'Password = j4-Truhe-Wolke-88' $C) $(grep -c 'boss123' $C)"
eq "open operator gets the mask, the other keeps its own" "1 1" "$(grep -cF 'Mask = *!*@10.20.30.*' $C) $(grep -cF 'Mask = *!*@192.0.2.*' $C)"
eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'boss123|Truhe|Kiln-Oper')"
eq "ngircd accepts it" 0 "$(ngircd --configtest -f $C </dev/null >/dev/null 2>&1; echo $?)"
cp $C "$HW/once"; app_run --apply; eq "a second run changes nothing" "" "$(diff "$HW/once" $C)"
# A README password that is itself short is not used; the weak operator is only reported.
apps_env linux ngircd; weak $C; svc ngircd; apps_conf 'REQUIRED_SERVICES=(ngircd)' 'NGIRCD_OPER_PASSWORD="short1"'
app_run --apply; eq "short README password: not used, reported" "1 1 1" "$(grep -c 'boss123' $C) $(has 'NGIRCD_OPER_PASSWORD is weak') $(has "operator 'boss' has a weak password")"
# The largest README number that fits in one pattern (10000) is set; one above it (100000) is reported, not used.
apps_env linux ngircd; weak $C; svc ngircd; apps_conf 'REQUIRED_SERVICES=(ngircd)' 'NGIRCD_MAX_CONNECTIONS="10000"' 'NGIRCD_MAX_CONNECTIONS_IP="100000"'
app_run --apply; eq "10000 set, 100000 reported" "10000 1" "$(app_v MaxConnections $C) $(has "'100000' for MaxConnectionsIP is not a whole number from 1 to 10000")"
eq "100000: the file has no such number" 0 "$(grep -c '100000' $C)"
eq "ngircd accepts it (10000)" 0 "$(ngircd --configtest -f $C </dev/null >/dev/null 2>&1; echo $?)"
apps_env linux ngircd; app_run --audit; eq "not required: not reviewed" 1 "$(has 'ngIRCd is installed but not in REQUIRED_SERVICES')"
apps_end
