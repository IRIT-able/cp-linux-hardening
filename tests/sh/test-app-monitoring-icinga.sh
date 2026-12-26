#!/usr/bin/env bash
# lib/apps/monitoring.sh: Icinga 2 with the real daemon. Old TLS, weak ciphers, orders from servers that do not exist, the debug log and
# readable passwords are repaired; the package's own files stay as they are; an agent of a larger Icinga keeps taking its orders.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60   # a busy machine starts these programs slowly; a failed start is still noticed at once
apps_need icinga2 icinga2-bin icinga2-common monitoring-plugins-basic openssl
mkdir -p /run/icinga2; chown nagios: /run/icinga2
icinga2 api setup --cn localhost >/dev/null 2>&1; S=$HW/stock; cp -a /etc/icinga2 "$S"
port() { ss -H -lnt 2>/dev/null | grep -c ':5665 '; }
for sys in linux freebsd; do
  apps_env $sys monitoring; apps_conf 'REQUIRED_SERVICES=(icinga2)'
  E=/etc/icinga2; [[ $sys == freebsd ]] && E=/usr/local/etc/icinga2; mkdir -p ${E%/*}; rm -rf $E; cp -a "$S" $E
  sed -i -E 's/^( *)ticket_salt = .*/\1ticket_salt = TicketSalt\n\1accept_config = true \/\/ from the master\n\1accept_commands = true\n\1cipher_list = "ALL:eNULL"/' $E/features-available/api.conf
  printf 'object ApiUser "root" {\n  password = "icinga"\n  permissions = [ "*" ]\n}\nobject ApiUser "web" {\n  password = "Truhe-Wolke-88-lang"\n  permissions = [ "status/query" ]\n}\n' >$E/conf.d/api-users.conf
  sed -i 's/^const TicketSalt = .*/const TicketSalt = "salt"/' $E/constants.conf
  printf 'object CheckCommand "own" {\n  command = [ "/usr/local/bin/check_own", "-q" ]\n}\n' >$E/conf.d/own.conf; printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/check_own; chmod 755 /usr/local/bin/check_own
  chmod 644 $E/conf.d/api-users.conf $E/constants.conf; chmod 666 $E/conf.d/own.conf; rm -f $E/features-enabled/mainlog.conf; ln -sf ../features-available/debuglog.conf $E/features-enabled/debuglog.conf
  svc icinga2; svc_hook icinga2 "for i in \$(seq 300); do ss -H -lnt | grep -q ':5665 ' || break; sleep 0.2; done; icinga2 daemon -c $E/icinga2.conf >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 90); do ss -H -lnt | grep -q ':5665 ' && break; sleep 1; done; kill -0 \$!"; "$FAKE/svc-do" restart icinga2
  eq "the weak server runs" 1 "$(port)"
  app_cycle $E/features-available/api.conf $E/conf.d/api-users.conf $E/constants.conf $E/conf.d/own.conf $E/features-enabled/debuglog.conf $E/features-enabled/mainlog.conf
  F=$E/features-available/api.conf
  eq "API: no orders, built-in ciphers" "1 1 0" "$(grep -c '^ *accept_config = false // from' $F) $(grep -c '^ *accept_commands = false$' $F) $(grep -c '^ *cipher_list' $F)"
  eq "debug log off, log on" "no yes" "$([[ -e $E/features-enabled/debuglog.conf ]] && echo yes || echo no) $([[ -e $E/features-enabled/mainlog.conf ]] && echo yes || echo no)"
  eq "modes" "640 640 644" "$(mode $E/conf.d/api-users.conf | cut -d' ' -f1) $(mode $E/constants.conf | cut -d' ' -f1) $(mode $E/conf.d/own.conf | cut -d' ' -f1)"
  eq "weak password and salt told, the good one not" "1 0 1" "$(has "the API user 'root' has a weak password") $(has "the API user 'web'") $(has 'TicketSalt in')"
  eq "own program named" 1 "$(has 'runs /usr/local/bin/check_own')"
  eq "no password shown" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"
  eq "icinga accepts it and listens" "0 1" "$(icinga2 daemon -C -c $E/icinga2.conf >/dev/null 2>&1; echo $?) $(port)"
done
# a file this version refuses, so that the server is down: repaired and started
sed -i -E 's/^( *)ticket_salt = .*/&\n\1tls_protocolmin = "TLSv1.0"/' $F; printf 'const x = 1\n' >$E/conf.d/own.conf; eq "old TLS: refused by this version" 1 "$(( $(icinga2 daemon -C -c $E/icinga2.conf >/dev/null 2>&1; echo $?) != 0 ))"
"$FAKE/svc-do" stop icinga2; app_run --apply; eq "TLS 1.2, and it is accepted" "1 0" "$(grep -c '^ *tls_protocolmin = "TLSv1.2"$' $F) $(icinga2 daemon -C -c $E/icinga2.conf >/dev/null 2>&1; echo $?)"
echo 'object Nonsense "x" { }' >$E/conf.d/own.conf; eq "its test refuses a wrong file" 1 "$(( $(icinga2 daemon -C -c $E/icinga2.conf >/dev/null 2>&1; echo $?) != 0 ))"

# an agent below a master: its orders stay
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(icinga2)'; rm -rf /etc/icinga2; cp -a "$S" /etc/icinga2
printf 'object Endpoint "master.example" {\n  host = "10.0.0.5"\n}\nobject Zone "master" {\n  endpoints = [ "master.example" ]\n}\nobject Endpoint NodeName {\n}\nobject Zone ZoneName {\n  endpoints = [ NodeName ]\n  parent = "master"\n}\n' >/etc/icinga2/zones.conf
sed -i -E 's/^( *)ticket_salt = .*/\1accept_commands = true/' /etc/icinga2/features-available/api.conf; app_run --apply
eq "agent: orders from its master stay" 1 "$(grep -c '^ *accept_commands = true' /etc/icinga2/features-available/api.conf)"
rm -rf /etc/icinga2; cp -a "$S" /etc/icinga2; app_run --apply; eq "stock: untouched" "" "$(diff -r "$S" /etc/icinga2)"; eq "stock: no error" "" "$(grep ERROR "$OUT")"
apps_env linux monitoring; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Icinga 2 is installed but not in REQUIRED_SERVICES')"
apps_end
