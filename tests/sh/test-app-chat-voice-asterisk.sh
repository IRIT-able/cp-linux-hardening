#!/usr/bin/env bash
# lib/apps/chat-voice.sh, Asterisk with the real program (Ubuntu; Debian 12 has no package): strangers cannot call or register,
# telephones and the manager interface keep working, the files of the package need little, README options are kept.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need asterisk asterisk netcat-openbsd
export APP_WAIT=60
E=/etc/asterisk; cp -a $E "$HW/stock"; mkdir -p /var/run/asterisk; chown asterisk /var/run/asterisk
HOOK='asterisk -C CONF/asterisk.conf -rx "core stop now"; sleep 1; pkill -9 -x asterisk; asterisk -C CONF/asterisk.conf -f -U asterisk </dev/null >/tmp/ast.out 2>&1 & echo $! >$PIDFILE; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do sleep 1; asterisk -C CONF/asterisk.conf -rx "core waitfullybooted" 2>/dev/null | grep -q "fully booted" && break; done; kill -0 $(cat $PIDFILE)'
clean() { pkill -9 -x asterisk; sleep 0.5; rm -f /var/run/asterisk/*; return 0; }
listens() { ss -H -ln"$1" | grep -c ":$2 "; }
weak() { # folder
  local d=$1; mkdir -p "$d/manager.d" "$d/sip.d"
  sed -i -E "s,^astetcdir.*,astetcdir => $d," "$d/asterisk.conf"
  cat >>"$d/asterisk.conf" <<'E'
live_dangerously = yes ; needed once
execincludes=yes
runuser = root
[files]
astctlpermissions = 0666
E
  printf '[general]\ncontext=public\nallowguest=yes ; everybody\nalwaysauthreject = no\nautocreatepeer=yes\nudpbindaddr=0.0.0.0\nallowoverlap=yes\nlimitonpeers=no\nmaxexpiry=86400\nallowexternaldomains=yes\nallowexternalinvites=yes\nallowtransfer=yes\n;--\nallowguest=yes\n--;\n#include "sip.d/*.conf"\n' >"$d/sip.conf"
  printf '[phone](!)\ntype=friend\nhost=dynamic\n[101](phone)\nsecret=101\n[102](phone)\nsecret=j4-Truhe-Wolke-88\ninsecure=invite\n' >"$d/sip.d/phones.conf"
  printf '[transport-udp]\ntype=transport\nprotocol=udp\nbind=0.0.0.0:5070\n[phone](!)\ntype=endpoint\ncontext=office\n[201](phone)\nauth=201\naors=201\n[201]\ntype=auth\nauth_type=userpass\nusername=201\npassword=phone201\n[201]\ntype=aor\nmax_contacts=1\n[202](phone)\naors=202\n[202]\ntype=aor\nmax_contacts=1\n[trunk](phone)\naors=trunk\n[trunk]\ntype=aor\ncontact=sip:192.0.2.9\n[trunk]\ntype=identify\nendpoint=trunk\nmatch=192.0.2.9\n[anonymous](phone)\nallow=ulaw\n[anonymous]\ntype=endpoint\ncontext=public\n' >"$d/pjsip.conf"
  printf '[general]\nenabled = yes\nport = 5038\nbindaddr = 0.0.0.0\n#include "manager.d/*.conf"\n' >"$d/manager.conf"
  printf '[panel]\nsecret = panel123\nread = all\nwrite = all\n[meter]\nsecret=j4-Truhe-Wolke-88\ndeny=0.0.0.0/0.0.0.0\npermit=127.0.0.1/255.255.255.0\nwrite=command\n[wall](!)\ndeny=0.0.0.0/0.0.0.0\npermit=192.0.2.4/255.255.255.255\n[dash](wall)\nsecret=j4-Truhe-Wolke-89\nwrite=all\n[open]\nsecret=j4-Truhe-Wolke-90\ndeny=0.0.0.0/0.0.0.0\npermit=0.0.0.0/0.0.0.0\nwrite=system\n' >"$d/manager.d/panel.conf"
  sed -i -E 's/^\[general\].*/&\ncalltokenoptional=0.0.0.0\/0.0.0.0/' "$d/iax.conf"; printf '[branch]\ntype=friend\nsecret=j4-Truhe-Wolke-88\nhost=192.0.2.8\nrequirecalltoken=no\n' >>"$d/iax.conf"
  printf '[general]\nenabled=yes\nbindaddr=0.0.0.0\nenable_status=yes\ntlsdisablev11 = no\n' >"$d/http.conf"
  printf '[general]\nenabled=yes\n[dash]\ntype=user\npassword=j4-Truhe-Wolke-91\n' >"$d/ari.conf"
  printf '[general]\nrtpstart=10000\nrtpend=20000\nstrictrtp=no\n' >"$d/rtp.conf"
  printf '[general]\n[logfiles]\nconsole => notice,warning,error\n;messages => notice\n' >"$d/logger.conf"
  printf '[general]\nformat=wav\nmailcmd=/tmp/mailer -t\n[default]\n1234 => 1234,Hall\n1235 => 88142,Anna\n' >"$d/voicemail.conf"
  printf '[office]\nexten => 300,1,Answer()\n same => n,System(/usr/bin/logger ${CALLERID(num)})\n[public]\nexten => s,1,Hangup()\nexten => 9,1,DISA(no-password,office)\nexten => 8,1,DISA(4711,office) ; not DISA(no-password)\nexten => _9011.,1,NoOp()\n same => n,Dial(SIP/trunk/${EXTEN:1})\nexten => _2XX,1,Dial(PJSIP/${EXTEN})\nexten => _X.,1,Dial(SIP/${EXTEN}@hall)\n' >"$d/extensions.conf"
  printf '[general]\nenable=no\n' >"$d/cdr.conf"; printf '[301]\ntype=wizard\ninbound_auth/username=301\ninbound_auth/password=desk301\nendpoint/context=office\n' >"$d/pjsip_wizard.conf"
  rm -f "$d/extensions.ael" "$d/extensions.lua"; chmod 644 "$d"/*.conf; chown -R asterisk:asterisk "$d"; }
login() { { sleep 0.3; printf 'Action: Login\r\nUsername: %s\r\nSecret: %s\r\n\r\nAction: Logoff\r\n\r\n' "$1" "$2"; sleep 1; } | timeout 5 nc 127.0.0.1 5038 | grep -c 'Authentication accepted'; }
for sys in linux freebsd; do
  apps_env $sys chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)'
  clean; C=$E; [[ $sys == freebsd ]] && { C=/usr/local/etc/asterisk; mkdir -p /usr/local/etc; }
  rm -rf "$C"; cp -a "$HW/stock" "$C"; weak $C; printf '#!/bin/sh\n' >/tmp/mailer; chmod 755 /tmp/mailer
  svc asterisk; [[ $sys == linux ]] && sed -i 's/^ExecStart=.*/ExecStart=\/usr\/sbin\/asterisk -g -f -p -U root/' /lib/systemd/system/asterisk.service
  # The real server on the Linux layout only: the folders of the Ubuntu program are fixed.
  [[ $sys == linux ]] && { svc_hook asterisk "${HOOK//CONF/$C}"; "$FAKE/svc-do" restart asterisk; }
  [[ $sys == linux ]] && eq "the weak server runs" "1 1 1" "$(listens t 5038) $(listens t 8088) $(listens u 5070)"
  app_cycle $C/asterisk.conf $C/sip.conf $C/pjsip.conf $C/manager.conf $C/http.conf $C/iax.conf $C/rtp.conf $C/logger.conf $C/voicemail.conf $C/sip.d/phones.conf $C/cdr.conf
  eq "asterisk.conf" "live_dangerously = no  ; needed once|execincludes=no|runuser = asterisk|astctlpermissions = 0660" "$(grep -E '^(live_d|execi|runuser|astctlp)' $C/asterisk.conf | paste -sd'|')"
  eq "sip.conf: no strangers, a block comment stays" "allowguest=no  ; everybody|alwaysauthreject = yes|autocreatepeer=no|;--|allowguest=yes|--;" "$(grep -E '^(allowg|always|autoc|;--|--;)' $C/sip.conf | paste -sd'|')"
  eq "sip.conf: whole numbers, limits, an hour, no other domains; transfers are reported" "allowoverlap=no|limitonpeers=yes|maxexpiry=3600|allowexternaldomains=no|allowtransfer=yes 1" "$(grep -E '^(allowo|limit|maxex|allowexternald|allowt)' $C/sip.conf | paste -sd'|') $(has 'callers may pass a call on to any number')"
  eq "sip.conf: no calls handed over from other servers" "allowexternalinvites=no" "$(grep -E '^allowexternalinv' $C/sip.conf)"
  eq "calls abroad: reported" 1 "$(has "dial numbers abroad or any number at all ($C/extensions.conf, line 9 11 )")"
  eq "iax.conf: the package's guest is off" "0 1" "$(grep -c '^\[guest\]' $C/iax.conf) $(grep -c '^; disabled by cp scripts: \[guest\]' $C/iax.conf)"
  eq "pjsip.conf: the anonymous endpoint is off, the others stay" "1 3 1" "$(grep -c '^; disabled by cp scripts: \[anonymous\]$' $C/pjsip.conf) $(grep -cE '^\[201\]' $C/pjsip.conf) $(grep -c '^\[trunk\](phone)$' $C/pjsip.conf)"
  eq "iax.conf: false addresses" "0 1" "$(grep -c '^calltokenoptional' $C/iax.conf) $(grep -c '^requirecalltoken=auto' $C/iax.conf)"
  eq "http.conf, rtp.conf" "enable_status=no|tlsdisablev11 = yes|strictrtp=yes" "$(cat $C/http.conf $C/rtp.conf | grep -E '^(enable_s|tlsd|strict)' | paste -sd'|')"
  eq "logging on" "messages = notice,warning,error,security" "$(grep '^messages' $C/logger.conf)"
  eq "calls are recorded" enable=yes "$(grep '^enable' $C/cdr.conf)"
  eq "no mail program from /tmp" 1 "$(grep -c '^; disabled by cp scripts: mailcmd' $C/voicemail.conf)"
  [[ $sys == linux ]] && eq "not root" 1 "$(cat /etc/systemd/system/asterisk.service.d/*.conf | grep -c -- '-U asterisk')"
  eq "reported: weak passwords" "1 1 1 1" "$(has 'telephones with a weak secret: 101 (sip.conf)') $(has 'telephones with a weak password: 201 (pjsip.conf)') $(has 'manager accounts with a weak secret: panel (manager.conf)') $(has 'guessable PIN: 1234 (voicemail.conf)')"
  eq "reported: weak password of the wizard file" 1 "$(has 'telephones with a weak password: 301 (pjsip_wizard.conf)')"
  eq "reported: open doors" "1 1 1 1 0 0" "$(has 'the manager interface (port 5038, unencrypted) listens on the network') $(has 'the web server (ARI, manager pages) listens') $(has "manager account 'panel' may log in from any") $(has "manager account 'open' may log in from any") $(has "manager account 'dash'") $(has "manager account 'meter'")"
  eq "reported: no password, commands" "1 1 1 1" "$(has 'may call without their password (insecure=invite, host=dynamic): 102') $(has "endpoints that ask for no password: 202 (pjsip") $(has 'the dialplan runs commands of the system') $(has "without a password (DISA in $C/extensions.conf, line 6 )")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'panel123|Truhe|phone201|desk301')"
  eq "private" "640 640 640" "$(for f in sip.conf manager.d/panel.conf pjsip.conf; do mode $C/$f | cut -d' ' -f1; done | paste -sd' ')"
  [[ $sys == linux ]] || continue
  eq "it runs as before, the program can log in" "1 1 1 1 1" "$(listens t 5038) $(listens t 8088) $(listens u 5070) $(login panel panel123) $(login meter j4-Truhe-Wolke-88)"
  eq "the running server knows the telephones, not the strangers" "1 0" "$(asterisk -C $C/asterisk.conf -rx 'pjsip show endpoints' | grep -c 'Endpoint:  201') $(asterisk -C $C/asterisk.conf -rx 'pjsip show endpoints' | grep -c 'Endpoint:  anonymous')"
  eq "it reads every file without complaint about ours" 0 "$(cat /tmp/ast.out /var/log/asterisk/messages 2>/dev/null | grep -c 'Unknown directive\|parse error')"
  apps_conf 'ASTERISK_ADMIN_LOCAL="yes"'; app_run --apply
  eq "... the accounts too: one without a list, one that let everybody in; the others keep theirs" "deny = 0.0.0.0/0.0.0.0|permit = 127.0.0.1/255.255.255.255 permit=127.0.0.1/255.255.255.255 1 1" "$(sed -n '/^\[panel\]/,/^\[meter\]/p' $C/manager.d/panel.conf | grep -E '^(deny|permit)' | paste -sd'|') $(sed -n '/^\[open\]/,$p' $C/manager.d/panel.conf | grep '^permit') $(grep -c '^permit=127.0.0.1/255.255.255.0' $C/manager.d/panel.conf) $(grep -c '^permit=192.0.2.4/' $C/manager.d/panel.conf)"
  eq "... they still log in" "1 1" "$(login panel panel123) $(login meter j4-Truhe-Wolke-88)"
  apps_conf 'ASTERISK_MANAGER_RIGHTS="call,reporting"' 'ASTERISK_MANAGER_PASSWORD="Neu-Truhe-Wolke-77"' 'ASTERISK_TRANSFERS="no"'; app_run --apply
  eq "rights, a new secret and transfers from the README" "0 4 1 0 allowtransfer=no" "$(grep -cE '^write ?= ?.*(all$|command|system)' $C/manager.d/panel.conf) $(grep -cE '^write ?= ?call,reporting' $C/manager.d/panel.conf) $(login panel Neu-Truhe-Wolke-77) $(cat "$OUT" "$LOG" | grep -c 'Neu-Truhe') $(grep '^allowtransfer' $C/sip.conf)"
  rm -f $C/ari.conf; app_run --apply; eq "a web server that nothing uses is off" "enabled=no 0 1" "$(grep '^enabled' $C/http.conf) $(listens t 8088) $(listens t 5038)"
  sed -i 's/^enabled=no/enabled=yes/' $C/http.conf; apps_conf 'ASTERISK_HTTP="yes"'; "$FAKE/svc-do" restart asterisk; app_run --apply; eq "ASTERISK_HTTP keeps it" "enabled=yes 1" "$(grep '^enabled' $C/http.conf) $(listens t 8088)"
  eq "ASTERISK_ADMIN_LOCAL" "127.0.0.1 127.0.0.1 1" "$(app_v bindaddr $C/manager.conf) $(app_v bindaddr $C/http.conf) $(ss -H -lnt | grep -c '127.0.0.1:5038 ')"
done

# a guest section that others are built on: the telephones stay
clean; rm -rf $E; cp -a "$HW/stock" $E; apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)'
printf '[general]\n[guest]\ntype=user\ncontext=public\n[branch](guest)\ntype=friend\nhost=dynamic\nsecret=j4-Truhe-Wolke-88\n' >$E/iax.conf
printf '[base](!)\nallow=ulaw\n[anonymous](base) ; strangers\ntype=endpoint\ncontext=public\n[401](anonymous)\nauth=401\naors=401\n[401]\ntype=auth\nusername=401\npassword=j4-Truhe-Wolke-88\n[401]\ntype=aor\nmax_contacts=1\n' >$E/pjsip.conf
chown asterisk:asterisk $E/iax.conf $E/pjsip.conf; svc asterisk; svc_hook asterisk "${HOOK//CONF/$E}"; "$FAKE/svc-do" restart asterisk; app_cycle $E/iax.conf $E/pjsip.conf
eq "guest sections others are built on: templates now" "1 1" "$(grep -c '^\[guest\](!)$' $E/iax.conf) $(grep -c '^\[anonymous\](!,base) ; strangers$' $E/pjsip.conf)"
eq "the telephones stay, strangers are out" "1 0 1 0" "$(asterisk -rx 'iax2 show users' | grep -c '^branch') $(asterisk -rx 'iax2 show users' | grep -c '^guest') $(asterisk -rx 'pjsip show endpoints' | grep -c 'Endpoint:  401') $(asterisk -rx 'pjsip show endpoints' | grep -c 'Endpoint:  anonymous')"

clean; apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)'; svc asterisk; printf '[general]\nenabled=no\nbindaddr=0.0.0.0\n' >$E/http.conf; app_run --apply
eq "a web server that is off: its address is left without ASTERISK_ADMIN_LOCAL" "0.0.0.0" "$(app_v bindaddr $E/http.conf)"
apps_conf 'ASTERISK_ADMIN_LOCAL="yes"'; app_run --apply
eq "... and put on this machine with it, still off" "127.0.0.1 no" "$(app_v bindaddr $E/http.conf) $(app_v enabled $E/http.conf)"
clean; apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)'; svc asterisk; printf '[general]\n[guest]\ntype=user\npermit=192.0.2.0/255.255.255.0\n' >$E/iax.conf; app_run --audit
eq "a guest section with permit but no deny is said" 1 "$(has '[guest] in iax.conf names allowed addresses')"
sed -i 's/^permit/deny=0.0.0.0\/0.0.0.0\npermit/' $E/iax.conf; app_run --audit; eq "one with both is not" 0 "$(has '[guest] in iax.conf')"

# the account named nowhere: it runs as root
clean; rm -rf $E; cp -a "$HW/stock" $E; rm -rf /etc/systemd/system/asterisk.service.d; sed -i 's/ -U root//' /lib/systemd/system/asterisk.service
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)'; svc asterisk; app_cycle $E/asterisk.conf
eq "no account named: the package's own" 1 "$(cat /etc/systemd/system/asterisk.service.d/*.conf | grep -c -- '-U asterisk')"
# the package's own files, and calls from strangers that the README wants
clean; rm -rf $E; cp -a "$HW/stock" $E; rm -rf /etc/systemd/system/asterisk.service.d; sed -i -E 's/^(ExecStart=.*) -p$/\1 -p -U asterisk/' /lib/systemd/system/asterisk.service
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)' 'ASTERISK_GUESTS="yes"'; svc asterisk; app_run --apply
eq "stock files, guests wanted: untouched" "" "$(diff -r "$HW/stock" $E)"
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(asterisk)'; svc asterisk; app_run --apply
eq "stock files: only the guests" "iax.conf sip.conf" "$(diff -rq "$HW/stock" $E | sed -E 's/^Files ([^ ]*) .*/\1/; s,.*/,,' | sort | paste -sd' ')"
svc_hook asterisk "${HOOK//CONF/$E}"; "$FAKE/svc-do" restart asterisk; eq "stock files: starts" "allowed no" "$(asterisk -rx 'sip show settings' | sed -n 's/^ *Allow unknown access: *\(.*\)/allowed \1/p' | tr 'A-Z' 'a-z')"; clean
apps_end
