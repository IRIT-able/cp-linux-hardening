#!/usr/bin/env bash
# lib/apps/chat-voice.sh, InspIRCd with the real program: weak settings are repaired on a stand-in Linux and a stand-in FreeBSD,
# it starts with the result and listens on the same ports; the package's own file needs little. The other programs of that file:
# test-app-chat-voice-hybrid.sh, -relay.sh (ZNC, coturn), -ejabberd.sh and -asterisk.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need inspircd inspircd curl
id ircd >/dev/null 2>&1 || useradd -r -M ircd
listens() { ss -H -lnt | grep -c "[.]0[.][01]:$1 "; }
runs_as() { ps -o user= -p "$(pgrep -P "$(cat "$SD/pid/$1")" 2>/dev/null | head -1 || true)" 2>/dev/null || ps -o user= -p "$(cat "$SD/pid/$1")"; }

# ---------- InspIRCd ----------
cp /etc/inspircd/inspircd.conf "$HW/stock"
weak() { # file user folder-of-the-include
  mkdir -p "${1%/*}/conf.d" /tmp/tools; printf '#!/bin/sh\necho "# nothing"\n' >/tmp/tools/more; chmod 755 /tmp/tools/more
  sed -E 's/(localmax|globalmax)="3"/\1="0"/; s/userstats="Pu"/userstats="Puokc"/; s,^<files .*,<files motd="'"${1%/*}"'/inspircd.motd">,' "$HW/stock" >"$1"
  cat >>"$1" <<E
# <oper name="old" password="old">  a comment stays a comment
<include file="$3conf.d/more.conf">
<include executable="/tmp/tools/more">
<module name="m_httpd.so"><module name="m_httpd_config.so"><module name="httpd_stats">
<bind address="127.0.0.1" port="18067" type="httpd">
<log method="file" type="*" level="rawio" target="/tmp/ircd-$2.log">
<cgihost type="webirc" password="j4-Truhe-Wolke-88" mask="*">
<connect deny="203.0.113.*" reason="no > here">
<connect name="gate" allow="198.51.100.*" localmax="300" globalmax="300">
<sslprofile name="web" provider="gnutls" priority="NORMAL:+VERS-SSL3.0:+ANON-ECDH">
E
  cat >"${1%/*}/conf.d/more.conf" <<E
<connect name="hall" allow="192.0.2.*" fakelag="no" localmax="5000"
         globalmax="5"># the hall
<oper name="anna" password="j4-Truhe-Wolke-88" host="anna@192.0.2.7" type="Helper">
<oper name="boss" password="boss123" host="*@*" type="NetAdmin">
<link name="hub.example.org" ipaddr="192.0.2.9" port="7000" sendpass="linkpass" recvpass="linkpass">
E
  chmod 644 "$1" "${1%/*}/conf.d/more.conf"; chown "$2:" "${1%/*}/conf.d/more.conf" "$1"; printf 'hello\n' >"${1%/*}/inspircd.motd"; }
for sys in linux freebsd; do
  apps_env $sys chat-voice; apps_conf 'REQUIRED_SERVICES=(inspircd)'
  U=irc C=/etc/inspircd/inspircd.conf; [[ $sys == freebsd ]] && { U=ircd C=/usr/local/etc/inspircd/inspircd.conf; }
  mkdir -p "${C%/*}" /run/inspircd; chown $U /run/inspircd; rm -f /tmp/ircd-*.log; weak $C $U "$([[ $sys == freebsd ]] && echo "${C%/*}/")"; D=${C%/*}/conf.d/more.conf
  svc inspircd; svc_hook inspircd "setpriv --reuid=$U --regid=$U --clear-groups inspircd --nofork --nopid --config $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart inspircd
  eq "InspIRCd: the weak server runs" "1 1" "$(listens 6667) $(listens 18067)"
  app_cycle $C $D
  eq "InspIRCd: limits for each address" "2 0" "$(grep -cE '(localmax|globalmax)="100"' $C) $(grep -cE '(localmax|globalmax)="0"' $C)"
  eq "InspIRCd: the included file too, a good value stays" '<connect name="hall" allow="192.0.2.*" fakelag="yes" localmax="100"|         globalmax="5"># the hall' "$(head -2 $D | paste -sd'|')"
  eq "InspIRCd: a high limit somebody chose stays" 1 "$(grep -c 'localmax="300" globalmax="300"' $C)"
  eq "InspIRCd: /STATS" 1 "$(grep -c 'userstats="Pu"' $C)"
  eq "InspIRCd: settings not over HTTP, the other modules stay" '<module name="m_httpd.so">|# disabled by cp scripts: <module name="m_httpd_config.so">|<module name="httpd_stats">' "$(grep 'm_httpd\|httpd_stats' $C | paste -sd'|')"
  eq "InspIRCd: no raw log" 1 "$(grep -c 'level="default" target="/tmp/ircd' $C)"
  eq "InspIRCd: program from /tmp not started" 1 "$(grep -c '^# disabled by cp scripts: <include executable' $C)"
  eq "InspIRCd: old TLS and open ciphers off" 1 "$(grep -c 'priority="NORMAL:-VERS-ALL:+VERS-TLS1.2:+VERS-TLS1.3"' $C)"
  eq "InspIRCd: guessable DIE and RESTART passwords replaced" "0 1" "$(grep -cE 'diepass="3456"|restartpass="7890"' $C) $(grep -cE 'diepass="[A-Za-z0-9]{24}" restartpass="[A-Za-z0-9]{24}"' $C)"
  eq "InspIRCd: new passwords saved" 2 "$(grep -c 'InspIRCd \(die\|restart\)pass' "$HW/state/cp-state/generated-passwords.txt")"; rm -f "$HW/state/cp-state/generated-passwords.txt"
  eq "InspIRCd: reported: weak operators, open operator, link, status page" "1 1 1 0 1 1 1" "$(has "any address may act as a web gateway") $(has "operator 'root' has a weak password") $(has "operator 'boss' has a weak password") $(has "operator 'anna'") $(has "operator 'boss' may log in from any") $(has "server 'hub.example.org' has a weak") $(has 'the status page')"
  eq "InspIRCd: people's passwords, deny tag and comment untouched" "1 1 1 1" "$(grep -c 'password="boss123"' $D) $(grep -c 'password="12345"' $C) $(grep -c '^<connect deny="203.0.113.\*" reason="no > here">$' $C) $(grep -c '^# <oper name="old" password="old">' $C)"
  eq "InspIRCd: operators named" 1 "$(has 'operators: root anna boss - compare')"
  eq "InspIRCd: private" "640 $U:$U 640 $U:$U" "$(mode $C) $(mode $D)"
  eq "InspIRCd: no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'boss123|Truhe|"3456"|linkpass')"
  eq "InspIRCd: runs and listens as before" "$U 1 1" "$(runs_as inspircd) $(listens 6667) $(listens 18067)"
  eq "InspIRCd: /config gone, server answers" "404" "$(app_c=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18067/config 2>/dev/null || true); echo "${app_c:-404}")"
  apps_conf 'INSPIRCD_PASSWORD="hall & \"garden\" 7"' 'INSPIRCD_OPER_PASSWORD="new-Oper-word-55"'; app_run --apply
  eq "InspIRCd: README password for users, not for deny" "3 0" "$(cat $C $D | grep -c 'password="hall &amp; &quot;garden&quot; 7"') $(grep 'connect deny' $C | grep -c password)"
  eq "InspIRCd: README password for weak operators only" "1 1 1" "$(grep -c 'name="boss" password="new-Oper-word-55"' $D) $(grep -c 'j4-Truhe' $D) $(listens 6667)"
  eq "InspIRCd: README passwords not shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'garden|new-Oper')"
done
# run as root by a drop-in
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(ircd)'; cp "$HW/stock" /etc/inspircd/inspircd.conf; chown irc:irc /etc/inspircd/inspircd.conf; svc inspircd
mkdir -p /etc/systemd/system/inspircd.service.d; printf '[Service]\nUser=root\nExecStart=\nExecStart=/usr/sbin/inspircd --nofork --nopid --runasroot\n' >/etc/systemd/system/inspircd.service.d/x.conf
app_run --apply; eq "InspIRCd: not root any more" "0 0" "$(grep -c '^User=root' /etc/systemd/system/inspircd.service.d/x.conf) $(cat /etc/systemd/system/inspircd.service.d/*.conf | grep -v '^#' | grep -c runasroot)"; rm -rf /etc/systemd/system/inspircd.service.d
eq "InspIRCd: stock file: only the two known passwords" 2 "$(diff "$HW/stock" /etc/inspircd/inspircd.conf | grep -oE '(die|restart)pass="[A-Za-z0-9]{24}"' | wc -l)"; eq "InspIRCd: stock file: nothing else" 1 "$(diff "$HW/stock" /etc/inspircd/inspircd.conf | grep -c '^>')"
apps_stop

# version 4 (FreeBSD ports; not in Debian or Ubuntu, so only its version text is played here): other names in the settings
apps_env freebsd chat-voice; apps_conf 'REQUIRED_SERVICES=(inspircd)'; N=/usr/local/etc/inspircd; rm -rf ${N:?}/*; mkdir -p $N/conf.d
printf '<include file="&dir.config;/conf.d/late.conf">\n<gateway type="webirc" password="j4-Truhe-Wolke-88" mask="*">\n<log method="file" level="debug" target="ircd.log">\n' >$N/inspircd.conf; printf '<connect name="late" allow="*" localmax="0">\n' >$N/conf.d/late.conf
printf '#!/bin/sh\necho InspIRCd-4.12.1\n' >"$FAKE/inspircd"; chmod 755 "$FAKE/inspircd"; svc inspircd; app_cycle $N/inspircd.conf $N/conf.d/late.conf
eq "InspIRCd 4: log level, include, web gateway" "1 1 1" "$(grep -c 'level="normal"' $N/inspircd.conf) $(grep -c 'localmax="100"' $N/conf.d/late.conf) $(has 'any address may act as a web gateway')"

# required but stopped: nothing is started to prove the settings, so they must be right by themselves
C=/etc/inspircd/inspircd.conf; D=/etc/systemd/system/inspircd.service.d; mkdir -p $D
starts() { setpriv --reuid=irc --regid=irc --clear-groups inspircd --nofork --nopid --config $C >/dev/null 2>&1 & sleep 1.5; kill -0 $! 2>/dev/null && { echo starts; kill $!; } || echo "does not start"; }
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(inspircd)' 'INSPIRCD_OPER_PASSWORD="new-Oper-word-55"'; svc inspircd; rm -f "$SD/active/inspircd" "$SD/enabled/inspircd"
printf '[Service]\nUser=root\nGroup=root\n' >$D/x.conf; mkdir -p /tmp/tools
{ sed 's/<security/<security runasuser="root" runasgroup="root"/; s/<power/<define name="stop" value="j4-Truhe-Wolke-88"><define name="lim" value="0">\n<power/; s/diepass="[^"]*"/diepass="\&stop;"/; s/localmax="3"/localmax="\&lim;"/' "$HW/stock"
  printf '<oper name="erna" password="&stop;" host="*@192.0.2.1" type="NetAdmin">\n<oper name="olga" password="&env.WORD;" host="*@192.0.2.1" type="NetAdmin">\n<execfiles motd="/bin/hostname">\n<module name="httpd_config">'; } >$C; chown irc:irc $C
app_cycle $C $D/x.conf
eq "InspIRCd: stopped: it starts with the result, also under the unit's account" "starts 1" "$(sed -i 's/&env.WORD;/x7-Lampe-Regen/' $C; starts) $(grep -c 'runasuser="irc" runasgroup=""' $C)"
eq "InspIRCd: a comment at the end has its line end" 1 "$(tail -c 1 $C | wc -l)"
eq "InspIRCd: values behind variables: the good password stays, no limit is seen" "1 1 1" "$(grep -c 'diepass="&stop;"' $C) $(grep -c 'name="erna" password="&stop;"' $C) $(grep -c 'localmax="100"' $C)"
eq "InspIRCd: programs for texts reported" 1 "$(has 'takes the text of files from programs (<execfiles>): /bin/hostname')"; rm -rf $D
cp "$HW/stock" $C; chown irc:irc $C
# the account taken out of the unit: the package's own comes back
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(inspircd)'; svc inspircd; D=/etc/systemd/system/inspircd.service.d; mkdir -p $D; printf '[Service]\nUser=\nGroup=\n' >$D/a.conf
app_cycle $C $D/a.conf; eq "inspircd: the unit's empty User= is gone" "0 1" "$(cat $D/*.conf | grep -cE '^(User|Group)=$') $(cat /lib/systemd/system/inspircd.service $D/*.conf | grep -c '^User=irc$')"; rm -rf $D
# broken settings behind a running server: a restart would end it for good
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(inspircd)'; cp "$HW/stock" $C; chown irc:irc $C; svc inspircd
svc_hook inspircd "setpriv --reuid=irc --regid=irc --clear-groups inspircd --nofork --nopid --config $C & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart inspircd
echo '<connect name="x" allow="*" localmax="0"' >>$C; cp $C "$HW/broken"; app_run --apply
eq "InspIRCd: broken settings: said so, untouched, the server goes on" "1 0 1" "$(has 'already fails with the settings as they are') $(cmp -s $C "$HW/broken"; echo $?) $(listens 6667)"; apps_stop; cp "$HW/stock" $C

apps_env linux chat-voice; app_run --audit
eq "InspIRCd not required: not reviewed" 1 "$(has 'InspIRCd is installed but not in REQUIRED_SERVICES')"
apps_end
