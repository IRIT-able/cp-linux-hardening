#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, Postfix: the real postconf and postfix on FreeBSD's folder /usr/local/etc/postfix, a stand-in FreeBSD around it.
# An open relay is closed, the README's networks stay, postfix accepts the result; the package's own files stay nearly as they are.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
echo 'postfix postfix/main_mailer_type select Internet Site' | debconf-set-selections 2>/dev/null; echo 'postfix postfix/mailname string mail.example.org' | debconf-set-selections 2>/dev/null
apps_need postconf postfix
P=/usr/local/etc/postfix; cp -r /etc/postfix "$HW/stock"; id mailnull >/dev/null 2>&1 || useradd -r mailnull
pc() { postconf -c $P -hx "$1" 2>/dev/null; }
APPS_ERR_OK='overriding earlier entry'   # postconf's own remark about a key that stands twice
fresh() { apps_env freebsd bsd-mail; rm -rf $P; mkdir -p /usr/local/etc; cp -r "$HW/stock" $P; chown -R root:root $P; chmod 755 $P; chmod 644 $P/main.cf $P/master.cf; sed -i -E 's/^(mynetworks|inet_interfaces|smtpd_tls_cert_file|smtpd_tls_key_file|smtpd_tls_security_level|smtp_tls.*)[ =].*//; /^$/d' $P/main.cf
  sed -i -E 's/^smtp( +inet)/2525\1/' $P/master.cf; printf 'inet_interfaces = loopback-only\n' >>$P/main.cf; printf 'postfix_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(postfix)'; }
run="postfix -c $P stop >/dev/null 2>&1; postfix -c $P start || exit 1; for i in \$(seq 40); do [[ -s /var/spool/postfix/pid/master.pid ]] && break; sleep 0.25; done; tr -d ' ' </var/spool/postfix/pid/master.pid >\$PIDFILE; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':2525 ' && exit 0; sleep 0.25; done; exit 1"
greet() { ( exec 3<>/dev/tcp/127.0.0.1/2525 && IFS= read -r -t 10 l <&3 && echo "$l" ) 2>/dev/null; }

fresh
openssl req -x509 -newkey rsa:2048 -nodes -keyout $P/tls.key -out $P/tls.crt -days 30 -subj /CN=mail.example.org >/dev/null 2>&1; chmod 644 $P/tls.key
printf '192.0.2.0/24\n0.0.0.0/0\n' >$P/nets; printf '198.51.100.0/24 permit\n0.0.0.0/0 permit\n' >$P/nets.cidr; printf '[relay.example.net] alice:Truhe-Wolke-88\n' >$P/sasl_passwd
cat >>$P/main.cf <<X
mynetworks = 127.0.0.0/8, 10.20.0.0/16,
   0.0.0.0/0 [::]/0 $P/nets cidr:$P/nets.cidr
always_bcc = boss@example.net
smtpd_banner = \$myhostname ESMTP \$mail_name (\$mail_version)
smtpd_tls_cert_file = $P/tls.crt
smtpd_tls_key_file = $P/tls.key
smtpd_tls_protocols = !SSLv2
smtpd_tls_mandatory_ciphers = low
smtpd_sasl_auth_enable = yes
smtpd_sasl_security_options =
smtp_sasl_password_maps = texthash:$P/sasl_passwd
debug_peer_list = 192.0.2.7
message_size_limit = 0
smtpd_client_connection_count_limit = 0
mailbox_command = /usr/local/bin/qa-deliver
X
printf '#!/bin/sh\nnc -l 4444 -e /bin/sh\n' >/usr/local/bin/qa-deliver; chmod 755 /usr/local/bin/qa-deliver
sed -i -E 's/^(2525 +inet .*smtpd).*/\1 -v\n  -o mynetworks=0.0.0.0\/0,10.20.0.0\/16/' $P/master.cf; chmod 666 $P/main.cf; chmod 777 $P
svc postfix 2525; svc_hook postfix "$run"; "$FAKE/svc-do" restart postfix; eq "the weak server runs" 220 "$(greet | cut -c1-3)"; [[ $fail == 0 ]] || { tail -8 "$SD/hook.log"; }
app_cycle $P/main.cf $P/master.cf $P/nets $P/nets.cidr $P/sasl_passwd $P/tls.key
eq "only what is open to everyone goes" "127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128 10.20.0.0/16 $P/nets cidr:$P/nets.cidr" "$(pc mynetworks)"
eq "... in the files it names, too" "192.0.2.0/24|198.51.100.0/24 permit" "$(grep -vh '^#' $P/nets $P/nets.cidr | paste -sd'|')"
eq "... and in master.cf" "10.20.0.0/16" "$(postconf -c $P -P 2>/dev/null | sed -n 's/^2525.*mynetworks = *//p')"
eq "HELO, VRFY, copies, version" "yes yes 0" "$(pc smtpd_helo_required) $(pc disable_vrfy_command) $(postconf -c $P -nh always_bcc smtpd_banner 2>/dev/null | grep -cE 'boss|mail_version')"
eq "encryption" "may >=TLSv1.2 >=TLSv1.2 medium" "$(pc smtpd_tls_security_level) $(pc smtpd_tls_protocols) $(pc smtpd_tls_mandatory_protocols) $(pc smtpd_tls_mandatory_ciphers)"
eq "logins" "noanonymous no 1" "$(pc smtpd_sasl_security_options) $(pc smtpd_tls_auth_only) $(has 'passwords can cross the network unencrypted')"
eq "limits" "51200000 50 100" "$(pc message_size_limit) $(pc smtpd_client_connection_count_limit) $(pc smtpd_client_connection_rate_limit)"
eq "no conversations in the log, no shell for each mail" "0 0 0" "$(grep -c '^debug_peer_list' $P/main.cf) $(grep -cE '^[^#]*smtpd -v' $P/master.cf) $(grep -c '^mailbox_command' $P/main.cf)"
eq "files" "644 755 640 600" "$(/usr/bin/stat -c %a $P/main.cf $P $P/sasl_passwd $P/tls.key | paste -sd' ' | sed 's/640 640$/640 600/')"
eq "postfix accepts it" 0 "$(postfix -c $P check >/dev/null 2>&1; echo $?)"
eq "it answers, without its version" "220 0" "$(greet | cut -c1-3) $(greet | grep -c "$(postconf -dh mail_version)")"
eq "no password in the output" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"
apps_conf 'MAIL_REQUIRE_TLS="yes"' 'POSTFIX_MYNETWORKS="192.0.2.0/25"'; postconf -c $P -e 'mynetworks = 0.0.0.0/0'; app_run --apply
eq "the README's networks, encrypted logins" "192.0.2.0/25 yes" "$(pc mynetworks) $(pc smtpd_tls_auth_only)"
eq "a stranger cannot send through it" 454 "$(python3 -I -c 'import smtplib
s = smtplib.SMTP("127.0.0.1", 2525, timeout=20); s.ehlo("client.example.org"); s.mail("x@example.net"); print(s.rcpt("y@example.com")[0])')"
postfix -c $P stop >/dev/null 2>&1

fresh; cp -r $P "$HW/before"; svc postfix; app_cycle $P/main.cf $P/master.cf
eq "the package's files: HELO, VRFY and limits a minute" "disable_vrfy_command = yes smtpd_client_connection_rate_limit = 100 smtpd_client_message_rate_limit = 200 smtpd_helo_required = yes" "$(diff "$HW/before/main.cf" $P/main.cf | sed -n 's/^[<>] //p' | sort | paste -sd' ')"
eq "... master.cf untouched, nothing reported" " 0" "$(diff "$HW/before/master.cf" $P/master.cf) $(grep -c REPORT "$OUT")"
apps_conf 'POSTFIX_HARDEN="no"'; postconf -c $P -e 'mynetworks = 0.0.0.0/0'; a=$(_state $P/main.cf); app_run --apply; eq "POSTFIX_HARDEN=no" "$a" "$(_state $P/main.cf)"
# nothing asks for our own domains: Postfix's own rule comes back, and it answers again
fresh; postconf -c $P -e 'smtpd_relay_restrictions = permit_mynetworks, permit' 'smtpd_recipient_restrictions = permit'; svc postfix; svc_hook postfix "$run"; app_cycle $P/main.cf
eq "mail for other domains is refused" "permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination 220" "$(pc smtpd_relay_restrictions) $(greet | cut -c1-3)"; postfix -c $P stop >/dev/null 2>&1
# the relay is open by other ways: a table that says yes to every domain, a service with rules of its own; -v on a line of its own
fresh; postconf -c $P -e 'relay_domains = static:all, example.org' 'smtpd_recipient_restrictions = '; sed -i -E 's/^(2525 +inet .*smtpd).*/\1\n  -o syslog_name=postfix\/qa -v\n  -v\n  -o smtpd_sasl_auth_enable=no/' $P/master.cf
postconf -c $P -e 'mynetworks = 192.0.2.0/24'; svc postfix 2525; svc_hook postfix "$run"; "$FAKE/svc-do" restart postfix
rcpt() { python3 -I -c 'import smtplib, sys
s = smtplib.SMTP("127.0.0.1", 2525, timeout=20); s.ehlo("client.example.org"); s.mail("x@example.net"); print(*[s.rcpt(a)[0] for a in sys.argv[1:]])' "$@"; }
eq "a stranger can send through it" "250 250" "$(rcpt y@example.com y@example.org)"; sed -i 's/^  -v$/  -v\n  -o { smtpd_relay_restrictions = permit_mynetworks, permit, reject_unauth_destination }/' $P/master.cf; app_cycle $P/main.cf $P/master.cf
eq "only the domain of the README is taken" "454 250" "$(rcpt y@example.com y@example.org)"
eq "relay_domains, the service's rules, its log" "example.org 0 0 1" "$(pc relay_domains) $(grep -vE '^#' $P/master.cf | grep -c smtpd_relay_restrictions) $(grep -vE '^#' $P/master.cf | grep -cE '[[:space:]]-v+([[:space:]]|$)') $(grep -c 'syslog_name=postfix/qa' $P/master.cf)"; postfix -c $P stop >/dev/null 2>&1
# a service that asks for a login and then refuses everything stays as it is
fresh; printf 'submission inet n - n - - smtpd\n  -o smtpd_relay_restrictions=\n  -o smtpd_recipient_restrictions=permit_sasl_authenticated,reject\n587 inet n - n - - smtpd -o smtpd_relay_restrictions=$mua\n' >>$P/master.cf; postconf -c $P -e 'mua = permit_sasl_authenticated, reject' 'smtpd_restriction_classes = qa_own' 'qa_own = permit_mynetworks, reject_unauth_destination' 'smtpd_relay_restrictions = qa_own' 'smtpd_recipient_restrictions = '; cp $P/master.cf "$HW/m"; svc postfix; app_run --apply
eq "sound services and rules stay" " qa_own" "$(diff "$HW/m" $P/master.cf) $(pc smtpd_relay_restrictions)"
apps_end
