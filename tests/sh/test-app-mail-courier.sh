#!/usr/bin/env bash
# lib/apps/mail.sh, Courier IMAP and POP3 with the real servers: weak settings files are repaired on a stand-in Linux and a stand-in
# FreeBSD, all five services come up again, a real user can still log in, and old TLS versions are refused.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30   # seconds; a busy machine starts the real program slowly
apps_need authdaemond courier-imap courier-pop openssl
cp -a /etc/courier "$HW/courier"; useradd -m qamail; echo 'qamail:Tree-Lamp-52' | chpasswd
su qamail -s /bin/sh -c 'cd; maildirmake.courier Maildir || maildirmake Maildir' >/dev/null 2>&1
mkdir -p /run/courier/authdaemon; chown courier:courier /run/courier/authdaemon
say() { timeout 12 bash -c 'exec 3<>/dev/tcp/127.0.0.1/143 || exit; read -r -t 8 l <&3; for c; do printf "%s\r\n" "$c" >&3; while read -r -t 8 l <&3; do [[ $l == ${c%% *}\ * ]] && { echo "$l"; break; }; done; done' _ "$@" 2>/dev/null | cut -d' ' -f1-2 | tr -d '\r' | paste -sd' ' -; }
tls() { echo | timeout 8 openssl s_client -cipher 'ALL:@SECLEVEL=0' -connect 127.0.0.1:$1 -$2 ${3:+-starttls $3} 2>&1 | grep -cE '^New, TLS'; }

for sys in linux freebsd; do
  apps_env $sys mail; rm -rf /etc/courier; cp -a "$HW/courier" /etc/courier; C=/etc/courier A=/etc/courier; U=(courier-authdaemon courier-imap courier-imap-ssl courier-pop courier-pop-ssl)
  if [[ $sys == freebsd ]]; then
    # The programs only know Debian's folder, so FreeBSD's two folders are links to it.
    U=(courier-authdaemond courier-imap-imapd courier-imap-imapd-ssl courier-imap-pop3d courier-imap-pop3d-ssl); mkdir -p /usr/local/etc; C=/usr/local/etc/courier-imap A=/usr/local/etc/authlib; ln -sfn /etc/courier $C; ln -sfn /etc/courier $A; fi
  apps_conf "REQUIRED_SERVICES=(${U[1]} ${U[3]})"
  sed -i -E 's/^DEBUG_LOGIN=.*/DEBUG_LOGIN=2/' $A/authdaemonrc; chmod 644 $A/authdaemonrc
  sed -i -E 's/^#? ?IMAPDEBUGFILE=.*/IMAPDEBUGFILE="imaplog.dat"/; s/^IMAP_UMASK=.*/IMAP_UMASK=000/' $C/imapd; printf 'IMAPDSTARTTLS=NO\ntouch /tmp/courier-qa\n' >>$C/imapd; chmod 666 $C/imapd
  printf 'TLS_PRIORITY="NORMAL:+VERS-TLS1.0"\n' >>$C/imapd-ssl; printf 'TLS_PRIORITY="SECURE128"\n' >>$C/pop3d-ssl
  sed -i -E 's/^POP3_STARTTLS=.*/POP3_STARTTLS=NO/' $C/pop3d-ssl; chmod 644 $C/imapd.pem
  printf 'DB_PASS="hidden-word-77"\n' >$A/authmysqlrc; chmod 644 $A/authmysqlrc; chown root:root $A/authmysqlrc
  start() { svc_hook "$1" "$2 stop; sleep 0.3; $2 start; for i in 1 2 3 4 5 6 7 8 9 10; do [[ -s $3 ]] && kill -0 \$(cat $3) && { cat $3 >\$PIDFILE; exit 0; }; sleep 0.3; done; exit 1"; }
  P=(/run/courier/authdaemon/pid /run/courier/imapd.pid /run/courier/imapd-ssl.pid /run/courier/pop3d.pid /run/courier/pop3d-ssl.pid); B=(authdaemond imapd imapd-ssl pop3d pop3d-ssl); N=("" 143 993 110 995)
  for i in 0 1 2 3 4; do svc "${U[i]}" ${N[i]}; start "${U[i]}" "${B[i]}" "${P[i]}"; "$FAKE/svc-do" restart "${U[i]}"; done
  eq "the weak server works, with old TLS" "a OK 1" "$(say 'a LOGIN qamail Tree-Lamp-52') $(tls 993 tls1)"
  app_cycle $A/authdaemonrc $A/authmysqlrc $C/imapd $C/imapd-ssl $C/pop3d $C/pop3d-ssl $C/imapd.pem
  eq "passwords stay out of the logs" "0 " "$(app_v DEBUG_LOGIN $A/authdaemonrc) $(app_v IMAPDEBUGFILE $C/imapd)"
  eq "mail files, encryption offered" "022 YES YES YES" "$(app_v IMAP_UMASK $C/imapd) $(app_v IMAPDSTARTTLS $C/imapd) $(app_v IMAPDSTARTTLS $C/imapd-ssl) $(app_v POP3_STARTTLS $C/pop3d-ssl)"
  eq "TLS 1.2 on both, an own choice of ciphers kept" "NORMAL:-VERS-TLS1.0:-VERS-TLS1.1 SECURE128:-VERS-TLS1.0:-VERS-TLS1.1" "$(app_v TLS_PRIORITY $C/imapd-ssl | tr -d '"') $(app_v TLS_PRIORITY $C/pop3d-ssl | tr -d '"')"
  eq "files with passwords and keys private" "640 root:courier 640 root:courier 640 root:courier 644 root:root" "$(mode $A/authdaemonrc) $(mode $A/authmysqlrc) $(mode $C/imapd.pem) $(mode $C/imapd)"
  eq "a command in a settings file is reported" 1 "$(grep -c 'imapd is run by root.s start script and has more than settings in line [0-9]* - look' "$OUT")"
  eq "plain-text passwords only reported" "0 2" "$(app_v IMAP_TLS_REQUIRED $C/imapd-ssl) $(grep -c 'REPORT.*passwords may cross the network' "$OUT")"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -c 'hidden-word')"
  eq "the user logs in, old TLS is refused" "a OK 0 0 1 0 1 0" "$(say 'a LOGIN qamail Tree-Lamp-52') $(tls 993 tls1) $(tls 993 tls1_1) $(tls 993 tls1_2) $(tls 995 tls1_1) $(tls 995 tls1_2) $(tls 143 tls1_1 imap)"
  eq "a wrong password is refused" "a NO" "$(say 'a LOGIN qamail wrong')"
  if [[ $sys == linux ]]; then
    apps_conf 'MAIL_REQUIRE_TLS="yes"'; app_run --apply
    eq "MAIL_REQUIRE_TLS" "1 1" "$(app_v IMAP_TLS_REQUIRED $C/imapd-ssl) $(app_v POP3_TLS_REQUIRED $C/pop3d-ssl)"
    eq "... no login without TLS, one with TLS" "a NO 1" "$(say 'a LOGIN qamail Tree-Lamp-52') $( (sleep 2; printf 'a LOGIN qamail Tree-Lamp-52\r\n'; sleep 2) | timeout 10 openssl s_client -quiet -connect 127.0.0.1:993 2>/dev/null | grep -c '^a OK')"
  fi
done

# FreeBSD builds Courier with OpenSSL, which reads other settings. Only the edit is tested here: Debian's program ignores them.
apps_stop; rm -rf /etc/courier; cp -a "$HW/courier" /etc/courier; apps_env freebsd mail; _stand_in ldd 'echo "libssl.so.35 => /usr/lib/libssl.so.35"'; apps_conf 'REQUIRED_SERVICES=(courier-imap)'
sed -i 's/^TLS_STARTTLS_PROTOCOL=.*/TLS_STARTTLS_PROTOCOL="TLSv1"/' /etc/courier/pop3d-ssl; printf 'TLS_CIPHER_LIST="ALL:!LOW:+NULL"\n' >>/etc/courier/imapd-ssl; printf 'TLS_PROTOCOL="TLSv1.3"\n' >>/etc/courier/pop3d-ssl
# What the start script of the port makes of it: port 993, and the normal port with STARTTLS
protocols() { sh -c '. "$1"; echo "$TLS_PROTOCOL $TLS_STARTTLS_PROTOCOL"' _ "$1"; }
eq "the sample as it is: no lower limit at all" " " "$(protocols /etc/courier/imapd-ssl)"
app_cycle /etc/courier/imapd-ssl /etc/courier/pop3d-ssl
eq "OpenSSL: versions on both ports" "TLSv1.2 TLSv1.2|TLSv1.3 TLSv1.2" "$(protocols /etc/courier/imapd-ssl)|$(protocols /etc/courier/pop3d-ssl)"
printf 'TLS_PROTOCOL="TLSv1.3"\nTLS_STARTTLS_PROTOCOL="$TLS_PROTOCOL"\n' >/etc/courier/imapd-ssl; app_run --apply; eq "a protocol that is set above it counts" "TLSv1.3 TLSv1.3" "$(protocols /etc/courier/imapd-ssl)"
cp "$HW/courier/imapd-ssl" /etc/courier/imapd-ssl; printf 'TLS_CIPHER_LIST="ALL:!LOW:+NULL"\n' >>/etc/courier/imapd-ssl; app_run --apply
eq "OpenSSL: versions and ciphers" 'TLSv1.2 "TLSv1.2"  "TLSv1.3" "TLSv1.2"' "$(app_v TLS_PROTOCOL /etc/courier/imapd-ssl | tr -d '"') $(app_v TLS_STARTTLS_PROTOCOL /etc/courier/imapd-ssl) $(app_v TLS_CIPHER_LIST /etc/courier/imapd-ssl) $(app_v TLS_PROTOCOL /etc/courier/pop3d-ssl) $(app_v TLS_STARTTLS_PROTOCOL /etc/courier/pop3d-ssl)"

# certificate and key in two files: only the key is private
sed -n '/BEGIN CERT/,/END CERT/p' "$HW/courier/imapd.pem" >/etc/ssl/qa-cert.pem; sed -n '/BEGIN.*KEY/,/END.*KEY/p' "$HW/courier/imapd.pem" >/etc/ssl/qa-key.pem; chmod 644 /etc/ssl/qa-*.pem
rm -rf /etc/courier; cp -a "$HW/courier" /etc/courier; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(courier-imap)'; sed -i 's,^TLS_CERTFILE=.*,TLS_CERTFILE=/etc/ssl/qa-cert.pem,' /etc/courier/imapd-ssl; echo 'TLS_PRIVATE_KEYFILE=/etc/ssl/qa-key.pem' >>/etc/courier/imapd-ssl
app_run --apply; eq "a certificate alone stays readable" "644 root:root 640 root:courier" "$(mode /etc/ssl/qa-cert.pem) $(mode /etc/ssl/qa-key.pem)"

# the same key in another program's settings, and MAIL_REQUIRE_TLS without a key
mkdir -p /etc/exim4; echo 'tls_privatekey = /etc/ssl/qa-key.pem' >/etc/exim4/qa.conf; chmod 644 /etc/ssl/qa-key.pem; app_run --apply; eq "a key exim uses is only reported" "644 1" "$(/usr/bin/stat -c %a /etc/ssl/qa-key.pem) $(grep -c 'REPORT.*every account can read /etc/ssl/qa-key.pem.*exim4/qa.conf' "$OUT")"; rm -r /etc/exim4
apps_conf 'MAIL_REQUIRE_TLS="yes"'; sed -i '/^TLS_PRIVATE_KEYFILE/d' /etc/courier/imapd-ssl; app_run --apply; eq "MAIL_REQUIRE_TLS: not where the key is missing" "0 1 1" "$(app_v IMAP_TLS_REQUIRED /etc/courier/imapd-ssl) $(app_v POP3_TLS_REQUIRED /etc/courier/pop3d-ssl) $(grep -c 'REPORT.*MAIL_REQUIRE_TLS needs a certificate with its key first (IMAP' "$OUT")"

# the package's own files: only the TLS versions
apps_stop; rm -rf /etc/courier; cp -a "$HW/courier" /etc/courier; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(courier-imap)'; svc courier-imap; svc courier-pop
app_run --apply; eq "stock files: two lines" "2" "$(diff -r "$HW/courier" /etc/courier | grep -c '^[<>]')"
apps_env linux mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Courier IMAP and POP3 is installed but not in REQUIRED_SERVICES')"
apps_end
