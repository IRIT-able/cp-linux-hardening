#!/usr/bin/env bash
# lib/apps/mail.sh, Cyrus IMAP with the real server: a settings file that lets everyone in is repaired on a stand-in Linux and a
# stand-in FreeBSD (Debian's program with FreeBSD's paths), the server starts with it, and only the real user can log in.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30   # seconds; a busy machine starts the real program slowly
apps_need cyrmaster cyrus-imapd cyrus-pop3d sasl2-bin libsasl2-modules openssl
cp /etc/imapd.conf "$HW/imapd"; cp /etc/cyrus.conf "$HW/cyrus"
# The master ends its whole process group when it is stopped, so the tests give it one of its own (setsid).
# nntpd and httpd are packages of their own; with their lines the master does not start.
sed -i -E 's/^([[:space:]]*(nntp|http)[[:space:]])/#\1/' "$HW/cyrus"
cyrus makedirs >/dev/null 2>&1; mkdir -p /run/cyrus/socket /run/cyrus/lock /run/cyrus/proc; chown -R cyrus:mail /run/cyrus
echo 'Tree-Lamp-52' | saslpasswd2 -p -c anna; chown root:sasl /etc/sasldb2
mkdir -p /etc/ssl/qa; openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=mail.example.org -keyout /etc/ssl/qa/key.pem -out /etc/ssl/qa/cert.pem 2>/dev/null
printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/qa-sync; chmod 755 /usr/local/sbin/qa-sync; cp -p /usr/local/sbin/qa-sync /usr/local/sbin/qa-wanted
FREE='for i in $(seq 40); do /usr/bin/ss -H -lnt | grep -qE ":(143|110|4190) " || break; sleep 0.25; done'   # systemd waits for the old master too
UP='for i in $(seq 80); do n=$(/usr/bin/ss -H -lnt | grep -cE ":(143|110|4190) "); (( n > 2 )) && exit 0; kill -0 $! || exit 1; sleep 0.25; done; exit 1'
say() { # command... -> what the server answers on port 143
  timeout 12 bash -c 'exec 3<>/dev/tcp/127.0.0.1/143 || exit; read -r -t 8 l <&3; for c; do printf "%s\r\n" "$c" >&3; while read -r -t 8 l <&3; do [[ $l == ${c%% *}\ * ]] && { echo "$l"; break; }; done; done' _ "$@" 2>/dev/null | cut -d' ' -f1-2 | tr -d '\r' | paste -sd' ' -; }

for sys in linux freebsd; do
  apps_env $sys mail; E=/etc S=cyrus-imapd; [[ $sys == freebsd ]] && { E=/usr/local/etc S=cyrus_imapd; }
  apps_conf "REQUIRED_SERVICES=($([[ $sys == linux ]] && echo cyrus-imapd || echo cyrus-imapd38))" 'MAIL_KEEP_PROGRAMS=(/usr/local/sbin/qa-wanted)'
  C=$E/imapd.conf M=$E/cyrus.conf
  sed -E 's/^(allowanonymouslogin): .*/\1: yes/; s/^(sasl_pwcheck_method): .*/\1: alwaystrue/; s/^(umask): .*/\1: 000/' "$HW/imapd" >$C
  printf 'admins: cyrus anyone\nsasl_mech_list: PLAIN LOGIN ANONYMOUS\nimap_allowanonymouslogin: yes\ndefaultacl: anyone lrswipkxtea cyrus lrs\nsasl_log_level: 7\ndebug: 1\ntls_versions: tls1_0 tls1_1 tls1_2\ntls_ciphers: ALL:NULL\ntls_server_cert: /etc/ssl/qa/cert.pem\ntls_server_key: /etc/ssl/qa/key.pem\nsync_password: hidden-word-77\nfailedloginpause: 0\n' >>$C
  sed -E 's,^EVENTS \{,&\n\tsync cmd="/usr/local/sbin/qa-sync" period=5\n\tother cmd="/usr/local/sbin/qa-wanted" period=5,' "$HW/cyrus" >$M
  chown root:root $C $M; chmod 644 $C; chmod 666 $M; chmod 644 /etc/ssl/qa/key.pem; chmod 664 /etc/sasldb2
  if [[ $sys == freebsd ]]; then ln -sf $C /etc/imapd.conf; echo 'cyrus_imapd_enable="YES"' >/etc/rc.conf; mkdir -p /usr/local/cyrus/libexec; ln -sf /usr/sbin/cyrmaster /usr/local/cyrus/libexec/master; fi
  svc $S 143 110; svc_hook $S "$FREE; setsid cyrmaster -C $C -M $M & echo \$! >\$PIDFILE; $UP"; "$FAKE/svc-do" restart $S
  eq "the weak server lets everyone in" "a OK a OK" "$(say 'a LOGIN anonymous x') $(say 'a LOGIN anna wrong')"
  app_cycle $C $M /etc/ssl/qa/key.pem /etc/sasldb2
  eq "no anonymous login, for no service" "no no" "$(app_v allowanonymouslogin: $C)$(app_v allowanonymouslogin $C) $(app_v imap_allowanonymouslogin $C)"
  eq "passwords are checked" auxprop "$(app_v sasl_pwcheck_method $C)"
  eq "lists without everybody" "cyrus|PLAIN LOGIN|anyone lrsip cyrus lrs" "$(app_v admins $C)|$(app_v sasl_mech_list $C)|$(app_v defaultacl $C)"
  eq "logs, mode of mail files, a pause after a wrong password" "2 no 077 3" "$(app_v sasl_log_level $C) $(app_v debug $C) $(app_v umask $C) $(app_v failedloginpause $C)"
  eq "TLS" "tls1_2 tls1_3|" "$(app_v tls_versions $C)|$(app_v tls_ciphers $C)"
  eq "settings with a password are private" "640 root:mail 644 root:root" "$(mode $C) $(mode $M)"
  eq "key and password file private" "640 root:mail 660 root:sasl" "$(mode /etc/ssl/qa/key.pem) $(mode /etc/sasldb2)"
  eq "foreign program off, the README's stays" "1 1" "$(grep -c '^# disabled by cp scripts.*qa-sync' $M) $(grep -c '^[[:space:]]*other cmd="/usr/local/sbin/qa-wanted"' $M)"
  eq "plain-text passwords only reported" "yes 1" "$(app_v allowplaintext $C) $(has 'passwords may cross the network unencrypted')"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" "$HW/audit" | grep -c 'hidden-word')"
  eq "only the real user gets in" "a NO a NO a OK" "$(say 'a LOGIN anonymous x') $(say 'a LOGIN anna wrong') $(say 'a LOGIN anna Tree-Lamp-52')"
  eq "ports kept" 2 "$(/usr/bin/ss -H -lnt 2>/dev/null | grep -cE '0\.0\.0\.0:(143|110) ')"
  if [[ $sys == linux ]]; then
    apps_conf 'MAIL_REQUIRE_TLS="yes"'; app_run --apply
    eq "MAIL_REQUIRE_TLS: no password without TLS" "no a NO" "$(app_v allowplaintext $C) $(say 'a LOGIN anna Tree-Lamp-52')"
    eq "... and the login works with TLS" 1 "$( (sleep 2; printf 'a LOGIN anna Tree-Lamp-52\r\n'; sleep 2) | timeout 10 openssl s_client -quiet -starttls imap -connect 127.0.0.1:143 2>/dev/null | grep -c '^a OK')"
  fi
done

# every process as root, and one setting that keeps the server from answering
rm -f /etc/imapd.conf; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(cyrus-imapd)'; cp "$HW/imapd" /etc/imapd.conf; cp "$HW/cyrus" /etc/cyrus.conf; echo 'cyrus_user: root' >>/etc/imapd.conf; mkdir -p /var/lib/cyrus/qa; touch /var/lib/cyrus/qa/x; chown -R root /var/lib/cyrus/qa
rm -f /run/cyrus-master.pid; svc cyrus-imapd 143 110 4190;   # in a container ss sees the ports of root's processes only
 svc_hook cyrus-imapd "$FREE; setsid cyrmaster -C /etc/imapd.conf -M /etc/cyrus.conf & echo \$! >\$PIDFILE; $UP"; "$FAKE/svc-do" restart cyrus-imapd
app_cycle /etc/imapd.conf; eq "not root" " cyrus" "$(app_v cyrus_user /etc/imapd.conf) $(/usr/bin/stat -c %U /var/lib/cyrus/qa/x)"
eq "the server runs as cyrus" cyrus "$(ps -o user= -p "$(cat "$SD/pid/cyrus-imapd")" | tr -d ' ')"

# built from source: the server's own programs are in no package and stay, others still go
rm -f /etc/imapd.conf; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(cyrus-imapd)'; cp "$HW/imapd" /etc/imapd.conf; mkdir -p /usr/local/cyrus/{libexec,bin}; rm -f /usr/local/cyrus/libexec/master; printf '#!/bin/sh\n' | tee /usr/local/cyrus/libexec/master >/usr/local/cyrus/bin/qa-prune; chmod 755 /usr/local/cyrus/*/*
sed -E 's,^EVENTS \{,&\n\tprune cmd="/usr/local/cyrus/bin/qa-prune" period=5\n\tsync cmd="/usr/local/sbin/qa-sync" period=5,' "$HW/cyrus" >/etc/cyrus.conf; svc cyrus-imapd
app_run --apply; eq "own programs of a server built from source" "1 1" "$(grep -cE '^[[:space:]]*prune cmd' /etc/cyrus.conf) $(grep -c '^# disabled by cp scripts.*qa-sync' /etc/cyrus.conf)"; rm -rf /usr/local/cyrus

# A service people use that runs a foreign program is only reported: without its line there is no IMAP at all.
fresh() { rm -f /etc/imapd.conf; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(cyrus-imapd)'; cp "$HW/imapd" /etc/imapd.conf; cp "$HW/cyrus" /etc/cyrus.conf; svc cyrus-imapd; }
fresh; sed -i -E 's,^([[:space:]]+imap[[:space:]]+)cmd="imapd -U 30" listen="imap",\1cmd="/usr/local/sbin/qa-sync -U 30" listen="0.0.0.0:143",; s,^SERVICES \{,&\n\tother cmd="/usr/local/sbin/qa-sync" listen="0.0.0.0:4444",' /etc/cyrus.conf; app_run --apply
eq "a foreign program behind IMAP stays, one on an own port goes" "1 1 1" "$(grep -cE '^[[:space:]]+imap[[:space:]]+cmd="/usr/local/sbin/qa-sync' /etc/cyrus.conf) $(grep -c '^# disabled by cp scripts.*4444' /etc/cyrus.conf) $(grep -c 'REPORT.*service imap in .* runs /usr/local/sbin/qa-sync' "$OUT")"
# included files, in both ways the program takes, one from the other
fresh; sed -i '/^allowanonymouslogin/d' /etc/imapd.conf; echo '@INCLUDE:/etc/imapd-1.conf' >>/etc/imapd.conf; echo '@include: /etc/imapd-2.conf' >/etc/imapd-1.conf; echo 'allowanonymouslogin: yes' >/etc/imapd-2.conf; chmod 644 /etc/imapd-?.conf
app_run --apply; eq "an included file is repaired" "allowanonymouslogin: no" "$(/usr/lib/cyrus/bin/cyr_info -C /etc/imapd.conf conf-all | grep '^allowanonymouslogin'; cat /etc/imapd-2.conf | grep -v 'allowanonymouslogin: no')"; rm /etc/imapd-?.conf
# refusing unencrypted logins needs a key that works
openssl genrsa -out /etc/ssl/qa/other.pem 2048 2>/dev/null; cp /etc/ssl/qa/key.pem /etc/ssl/qa/shut.pem; chmod 600 /etc/ssl/qa/shut.pem; chown root:root /etc/ssl/qa/*; chmod 644 /etc/ssl/qa/other.pem /etc/ssl/qa/key.pem
for k in other shut key; do fresh; apps_conf 'MAIL_REQUIRE_TLS="yes"'; printf "tls_server_cert: /etc/ssl/qa/cert.pem\ntls_server_key: /etc/ssl/qa/$k.pem\n" >>/etc/imapd.conf; app_run --apply; eq "MAIL_REQUIRE_TLS with $k.pem" "$([[ $k == key ]] && echo "no 0" || echo "yes 1")" "$(app_v allowplaintext /etc/imapd.conf) $(grep -c 'REPORT.*MAIL_REQUIRE_TLS needs' "$OUT")"; done
# files that another program reads as its own account
mkdir -p /etc/exim4 /etc/postfix; echo 'tls_privatekey = /etc/ssl/qa/key.pem' >/etc/exim4/qa.conf; echo 'smtpd_sasl_auth_enable = yes' >/etc/postfix/main.cf; id postfix >/dev/null 2>&1 || useradd -r postfix; chown root:root /etc/ssl/qa/key.pem; chmod 644 /etc/ssl/qa/key.pem /etc/sasldb2
fresh; printf 'tls_server_cert: /etc/ssl/qa/cert.pem\ntls_server_key: /etc/ssl/qa/key.pem\n' >>/etc/imapd.conf; app_run --apply
eq "a key exim uses and passwords Postfix uses: only reported" "644 644 2" "$(/usr/bin/stat -c %a /etc/ssl/qa/key.pem) $(/usr/bin/stat -c %a /etc/sasldb2) $(grep -cE 'REPORT.*every account can read /etc/(ssl/qa/key.pem|sasldb2)' "$OUT")"
usermod -aG sasl postfix; app_run --apply; eq "... Postfix is in the file's group: closed" "640 root:sasl" "$(mode /etc/sasldb2)"; rm -r /etc/exim4 /etc/postfix

# the package's own files
rm -f /etc/imapd.conf; apps_env linux mail; apps_conf 'REQUIRED_SERVICES=(cyrus-imapd)'; cp "$HW/imapd" /etc/imapd.conf; cp "$HW/cyrus" /etc/cyrus.conf; chmod 644 /etc/imapd.conf /etc/cyrus.conf; svc cyrus-imapd
app_run --apply; eq "stock files: nothing changed" "" "$(diff "$HW/imapd" /etc/imapd.conf; diff "$HW/cyrus" /etc/cyrus.conf; svc_calls)"
apps_env linux mail; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Cyrus IMAP is installed but not in REQUIRED_SERVICES')"
apps_end
