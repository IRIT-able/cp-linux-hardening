#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, Exim: Debian's program with FreeBSD's one settings file, a stand-in FreeBSD around it. A weak file is repaired,
# the program accepts the result and answers on its port; the sample file of the port (Exim's own configure.default) stays nearly as it is.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need exim4 exim4-daemon-heavy; id mailnull >/dev/null 2>&1 || useradd -r -g mail mailnull
# On FreeBSD the account's own group (mailnull) is not the one Exim runs with (mail).
groupadd -f qamail; usermod -g qamail Debian-exim
( cd "$HW" && apt-get download exim4-base >/dev/null 2>&1 && dpkg-deb -x exim4-base_*.deb x ) </dev/null
S=$(find "$HW/x/usr/share/doc" /usr/share/doc/exim4-base -name 'example.conf*' 2>/dev/null | head -1); [[ -n $S ]] || { echo "SKIP: Exim's sample file is not in its package"; exit 0; }
case $S in *.gz) zcat "$S" ;; *) cat "$S" ;; esac | sed 's,SYSTEM_ALIASES_FILE,/etc/aliases,' >"$HW/stock"
D=/usr/local/etc/exim C=/usr/local/etc/exim/configure; bin=$(command -v exim4)
start="for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':2525 ' || break; sleep 0.25; done; $bin -C $C -bdf -oX 2525 & echo \$! >\$PIDFILE; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':2525 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"
fresh() { apps_env freebsd bsd-mail; rm -rf $D; mkdir -p $D /var/spool/exim /var/log/exim; rm -rf /var/log/exim/* /var/spool/exim/*; chown Debian-exim /var/spool/exim /var/log/exim; chmod 750 /var/spool/exim /var/log/exim; printf 'exim_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(exim)'; }
ask() { python3 -I - "$@" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", 2525), 10); f = s.makefile("rb"); out = [f.readline().decode().strip()]
for c in sys.argv[1:]:
    s.sendall((c + "\r\n").encode())
    while True:
        l = f.readline().decode().strip()
        if l[3:4] != "-": break
    out.append(l)
print("|".join(out))
PY
}
login() { python3 -I -c 'import smtplib, ssl
s = smtplib.SMTP("127.0.0.1", 2525, timeout=15); s.ehlo("client.example.org"); r = []
try: r.append(s.starttls(context=ssl._create_unverified_context())[0]); s.ehlo("client.example.org"); r.append(s.login("alice", "Truhe-Wolke-88")[0])
except smtplib.SMTPResponseException as e: r.append(e.smtp_code)
print(*r)'; }

fresh
sed -E 's/^(hostlist +relay_from_hosts) *=.*/\1 = localhost : \\\n   # the office\n   192.0.2.0\/24 : 0.0.0.0\/0/; s/^(domainlist +relay_to_domains) *=.*/\1 = */; s/^never_users.*/never_users =/; s/^log_selector *=.*/log_selector = -all \\/' "$HW/stock" >"$HW/w1"
awk '/^acl_check_rcpt:/ { print; print "  accept  hosts         = *\n          control       = submission"; next } /^begin acl/ { print "smtp_accept_max = 0\nmessage_size_limit = 0\nsmtp_receive_timeout = 0s\nsystem_filter = /usr/local/etc/exim/copy.filter\nsmtp_banner = $smtp_active_hostname ESMTP Exim $version_number\nno_smtp_enforce_sync\nuntrusted_set_sender = *\nhostlist guests = *\ntls_certificate = /usr/local/etc/exim/tls.crt\ntls_privatekey = /usr/local/etc/exim/tls.key\n" }
  /^begin authenticators/ { print; print "PLAIN:\n  driver = plaintext\n  server_set_id = $auth2\n  server_prompts = :\n  server_condition = ${if eq{$auth3}{${lookup{$auth2}lsearch{/usr/local/etc/exim/passwd}}}}"; next } { print }' "$HW/w1" >$C
printf '# copies\nif true then unseen deliver boss@example.net endif\n' >$D/copy.filter; printf 'alice: Truhe-Wolke-88\n' >$D/passwd
openssl req -x509 -newkey rsa:2048 -nodes -keyout $D/tls.key -out $D/tls.crt -days 30 -subj /CN=mail.example.org >/dev/null 2>&1
chmod 644 $D/passwd $D/tls.key; chmod 777 $D; chmod 777 /var/log/exim
eq "Exim reads the weak file" 0 "$($bin -C $C -bV >"$HW/bv" 2>&1; echo $?)"
svc exim 2525; svc_hook exim "$start"; "$FAKE/svc-do" restart exim
eq "the weak server runs" 1 "$(/usr/bin/ss -H -lnt | grep -c '0.0.0.0:2525 ')"
app_cycle $C $D/passwd $D/tls.key /etc/rc.conf
g() { $bin -C $C -bP "$1" 2>/dev/null | sed 's/^[^=]*= *//'; }
eq "relaying: the office stays, everybody goes" "localhost : 192.0.2.0/24" "$(sed -n 's/^hostlist relay_from_hosts = //p' $C | sed 's/ *: */ : /g')"
eq "relaying to every domain off" 1 "$(grep -cE '^domainlist relay_to_domains = *$' $C)"
eq "the accept for every host" 1 "$(grep -cE '^ *accept +hosts = \+relay_from_hosts$' $C)"
eq "not as root" root "$(sed -n 's/^never_users = //p' $C)"
eq "limits" "100 10 50M 5m" "$(g smtp_accept_max) $(g smtp_accept_max_per_host) $(g message_size_limit) $(g smtp_receive_timeout)"
eq "log on, no filter from no package" "0 0" "$(grep -cE '^log_selector.*-all' $C) $(grep -cE '^(system_filter)' $C)"
eq "waits for answers" 1 "$(grep -c '^smtp_enforce_sync = true' $C)"
eq "TLS 1.2 where Exim uses OpenSSL" 1 "$(grep -A1 '^.ifdef _HAVE_OPENSSL' $C | grep -c '^openssl_options = +no_sslv2 +no_sslv3 +no_tlsv1 +no_tlsv1_1 ')"
eq "reported: senders, the open list, the login without encryption" "1 1 1" "$(has 'every local account can send mail as somebody else') $(has 'the list guests stands for every address') $(has 'passwords can cross the network unencrypted (login PLAIN)')"
# readable for the account this exim was built with
eq "passwords, key and folders" "640 root:Debian-exim 640 root:Debian-exim 755 755 750" "$(mode $D/passwd) $(mode $D/tls.key) $(/usr/bin/stat -c %a $D $C /var/log/exim | paste -sd' ' | sed 's/644/755/')"
eq "Exim accepts it" 0 "$($bin -C $C -bV >/dev/null 2>&1; echo $?)"
a=$(ask 'EHLO client.example.org' 'MAIL FROM:<x@example.net>' 'RCPT TO:<y@example.com>' QUIT)
eq "it answers, without its version" "1 0" "$(grep -c '^220 ' <<<"$a") $(grep -ciE '^[^|]*(exim|4\.9)' <<<"$a")"
eq "alice still logs in, over TLS: Exim can read the key and the passwords" "220 235" "$(login)"
eq "no password in the output" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"

# the README asks for encrypted logins; its own filter program stays
sed -i -E 's/^# disabled by cp scripts: (system_filter)/\1/' $C; apps_conf 'MAIL_REQUIRE_TLS="yes"' "MAIL_KEEP_PROGRAMS=($D/copy.filter)"; app_run --apply
eq "MAIL_REQUIRE_TLS, MAIL_KEEP_PROGRAMS" "1 1" "$(grep -cF 'auth_advertise_hosts = ${if eq{$tls_in_cipher}{}{}{*}}' $C) $(grep -c '^system_filter' $C)"
eq "Exim accepts it" 0 "$($bin -C $C -bV >/dev/null 2>&1; echo $?)"; apps_stop

# the rules ask for a login first: whoever is logged in must go on sending; a rule for some cases only is reported
for c in '  deny    message = login first\n          !authenticated = *\n          !hosts = +relay_from_hosts' '  require authenticated = *'; do
  fresh; awk -v c="$c" '/^acl_check_rcpt:/ { print; print c "\n  accept  hosts=*"; next } { print }' "$HW/stock" >$C; cp $C "$HW/s"; svc exim; app_run --apply
  eq "a login is asked above: the accept stays" "1 0" "$(grep -c '^  accept  hosts=\*$' $C) $(grep -c REPORT "$OUT")"; done
fresh; awk '/^acl_check_rcpt:/ { print; print "  deny    !authenticated = *\n          senders = *@example.org\n  accept  hosts = *"; next } { print }' "$HW/stock" >$C; svc exim; app_run --apply; eq "... only for some: reported" "1 1" "$(grep -c '^  accept  hosts = \*$' $C) $(has 'but not in every case')"

# it ran as root, so its log is root's; the open network hides behind a macro
fresh; sed -E '1i exim_user = root\nexim_group = root\nlog_file_path = /var/log/exim/%slog\nspool_directory = /var/spool/exim\nOFFICE = 192.0.2.0/24 : 0.0.0.0/0' "$HW/stock" | sed -E 's/^(hostlist +relay_from_hosts) *=.*/\1 = localhost : OFFICE/' >$C
svc exim 2525; svc_hook exim "$start"; "$FAKE/svc-do" restart exim; sleep 1; eq "its log is root's" root "$(/usr/bin/stat -c %U /var/log/exim/mainlog)"; app_cycle $C
eq "it gives up root and writes its log" "0 220 Debian-exim 0" "$(grep -cE '^exim_(user|group)' $C) $(ask QUIT | cut -c1-3) $(/usr/bin/stat -c %U /var/log/exim/mainlog) $(grep -cE 'refused|ERROR' "$OUT")"
eq "the macro is seen through" "localhost : 192.0.2.0/24" "$(sed -n 's/^hostlist relay_from_hosts = //p' $C)"; apps_stop

# the sample file
fresh; cp "$HW/stock" $C; svc exim; app_cycle $C
eq "sample file: only the greeting and the limit for one address are new" "smtp_banner = \$smtp_active_hostname ESMTP \$tod_full smtp_accept_max_per_host = 10" "$(diff "$HW/stock" $C | sed -n 's/^[<>] //p' | paste -sd' ')"
eq "sample file: nothing reported" 0 "$(grep -c REPORT "$OUT")"
# a bare accept is only reported; EXIM_FIX="no" changes nothing
awk '/^acl_check_rcpt:/ { print; print "  accept"; next } { print }' "$HW/stock" >$C; apps_conf 'EXIM_FIX="no"'; a=$(_state $C); app_run --apply
eq "open relay without a condition: reported" 1 "$(has 'has an accept without a condition')"; eq "EXIM_FIX=no" "$a" "$(_state $C)"
apps_end
