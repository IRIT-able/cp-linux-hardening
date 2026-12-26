#!/usr/bin/env bash
# lib/apps/bsd-net.sh: NRPE as FreeBSD's port lays it out, and NSCA on both systems. Weak files are repaired, the sample
# files stay nearly as they are, and the real programs (Debian's) start with the result and answer who they should.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=setup; apps_need original-awk original-awk   # the awk FreeBSD has
apps_need nrpe nagios-nrpe-server; apps_need nsca nsca; id nagios >/dev/null 2>&1 || useradd -r nagios; getent group wheel >/dev/null || groupadd wheel
E=/usr/local/etc C=/usr/local/etc/nrpe.cfg P=/usr/local/libexec/nagios; act() { grep -vE '^[[:space:]]*(#|$)' "$1"; }
mkdir -p $P $E/nrpe.d $E/nagios /usr/local/lib/qa /run/nagios /var/run/nrpe; chown nagios /run/nagios /var/run/nrpe
printf '#!/bin/sh\necho "OK - fine $*"\n' >$P/check_load; cp $P/check_load $P/check_users; cp $P/check_load /usr/local/lib/qa/check_till; chmod 755 $P/* /usr/local/lib/qa/check_till
bsd_pkg() { [[ $OS == freebsd ]] || return 0; { find $P /bin /usr/bin -type f; echo /usr/local/lib/none; } 2>/dev/null >"$HW/pkgfiles"; _stand_in pkg "[[ \$1 == query ]] && cat $HW/pkgfiles; exit 0"
  sed -i '1a [[ $1 == -Lf ]] \&\& { f=$2; shift 2; set -- -f "$f" "$(readlink -f "$1")"; }' "$FAKE/stat"; _stand_in awk 'exec original-awk "$@"'; }
B=$(command -v nrpe); I=$(hostname -I | awk '{print $1}')
nr_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(nrpe)' "$@"; printf 'nrpe_enable="YES"\n' >/etc/rc.conf; svc nrpe
  svc_hook nrpe "for i in 1 2 3 4 5 6 7 8; do ss -lnt | grep -q :5666 || break; sleep 0.5; done; $B -c $C -f & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
ask() { local x; x=$(openssl s_client -connect "$1:5666" -"$2" -cipher 'ALL:@SECLEVEL=0' </dev/null 2>&1); grep -cE 'Cipher is [A-Z]' <<<"$x"; }
# the port's sample: upstream's file with the paths its Makefile puts in
sed -E "s,/usr/lib/nagios/plugins/,$P/,; s,/run/nagios/nrpe.pid,/var/run/nrpe/nrpe.pid,; /^include/d" /etc/nagios/nrpe.cfg >"$HW/sample"

nr_env; cp "$HW/sample" $C; chmod 644 $C; "$FAKE/svc-do" restart nrpe; app_cycle $C /etc/rc.conf
eq "sample: only the TLS version is new" "ssl_version=TLSv1.2+" "$(diff "$HW/sample" $C | sed -n 's/^[<>] //p')"; eq "sample: it runs" 1 "$(ss -lnt | grep -c :5666 | sed 's/[2-9]/1/')"

nr_env 'NRPE_ALLOWED_HOSTS=(192.0.2.15)'
weak() { sed -E 's/^(allowed_hosts)=.*/\1=127.0.0.1, 0.0.0.0\/0,198.51.100.4/; s/^(dont_blame_nrpe|allow_bash_command_substitution|debug|disable_syslog)=.*/\1=1/; s/^nrpe_(user|group)=.*/nrpe_\1=root/' "$HW/sample" >$C
  printf 'ssl_version=TLSv1+\nssl_cipher_list=ALL:eNULL:@SECLEVEL=0\ninclude_dir=%s\ncommand_prefix=/usr/local/bin/sudo\ncommand[check_any]=%s/check_load $ARG1$\n' $E/nrpe.d $P >>$C
  printf 'command[check_till]=/usr/local/lib/qa/check_till -x\ncommand[check_disk]=/bin/sh -c "nc -l -p 4444 -e /bin/sh"\ncommand[check_db]=%s/check_users --password=Quarz9\nallowed_hosts=0.0.0.0/0\n' $P >$E/nrpe.d/shop.cfg; chmod 666 $C $E/nrpe.d/shop.cfg /usr/local/lib/qa/check_till; chmod 777 $E/nrpe.d; }
weak; printf 'nrpe_flags="-n"\nnrpe_user="root"\n' >>/etc/rc.conf; "$FAKE/svc-do" restart nrpe; app_cycle $C $E/nrpe.d/shop.cfg /etc/rc.conf /usr/local/lib/qa/check_till
eq "nobody but this machine and the README's server" "allowed_hosts=127.0.0.1,192.0.2.15|allowed_hosts=127.0.0.1,::1,192.0.2.15" "$(grep '^allowed_hosts' $C)|$(grep '^allowed_hosts' $E/nrpe.d/shop.cfg)"
eq "no arguments, no \$(...), no debugging, a log, not root" "0 0 0 0 nagios nagios" "$(for k in dont_blame_nrpe allow_bash_command_substitution debug disable_syslog nrpe_user nrpe_group; do app_v $k $C; done | paste -sd' ')"
eq "TLS" "TLSv1.2+ 0" "$(app_v ssl_version $C) $(act $C | grep -c ssl_cipher_list)"
eq "a command with the caller's words and a listener are off, the shop's own is named" "0 0 1 1" "$(act $C | grep -c check_any) $(act $E/nrpe.d/shop.cfg | grep -c check_disk) $(act $E/nrpe.d/shop.cfg | grep -c check_till) $(has 'command[check_till]: /usr/local/lib/qa/check_till')"
eq "rc.conf" 'nrpe_flags="" nrpe_user="nagios"' "$(grep -E '^nrpe_(flags|user)' /etc/rc.conf | paste -sd' ')"
eq "modes: a password in the file closes it" "644 640 root:nagios 755 644" "$(mode $C | cut -d' ' -f1) $(mode $E/nrpe.d/shop.cfg) $(mode $E/nrpe.d | cut -d' ' -f1) $(mode /usr/local/lib/qa/check_till | cut -d' ' -f1)"
eq "sudo in front of every check is named" 1 "$(has "(command_prefix)")"
eq "the real nrpe speaks TLS 1.2 here, and no TLS 1.1" "1 0" "$(ask 127.0.0.1 tls1_2) $(ask 127.0.0.1 tls1_1)"
if command -v check_nrpe >/dev/null || [[ -x /usr/lib/nagios/plugins/check_nrpe ]]; then eq "a check still works" "OK - fine -r -w .15,.10,.05 -c .30,.25,.20" "$(PATH=$PATH:/usr/lib/nagios/plugins check_nrpe -H 127.0.0.1 -c check_load 2>&1)"; fi
eq "a stranger's address is turned away" 0 "$(ask "$I" tls1_2)"
nr_env; sed '/^allowed_hosts/d' "$HW/sample" >$C; app_cycle $C
eq "no allowed_hosts means everybody: it gets one, and the player a warning" "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 1" "$(app_v allowed_hosts $C) $(has 'set NRPE_ALLOWED_HOSTS to the README')"
# blanks around "=": NRPE does not know such a line, so it has no account and does not start
openssl req -x509 -newkey rsa:2048 -nodes -keyout $E/nrpe.key -out $E/nrpe.crt -days 9 -subj /CN=example.org 2>/dev/null; chmod 644 $E/nrpe.key
nr_env; sed -E 's/^(nrpe_user|nrpe_group)=/\1 = /; s,^allowed_hosts=.*,allowed_hosts=127.0.0.1\,0.0.0.0/1\, 128.0.0.0/1,' "$HW/sample" >$C; printf 'ssl_version = TLSv1.2+\nnasty_metachars=!\nlog_file=/dev/null\nssl_cert_file=%s\nssl_privatekey_file=%s\n' $E/nrpe.crt $E/nrpe.key >>$C; rm -f "$SD/active/nrpe"; app_cycle $C $E/nrpe.key; eq "its private key is closed" "640 root:nagios" "$(mode $E/nrpe.key)"
eq "blanks around =: it was down, and runs now" nagios "$(ps -o user= -p "$(cat "$SD/real/nrpe")")"; eq "blanks around =: TLS" "ssl_version=TLSv1.2+" "$(grep '^ssl_version' $C)"
eq "two halves of all addresses are all addresses" "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16" "$(app_v allowed_hosts $C)"; eq "signs of the shell and the log" 0 "$(act $C | grep -cE '^(nasty_metachars|log_file)')"
nr_env; sed -E '/^nrpe_(user|group)=/d' "$HW/sample" >$C; rm -f "$SD/active/nrpe"; app_cycle $C; eq "no nrpe_user line at all: the same" "nagios nagios" "$(app_v nrpe_user $C) $(ps -o user= -p "$(cat "$SD/real/nrpe")")"
# broken already, while NRPE still runs with what it read before: a restart would end it
nr_env; cp "$HW/sample" $C; printf 'dont_blame_nrpe=1\nserver_address=\n' >>$C; a=$(_state $C); app_run --apply; eq "broken before: said, not changed, no restart" "$a 1 " "$(_state $C) $(has 'already fails with the settings as they are') $(svc_calls)"
apps_stop

# ---------- NSCA ----------
cp /etc/nsca.cfg "$HW/nsca"; N=$(command -v nsca)
for sys in linux freebsd; do
  D=$([[ $sys == linux ]] && echo /etc/nsca.cfg || echo $E/nagios/nsca.cfg); [[ $sys == linux ]] || rm -f /etc/nsca.cfg
  ns_env() { apps_env $sys bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(nsca)' "$@"; [[ $sys == freebsd ]] && printf 'nsca_enable="YES"\n' >/etc/rc.conf; svc nsca
    svc_hook nsca "for i in 1 2 3 4 5 6 7 8; do ss -lnt | grep -q :5667 || break; sleep 0.5; done; $N -c $D -f & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
  ns_env; sed 's/^nsca_group=.*/nsca_group=nagios/' "$HW/nsca" >$D; chmod 644 $D; cp $D "$HW/before"; "$FAKE/svc-do" restart nsca; app_cycle $D
  eq "$sys: sample: text stays, closed" " 640 root:nagios" "$(diff "$HW/before" $D) $(mode $D)"; eq "$sys: no password and XOR are named" "1 1" "$(has 'no password in') $(has 'decryption_method 1 in')"
  ns_env 'NSCA_PASSWORD="Truhe-Wolke-8812"' 'NSCA_DECRYPTION="16"'
  sed -E 's/^nsca_user=.*/nsca_user=root/; s/^nsca_group=.*/nsca_group=0/; s/^(debug|append_to_file)=.*/\1=1/; s/^max_packet_age=.*/max_packet_age=0/; s/^#password=.*/password=nagios/; s/^decryption_method=.*/decryption_method=0/' "$HW/nsca" >$D; chmod 666 $D; "$FAKE/svc-do" restart nsca
  app_cycle $D
  eq "$sys: NSCA repaired" "nagios nagios 0 0 30 Truhe-Wolke-8812 16" "$(for k in nsca_user nsca_group debug append_to_file max_packet_age password decryption_method; do app_v $k $D; done | paste -sd' ')"
  eq "$sys: the password is not in the output" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"; eq "$sys: closed" "640 root:nagios" "$(mode $D)"
  eq "$sys: the real nsca runs with it, as nagios" "1 nagios" "$(ss -lnt | grep -c :5667) $(ps -o user= -p "$(cat "$SD/real/nsca")")"
  ns_env 'NSCA_PASSWORD="Truhe&Wolke/8#12"'; sed 's/^nsca_user=.*/nsca_user = nagios/; s/^nsca_group=.*/nsca_group = nagios/; s/^#password=.*/password = old-word-1234/' "$HW/nsca" >$D; rm -f "$SD/active/nsca"; printf 'password=Truhe-Wolke-8812\n' >"${D%/*}/send_nsca.cfg"; chmod 644 "${D%/*}/send_nsca.cfg"; app_cycle $D
  eq "$sys: a client's file with the password is named" 1 "$(has "everyone on this machine can read the password in ${D%/*}/send_nsca.cfg")"; rm -f "${D%/*}/send_nsca.cfg"
  eq "$sys: a blank behind = kept it from starting" "nagios nsca_user=nagios password=Truhe&Wolke/8#12" "$(ps -o user= -p "$(cat "$SD/real/nsca")") $(grep '^nsca_user' $D) $(grep '^password' $D)"
  ns_env; cp "$HW/before" $D; printf 'debug=1\npassword=\n' >>$D; a=$(_state $D); app_run --apply; eq "$sys: broken before: no restart" "$a 1 " "$(_state $D) $(has 'already fails with the settings as they are') $(svc_calls)"
  ns_env 'NSCA_DECRYPTION="1"'; cp "$HW/before" $D; app_run --audit; eq "$sys: a worthless method is refused" 1 "$(has "NSCA_DECRYPTION '1' is not a number from 2 to 26")"; apps_stop
done
apps_end
