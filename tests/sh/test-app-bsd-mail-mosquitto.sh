#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, Mosquitto: the real broker with FreeBSD's /usr/local/etc/mosquitto and account nobody. Clients need an account
# afterwards, the ones that have one still get in; the port's sample file changes in the two keys that have no safe default.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30; apps_need mosquitto mosquitto; apps_need mosquitto_pub mosquitto-clients
( cd "$HW" && apt-get download mosquitto >/dev/null 2>&1 && dpkg-deb -x mosquitto_*.deb x ) </dev/null; S=$(find "$HW/x/usr/share/doc" -name 'mosquitto.conf*' | head -1)
D=/usr/local/etc/mosquitto C=/usr/local/etc/mosquitto/mosquitto.conf G=$(id -gn nobody)
fresh() { apps_env freebsd bsd-mail; rm -rf $D /var/db/mosquitto; mkdir -p $D/conf.d /var/db/mosquitto; chown nobody /var/db/mosquitto; printf 'mosquitto_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(mosquitto)'
  : >$D/pwfile; chmod 600 $D/pwfile; mosquitto_passwd -b $D/pwfile alice Truhe-Wolke-88; chown root:root $D/pwfile; chmod 644 $D/pwfile; }
run=". /etc/rc.conf; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':1883 ' || break; sleep 0.25; done; setsid su -s /bin/sh \${mosquitto_user:-nobody} -c 'exec mosquitto -c $C' & echo \$! >\$PIDFILE; for i in \$(seq 60); do /usr/bin/ss -H -lnt | grep -q ':1883 ' && exit 0; sleep 0.25; done; exit 1"
pub() { timeout 10 mosquitto_pub -h 127.0.0.1 -t qa -m hello "$@" >/dev/null 2>&1; echo $?; }

fresh; printf 'roger:$7$101$aaaa$bbbb\n' >$D/pwfile.sample; cat $D/pwfile.sample >>$D/pwfile
cat >$C <<X
listener 1883
allow_anonymous true
password_file $D/pwfile
connection_messages false
log_type none
message_size_limit 0
max_queued_messages 0
persistence true
persistence_location /var/db/mosquitto/
include_dir $D/conf.d
X
printf 'allow_anonymous true\nconnection office\naddress 10.20.0.9\ntopic # out\nconnection copy\naddress broker.example.net:1883\ntopic # out\nremote_password Wolke-99-Truhe\n' >$D/conf.d/site.conf
chmod 666 $C; chmod 777 $D /var/db/mosquitto; printf 'mosquitto_user="root"\n' >>/etc/rc.conf; sed -i 's/^persistence true/persistence true\nuser root/' $C
svc mosquitto 1883; svc_hook mosquitto "$run"; "$FAKE/svc-do" restart mosquitto; eq "the weak broker lets everyone in" 0 "$(pub)"
app_cycle $C $D/conf.d/site.conf $D/pwfile /etc/rc.conf
eq "an account is needed, in every file" "false false" "$(app_v allow_anonymous $C) $(app_v allow_anonymous $D/conf.d/site.conf)"
eq "without one: refused; alice gets in; a client without a name does not" "5 0 2" "$(pub -i a) $(pub -i a -u alice -P Truhe-Wolke-88) $(pub -u alice -P Truhe-Wolke-88)"
eq "not root" 'nobody mosquitto_user="nobody" nobody' "$(app_v user $C) $(grep mosquitto_user /etc/rc.conf) $(ps -eo user,args | awk '$2 == "mosquitto" { print $1 }')"
eq "log, limits, names" "true  10485760 1000 false" "$(app_v connection_messages $C) $(app_v log_type $C) $(app_v message_size_limit $C) $(app_v max_queued_messages $C) $(app_v allow_zero_length_clientid $C)"
eq "the bridge to the outside goes, the one to the office stays" "1 0 1" "$(grep -c '^connection office' $D/conf.d/site.conf) $(grep -c '^connection copy' $D/conf.d/site.conf) $(has 'the bridge copy copied messages to broker.example.net:1883')"
eq "files" "644 640 root:$G 640 root:$G 755 750" "$(/usr/bin/stat -c %a $C) $(mode $D/pwfile) $(mode $D/conf.d/site.conf) $(/usr/bin/stat -c %a $D /var/db/mosquitto | paste -sd' ')"
eq "reported: accounts of the sample file" 1 "$(has 'has the accounts of the sample file, whose passwords everyone can look up: roger')"; eq "no password in the output" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Truhe')"; apps_stop; pkill mosquitto

# each listener with accounts of its own; no accounts at all; typed passwords
fresh; printf 'per_listener_settings true\nlistener 1883\nallow_anonymous true\npassword_file %s/pwfile\nlistener 1884\nallow_anonymous true\n' $D >$C; svc mosquitto 1883 1884; svc_hook mosquitto "$run"; "$FAKE/svc-do" restart mosquitto; app_cycle $C
eq "one listener closed, the one without accounts reported" "false true 2 1" "$(awk '$1 == "allow_anonymous" { print $2 }' $C | paste -sd' ') $(grep -c '^allow_zero_length_clientid false' $C) $(has 'the listener on port 1884 lets clients in without an account')"
eq "it takes that" "5 0 0" "$(pub -i a) $(pub -i a -u alice -P Truhe-Wolke-88) $(pub -i a -p 1884)"; apps_stop; pkill mosquitto
fresh; printf 'listener 1883\nallow_anonymous true\n' >$C; svc mosquitto; app_run --apply; eq "no accounts: nobody is shut out, reported" "true 1" "$(app_v allow_anonymous $C) $(has 'there is no password_file - add accounts first')"
# a password file nobody is in yet; a data folder the broker used by everybody's rights stays usable
fresh; mkdir -p /srv/qa-mq; chown root:root /srv/qa-mq; chmod 777 /srv/qa-mq; : >$D/pwfile; printf 'listener 1883\nallow_anonymous true\npassword_file %s/pwfile\npersistence true\npersistence_location /srv/qa-mq/\n' $D >$C
svc mosquitto 1883; svc_hook mosquitto "$run"; "$FAKE/svc-do" restart mosquitto; app_cycle $C
eq "no account yet: nobody is shut out, reported" "0 1" "$(pub -i a) $(has "there is no account in $D/pwfile")"; pkill mosquitto; sleep 1; eq "messages are still kept" "nobody 750 1" "$(/usr/bin/stat -c '%U %a' /srv/qa-mq) $(ls /srv/qa-mq | grep -c mosquitto.db)"; apps_stop
fresh; : >$D/pwfile; printf 'per_listener_settings true\nlistener 1883\nallow_anonymous true\npassword_file %s/pwfile\n' $D >$C; svc mosquitto; app_run --apply; eq "... the same with settings for each listener" "true 1" "$(app_v allow_anonymous $C) $(has 'there is no account in')"
fresh; printf 'bob:plain-text-1\n' >$D/pwfile; printf 'password_file %s/pwfile\n' $D >$C; svc mosquitto; app_run --apply; eq "typed passwords: reported" 1 "$(has 'are stored as they were typed')"

if [[ -n $S ]]; then fresh; rm -f $D/pwfile; case $S in *.gz) zcat "$S" ;; *) cat "$S" ;; esac >$C; cp $C "$HW/s"; svc mosquitto; app_cycle $C
  eq "sample file" "allow_zero_length_clientid false" "$(diff "$HW/s" $C | sed -n 's/^[<>] //p' | sort | paste -sd' ')"; eq "sample file: nothing reported" 0 "$(grep -c REPORT "$OUT")"; fi
apps_conf 'MOSQUITTO_HARDEN="no"'; printf 'allow_anonymous true\npassword_file /x\n' >$C; a=$(_state $C); app_run --apply; eq "MOSQUITTO_HARDEN=no" "$a" "$(_state $C)"
apps_end
