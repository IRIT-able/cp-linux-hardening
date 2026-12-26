#!/usr/bin/env bash
# lib/apps/chat-voice.sh, ZNC and coturn with the real programs: weak settings repaired as Linux and as FreeBSD, people can
# still log in, strangers cannot relay, and the programs start with the result.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need znc znc coturn openssl
apps_need turnserver coturn
for u in znc _turnserver; do id $u >/dev/null 2>&1 || useradd -r -M $u; done
listens() { ss -H -lntu | grep -c ":$1 "; }
hash() { printf '%s%s' "$1" "$2" | openssl dgst -sha256 | sed 's/.* //'; }

# ---------- ZNC ----------
S1=abcdefghij1234567890
zweak() { mkdir -p "$1/configs" "$1/modules"; echo x >"$1/modules/own.py"
  cat >"$1/configs/znc.conf" <<E
// a comment
AnonIPLimit = 0
HideVersion = false
LoadModule = webadmin
ProtectWebSessions = false
SSLProtocols = All
TrustedProxy = *
Version = 1.8.2
<Listener l>
	AllowIRC = true
	AllowWeb = true
	Host = 127.0.0.1
	IPv4 = true
	IPv6 = false
	Port = 16697
	SSL = false
</Listener>
<Listener m>
	IPv4 = true
	IPv6 = false
	Port = 16698
	SSL = false
</Listener>
<User admin>
	Admin = true
	Nick = admin
	LoadModule = shell
	LoadModule = chansaver
	<Pass password>
		Method = sha256
		Hash = $(hash admin $S1)
		Salt = $S1
	</Pass>
</User>
<User anna>
	Nick = anna
	<Pass password>
		Method = sha256
		Hash = $(hash j4-Truhe-Wolke-88 $S1)
		Salt = $S1
	</Pass>
</User>
E
  chmod -R a+rX "$1"; }
login() { { printf 'PASS %s\r\nNICK %s\r\nUSER %s 0 * :x\r\n' "$1:$2" "$1" "$1"; sleep 1; } | timeout 4 nc 127.0.0.1 16698 2>/dev/null | grep -c ' 001 '; }
command -v nc >/dev/null || apt-get install -y -qq netcat-openbsd >/dev/null 2>&1
for sys in linux freebsd; do
  apps_env $sys chat-voice; apps_conf 'REQUIRED_SERVICES=(znc)'
  U=_znc D=/var/lib/znc; [[ $sys == freebsd ]] && { U=znc D=/usr/local/etc/znc; }
  rm -rf ${D:?}/*; zweak $D; chown -R $U $D; C=$D/configs/znc.conf
  svc znc; svc_hook znc "setpriv --reuid=$U --regid=$U --clear-groups znc -f --datadir=$D & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart znc
  eq "ZNC: the weak server runs" "1 1" "$(listens 16697) $(listens 16698)"
  app_cycle $C
  eq "ZNC: no shell module, the others stay" "0 1 1" "$(grep -cE '^[[:space:]]*LoadModule = shell' $C) $(grep -c '^LoadModule = webadmin' $C) $(grep -cE '^[[:space:]]*LoadModule = chansaver' $C)"
  eq "ZNC: settings" "10 true true -SSLv2 -SSLv3 -TLSv1 -TLSv1.1" "$(app_v AnonIPLimit $C) $(app_v ProtectWebSessions $C) $(app_v HideVersion $C) $(app_v SSLProtocols $C)"
  eq "ZNC: no trust in everybody's address" 0 "$(grep -c '^TrustedProxy' $C)"
  eq "ZNC: private, its own" "640 $U" "$(mode $C | cut -d: -f1)"
  eq "ZNC: well-known password reported, the good one not" "1 0" "$(has "account 'admin' has a well-known") $(has "account 'anna'")"
  eq "ZNC: a single administrator: nothing to compare" 0 "$(has 'administrators of the bouncer')"
  eq "ZNC: reported: listener without SSL, own module" "1 1" "$(has 'a listener without SSL') $(has 'modules/own.py comes from no package')"
  eq "ZNC: both listen, both can log in" "1 1 1 1" "$(listens 16697) $(listens 16698) $(login anna j4-Truhe-Wolke-88) $(login admin admin)"
  apps_stop; sleep 0.5; eq "ZNC: settings survive its end" 10 "$(app_v AnonIPLimit $C)"
done
# somebody ran it as root: ZNC opens the file for writing, so it must be its own again
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(znc)'; zweak /var/lib/znc; chown -R root:root /var/lib/znc; svc znc
mkdir -p /etc/systemd/system/znc.service.d; printf '[Service]\nUser=root\nExecStart=\nExecStart=/usr/bin/znc -f --allow-root --datadir=/var/lib/znc\n' >/etc/systemd/system/znc.service.d/x.conf
app_cycle /var/lib/znc/configs/znc.conf; eq "ZNC: not root any more, its files its own" "0 0 _znc" "$(grep -c '^User=root' /etc/systemd/system/znc.service.d/x.conf) $(cat /etc/systemd/system/znc.service.d/*.conf | grep -v '^#' | grep -c allow-root) $(stat -c %U /var/lib/znc/configs/znc.conf)"; rm -rf /etc/systemd/system/znc.service.d
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(znc)'; rm -rf /var/lib/znc/configs; svc znc; app_run --apply; eq "ZNC: no settings yet: said so" 1 "$(has 'no settings file /var/lib/znc/configs/znc.conf')"

zweak /var/lib/znc; chown -R _znc /var/lib/znc
# the account taken out of the unit: the package's own comes back
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(znc)'; svc znc; D=/etc/systemd/system/znc.service.d; mkdir -p $D; printf '[Service]\nUser=\nGroup=\n' >$D/a.conf
app_cycle /var/lib/znc/configs/znc.conf $D/a.conf; eq "znc: the unit's empty User= is gone" "0 1" "$(cat $D/*.conf | grep -cE '^(User|Group)=$') $(cat /lib/systemd/system/znc.service $D/*.conf | grep -c '^User=_znc$')"; rm -rf $D
# broken settings behind a running server: ZNC would not come up again
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(znc)'; Z=/var/lib/znc/configs/znc.conf; zweak /var/lib/znc; chown -R _znc /var/lib/znc
svc znc; svc_hook znc "setpriv --reuid=_znc --regid=_znc --clear-groups znc -f --datadir=/var/lib/znc & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart znc
echo '</User>' >>$Z; cp $Z "$HW/broken"; app_run --apply
eq "ZNC: broken settings: said so, untouched, the server goes on" "1 0 1" "$(has 'already fails with the settings as they are') $(cmp -s $Z "$HW/broken"; echo $?) $(listens 16697)"; apps_stop

# ---------- coturn ----------
[[ -f $HW/tstock ]] || cp /etc/turnserver.conf "$HW/tstock"
relay() { timeout 6 turnutils_uclient -v -y -n 1 -m 1 -l 100 "$@" 127.0.0.1 >"$HW/uclient" 2>&1; grep -q 'Received relay addr' "$HW/uclient" && echo relays || echo refused; }
for sys in linux freebsd; do
  apps_env $sys chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)'
  U=turnserver C=/etc/turnserver.conf N=coturn; [[ $sys == freebsd ]] && { U=_turnserver C=/usr/local/etc/turnserver.conf N=turnserver; }
  { cat "$HW/tstock"; printf 'realm=example.org\nuser=anna:j4-Truhe-Wolke-88\nuser=bert:bert\nno-auth\nallow-loopback-peers\nserver-relay\nstale-nonce=0\ncli-ip=0.0.0.0\ncli-password=qwerty\nweb-admin-ip=0.0.0.0\nweb-admin-listen-on-workers\ncipher-list="ALL:NULL"\nlistening-ip=127.0.0.1\nrelay-ip=127.0.0.1\n'; } >$C; chmod 644 $C; chown root:root $C
  svc $N; svc_hook $N "turnserver -c $C --pidfile /tmp/turn.pid & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart $N
  eq "coturn: the weak server runs, its console is open" "1 1" "$(( $(listens 3478) > 0 )) $(( $(listens 5766) > 0 ))"
  eq "coturn: strangers relay" relays "$(relay)"
  app_cycle $C
  eq "coturn: relaying needs a login" "0 1" "$(grep -c '^no-auth' $C) $(grep -c '^lt-cred-mech$' $C)"
  eq "coturn: dangerous words off" 0 "$(grep -cE '^(allow-loopback-peers|server-relay|web-admin-listen-on-workers|cipher-list)' $C)"
  eq "coturn: console and page not for the network" "1 127.0.0.1 127.0.0.1" "$(grep -c '^no-cli$' $C) $(app_v cli-ip $C) $(app_v web-admin-ip $C)$([[ -n $(app_v cli-ip $C) ]] || echo '?')"
  eq "coturn: other settings" "1 600" "$(grep -c '^no-multicast-peers$' $C) $(app_v stale-nonce $C)"
  eq "coturn: the logins stay" "1 1" "$(grep -c '^user=anna:j4-Truhe-Wolke-88$' $C) $(grep -c '^user=bert:bert$' $C)"
  eq "coturn: weak login reported, the good one not" "1 0" "$(has "TURN login 'bert' has a weak") $(has "TURN login 'anna'")"
  eq "coturn: private, no password shown" "640 root:$U 0" "$(mode $C) $(cat "$OUT" "$LOG" | grep -cE 'Truhe|bert:bert|qwerty')"
  eq "coturn: listens, console closed" "1 0" "$(( $(listens 3478) > 0 )) $(listens 5766)"
  eq "coturn: strangers refused, users not" "refused relays" "$(relay) $(relay -u anna -w j4-Truhe-Wolke-88)"
  timeout 5 turnutils_stunclient 127.0.0.1 >"$HW/stun" 2>&1; eq "coturn: answers" 1 "$(grep -q 'UDP reflexive addr' "$HW/stun" && echo 1)"
done
apps_stop
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(turnserver)'; C=/etc/turnserver.conf; cp "$HW/tstock" $C; chown root:turnserver $C; chmod 640 $C; svc coturn; app_run --apply
eq "coturn: stock file: one line more" "> no-multicast-peers" "$(diff "$HW/tstock" $C | grep '^[<>]')"
eq "coturn: stock file: open relay reported" 1 "$(has 'everybody may relay traffic')"
apps_conf 'COTURN_USERS=("carla:long word 12" "nobody")' 'COTURN_REALM="example.org"'; app_run --apply
eq "coturn: README login" "1 1 1 0" "$(grep -c "^user=carla:0x$(printf 'carla:example.org:long word 12' | md5sum | cut -d' ' -f1)\$" $C) $(grep -c '^lt-cred-mech$' $C) $(grep -c '^realm=example.org$' $C) $(cat "$OUT" "$LOG" | grep -c 'long word')"
app_run --apply; eq "coturn: README login only once" 1 "$(grep -c '^user=carla' $C)"
# a login only in the database, started as root, no log files from an audit
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)'; printf 'no-auth\nproc-user=root\nproc-group=root\n' >$C; svc coturn; rm -f /var/log/turn_*
app_run --audit; eq "coturn: empty database: open relay reported" 1 "$(has 'everybody may relay traffic')"; eq "coturn: an audit writes no log" 0 "$(ls /var/log/turn_* 2>/dev/null | wc -l)"
turnadmin -a -u dora -r example.org -p x7-Lampe-Regen >/dev/null 2>&1; app_run --apply
eq "coturn: with a login in the database nobody relays without one" "0 1 0 turnserver turnserver" "$(grep -c '^no-auth' $C) $(grep -c '^lt-cred-mech$' $C) $(has 'everybody may relay traffic') $(app_v proc-user $C) $(app_v proc-group $C)"
# the account taken out of the unit: it would run as root
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)'; printf 'lt-cred-mech\nrealm=example.org\nuser=anna:j4-Truhe-Wolke-88\n' >$C; svc coturn; D=/etc/systemd/system/coturn.service.d; mkdir -p $D; printf '[Service]\nUser=\nGroup=\n' >$D/a.conf; mkdir -p /var/lib/turn; touch /var/lib/turn/x; chown root /var/lib/turn/x
app_cycle $C $D/a.conf; eq "coturn: the unit's empty User= is gone, the package's counts" "0 1 turnserver" "$(cat $D/*.conf | grep -cE '^(User|Group)=$') $(grep -c '^User=turnserver' /lib/systemd/system/coturn.service) $(stat -c %U /var/lib/turn/x)"; rm -rf $D
# "key value" instead of "key=value"; the realm the logins were made for must stay
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)' 'COTURN_USERS=("carla:long word 12" "anna:other-word-77" "bert")'
printf 'realm example.org\nuser "anna:j4-Truhe-Wolke-88"\nno-auth\ncli-password qwerty\ncli-ip 0.0.0.0\nstale-nonce 0\nlistening-ip=127.0.0.1\nrelay-ip=127.0.0.1\nallow-loopback-peers' >$C
svc coturn; svc_hook coturn "turnserver -c $C --pidfile /tmp/turn.pid & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart coturn; eq "coturn: written with blanks: strangers relay" relays "$(relay)"; app_cycle $C
eq "coturn: written with blanks: corrected" "1 127.0.0.1 600 1" "$(grep -c '^no-cli$' $C) $(app_v cli-ip $C) $(app_v stale-nonce $C) $(grep -ci '^realm' $C)"
eq "coturn: written with blanks: strangers refused, old and new logins work" "refused relays relays" "$(relay) $(relay -u anna -w j4-Truhe-Wolke-88) $(relay -u carla -w 'long word 12')"
eq "coturn: another password and a wrong entry in COTURN_USERS are said, none is shown" "1 1 0" "$(has "TURN login 'anna' is in $C with another password") $(has 'was left out (bert)') $(cat "$OUT" "$LOG" | grep -cE 'Truhe|long word|other-word')"; apps_stop
# no usable entry in COTURN_USERS: the relay is not closed for everybody
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)' 'COTURN_USERS=("bert")'; printf 'realm=example.org\nno-auth\nuserdb=/var/lib/turn/none\n' >$C; svc coturn; app_run --apply
eq "coturn: no usable login: nobody is locked out, it is said" "1 0 1" "$(grep -c '^no-auth' $C) $(grep -c '^lt-cred-mech' $C) $(has 'everybody may relay traffic')"
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)'; printf 'realm=example.org\nlt-cred-mech\nuserdb=/var/lib/turn/none\n' >$C; svc coturn; app_run --audit
eq "coturn: logins demanded, none found: not called open" "0 1" "$(has 'everybody may relay traffic') $(has 'relaying needs a login, but the script finds none')"
# logins handed out by another program (static-auth-secret): that way stays, strangers are out
apps_env linux chat-voice; apps_conf 'REQUIRED_SERVICES=(coturn)'; printf 'no-auth\nrealm=example.org\nstatic-auth-secret=x7-Lampe-Regen-Turm\nallow-loopback-peers\nlistening-ip=127.0.0.1\nrelay-ip=127.0.0.1\n' >$C; svc coturn
svc_hook coturn "turnserver -c $C --pidfile /tmp/turn.pid & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart coturn; app_cycle $C
eq "coturn: shared secret: strangers refused, users not" "0 1 0 refused relays" "$(grep -c '^no-auth' $C) $(grep -c '^use-auth-secret$' $C) $(grep -c '^lt-cred-mech' $C) $(relay) $(relay -W x7-Lampe-Regen-Turm -u erna)"; apps_stop
# version 4.7 and later (FreeBSD ports): console and old TLS are off unless asked for. Only the option list of that version is
# played here. rc.conf names another settings file.
apps_env freebsd chat-voice; apps_conf 'REQUIRED_SERVICES=(turnserver)'; N=/usr/local/etc/turn-site.conf; printf 'user=anna:j4-Truhe-Wolke-88\nrealm=example.org\ncli\ncli-password=qwerty\nprometheus\nprometheus-address=127.0.0.1\ntlsv1\ntlsv1_1\n' >$N; cp $N "$HW/other"; cp $N /usr/local/etc/turnserver.conf
printf 'turnserver_config="%s"\n' $N >/etc/rc.conf; printf '#!/bin/sh\nprintf " --cli\\t\\tTurn ON the CLI support.\\n --cli-ip=<IP>\\n --tlsv1\\t\\tSet\\n --tlsv1_1\\t\\tSet\\n --no-tlsv1_2\\n"\n' >"$FAKE/turnserver"; chmod 755 "$FAKE/turnserver"; svc turnserver
app_cycle $N /usr/local/etc/turnserver.conf
eq "coturn 4.7: console and old TLS off, no words it does not know" "0 0 0" "$(grep -cE '^cli$' $N) $(grep -cE '^tlsv1' $N) $(grep -cE '^no-(cli|tls)' $N)"
eq "coturn 4.7: statistics only for this machine: nothing to report" 0 "$(has 'statistics (port 9641)')"
eq "coturn: the file rc.conf names, not the other one" "" "$(diff "$HW/other" /usr/local/etc/turnserver.conf)"; rm -f /etc/rc.conf
apps_end
