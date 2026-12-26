#!/usr/bin/env bash
# lib/apps/time-iot.sh, the UPS daemons, with the real programs: Network UPS Tools (upsd, upsmon and a driver without
# hardware) and apcupsd (as the client of a UPS that does not answer). Weak files are repaired, the programs start with
# the result and upsmon still signs in. The FreeBSD part uses the Linux programs with FreeBSD's paths.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need upsd nut-server nut-client iproute2 procps
IP=$(hostname -I | awk '{print $1}')
N=/etc/nut; cp -a $N "$HW/nut"; id nut >/dev/null
users() { printf '[mon]\n\tpassword = mon\n\tupsmon master\n[boss]\n\tpassword = "upsadmin1"\n\tactions = SET\n\tinstcmds = ALL\n[guard]\n\tpassword = Kiesel-Ampel-7731\n\tupsmon slave\n'; }
signs_in() { local t; t=$(printf 'USERNAME mon\nPASSWORD %s\nLOGIN ups1\nLOGOUT\n' "$1" | timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3493; cat >&3; cat <&3'); grep -c '^OK$' <<<"$t"; }
pw() { sed -n "/^\[$1\]/,/password/s/.*password = //p" "$2" | tr -d '"'; }

for sys in linux freebsd; do
  apps_env $sys time-iot; apps_conf 'REQUIRED_SERVICES=(nut-server)'
  D=$N S=nut-server M=nut-monitor; [[ $sys == freebsd ]] && { D=/usr/local/etc/nut S=nut M=nut_upsmon; apps_conf 'REQUIRED_SERVICES=(nut)'; printf 'nut_enable="YES"\nnut_flags="-u root"\n' >/etc/rc.conf; }
  rm -rf $D; mkdir -p "${D%/*}"; cp -a "$HW/nut" $D; mkdir -p /run/nut; chown root:nut /run/nut; chmod 770 /run/nut
  sed -i 's/^MODE=.*/MODE=standalone/' $D/nut.conf
  printf '[ups1]\n driver = dummy-ups\n port = x.dev\n' >>$D/ups.conf; printf 'ups.status: OL\nbattery.charge: 90\n' >$D/x.dev
  users >$D/upsd.users; printf 'LISTEN 127.0.0.1 3493\nDEBUG_MIN 3\n' >>$D/upsd.conf
  printf '#!/bin/sh\n' >/usr/local/bin/ups-mail; chmod 777 /usr/local/bin/ups-mail
  printf 'RUN_AS_USER root\nMONITOR ups1@localhost 1 mon "mon" master # hall\nNOTIFYFLAG ONBATT IGNORE\nNOTIFYFLAG ONLINE SYSLOG+EXEC\nNOTIFYCMD "/usr/local/bin/ups-mail now"\n' >>$D/upsmon.conf
  chmod 644 $D/*
  export NUT_CONFPATH=$D; pkill dummy-ups; rm -f /run/nut/*; /lib/nut/dummy-ups -a ups1 >/dev/null 2>&1
  svc $S; svc $M
  svc_hook $S "export NUT_CONFPATH=$D; pkill -x upsd; sleep 0.3; /lib/nut/upsd >/dev/null 2>&1; sleep 0.5; pgrep -x upsd >\$PIDFILE"
  svc_hook $M "export NUT_CONFPATH=$D; pkill -x upsmon; sleep 0.3; /lib/nut/upsmon >/dev/null 2>&1; sleep 1; pgrep -ox upsmon >\$PIDFILE"
  "$FAKE/svc-do" restart $S; "$FAKE/svc-do" restart $M
  eq "the weak setup runs: the password is the name, upsmon is root" "1 2" "$(( $(signs_in mon) > 2 )) $(ps -o user= -C upsmon | grep -c root)"
  app_cycle $D/upsd.conf $D/upsd.users $D/upsmon.conf $D/ups.conf $D/nut.conf /usr/local/bin/ups-mail /etc/rc.conf
  new=$(pw mon $D/upsd.users)
  eq "a new password in both files" "24 1" "${#new} $(grep -c "^MONITOR ups1@localhost 1 mon $new master # hall" $D/upsmon.conf)"
  eq "the rest of the user stays" "upsmon master" "$(sed -n '/^\[mon\]/,/^\[boss\]/p' $D/upsd.users | grep -o '^[[:space:]]*upsmon .*' | xargs)"
  eq "it is kept for the players, and not shown" "1 0" "$(grep -c "nut-mon:$new" "$HW/state/cp-state/generated-passwords.txt") $(cat "$OUT" "$LOG" | grep -cF "$new")"
  [[ $sys == freebsd ]] && { sed -i 's/^MODE=.*/MODE=none/' $D/nut.conf; app_run --audit; eq "FreeBSD's rc.d does not read MODE: not reported" 0 "$(has 'MODE=none')"; cp "$HW/apply" "$OUT"; }
  eq "no old password shown" 0 "$(cat "$OUT" "$LOG" | grep -cE 'upsadmin1|Kiesel')"
  eq "upsmon signs in with it, the old one is refused" "1 0" "$(( $(signs_in "$new") > 2 )) $(( $(signs_in mon) > 2 ))"
  eq "upsmon is connected" 1 "$(upsc -c ups1 2>/dev/null | grep -c 127.0.0.1)"
  eq "another weak password is reported and kept, the good one is fine" "1 1 0" "$(has "user 'boss'") $(grep -c upsadmin1 $D/upsd.users) $(has "user 'guard'")"
  eq "private" "640 root:nut 640 root:nut 640 root:nut 640 root:nut" "$(mode $D/upsd.conf) $(mode $D/upsd.users) $(mode $D/upsmon.conf) $(mode $D/ups.conf)"
  eq "one half of upsmon is nut, as in the package" "nut" "$(ps -o user= -C upsmon | grep -v root | sort -u)"
  eq "no debug, power events logged, the rest kept" "0 SYSLOG SYSLOG+EXEC" "$(app_v DEBUG_MIN $D/upsd.conf) $(awk '$1 == "NOTIFYFLAG" { print $3 }' $D/upsmon.conf | paste -sd' ' -)"
  eq "the unknown program is reported and only root's" "1 755 root:root" "$(has 'runs /usr/local/bin/ups-mail (NOTIFYCMD') $(mode /usr/local/bin/ups-mail)"
  [[ $sys == freebsd ]] && eq "upsd not as root" 'nut_flags=""' "$(grep '^nut_flags' /etc/rc.conf)"
  eq "it still tells the state" 1 "$(upsc ups1@127.0.0.1 2>/dev/null | grep -c 'ups.status: OL')"

  # other machines use it: nobody's password is changed, the address is only changed when the config says so
  users >$D/upsd.users; sed -i 's/^LISTEN .*/LISTEN 0.0.0.0 3493/; s/^\(MONITOR ups1@localhost 1 mon\) [^ ]*/\1 mon/' $D/upsd.conf $D/upsmon.conf; "$FAKE/svc-do" restart $S; "$FAKE/svc-do" restart $M
  app_run --apply; eq "open to all: reported, passwords left" "1 mon 1" "$(has 'upsd answers every network (LISTEN 0.0.0.0)') $(pw mon $D/upsd.users) $(has "user 'mon'")"
  eq "open to all: kept" 1 "$(grep -c '^LISTEN 0.0.0.0 3493' $D/upsd.conf)"
  apps_conf 'NUT_LISTEN=(127.0.0.1)'; app_run --apply; eq "NUT_LISTEN" "LISTEN 127.0.0.1 3493" "$(grep '^LISTEN' $D/upsd.conf)"
  eq "NUT_LISTEN: listens there only" "127.0.0.1:3493" "$(ss -H -lnt | awk '{ print $4 }' | grep 3493)"; app_run --apply; eq "NUT_LISTEN: once" 0 "$(grep -c '\[CHANGED\]' "$OUT")"
  # the README's address without localhost: this machine's own upsmon must still reach the UPS
  apps_conf "NUT_LISTEN=($IP)"; app_run --apply
  eq "NUT_LISTEN: another address, and localhost for the own upsmon" "2 1 1" "$(ss -H -lnt | grep -c ':3493 ') $(ss -H -lnt | grep -c "127.0.0.1:3493 ") $(ss -H -lnt | grep -c " $IP:3493 ")"
  eq "NUT_LISTEN: said only once" "2 1 1" "$(grep -c '^LISTEN' $D/upsd.conf) $(grep -cx 'LISTEN 127.0.0.1 3493' $D/upsd.conf) $(grep -cx "LISTEN $IP 3493" $D/upsd.conf)"
  sed -i "s/^MONITOR ups1@localhost/MONITOR ups1@$IP/" $D/upsmon.conf; app_run --apply
  eq "NUT_LISTEN: only the named address when nothing here asks at localhost" "$IP:3493 1" "$(ss -H -lnt | awk '{ print $4 }' | grep 3493 | paste -sd' ' -) $(upsc -l "$IP" 2>/dev/null | grep -c ups1)"
  pkill -x upsmon; pkill -x upsd; pkill dummy-ups; sleep 0.5
done
unset NUT_CONFPATH

# the package's own files; MODE=none
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(nut-server)'; rm -rf $N; cp -a "$HW/nut" $N; svc nut-server; a=$(_state $N/*); app_run --apply
eq "stock files: untouched" "$a" "$(_state $N/*)"; eq "MODE=none reported" 1 "$(has 'MODE=none in /etc/nut/nut.conf')"
# a user without a password line cannot sign in: named, and no half of a new password written
printf '[ghost]\n\tupsmon slave\n' >>$N/upsd.users; printf 'MONITOR u@localhost 1 ghost abc slave\n' >>$N/upsmon.conf
app_cycle $N/upsd.users $N/upsmon.conf; eq "user without a password: reported, kept" "1 1" "$(has "user 'ghost'") $(grep -c 'ghost abc' $N/upsmon.conf)"

# upsd with a certificate: old TLS goes where this version can turn it off (2.8), and TLS still starts. Debian and Ubuntu
# build NUT with NSS, so the certificate lives in one of its databases; FreeBSD's port has OpenSSL and the same setting.
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libnss3-tools python3 >/dev/null 2>&1
if command -v certutil >/dev/null; then
  apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(nut-server)'; rm -rf $N; cp -a "$HW/nut" $N; mkdir $N/tls; echo Regen-Tonne-5512 >"$HW/npw"; head -c 64 /dev/urandom >"$HW/noise"
  certutil -N -d $N/tls -f "$HW/npw"; certutil -S -x -d $N/tls -f "$HW/npw" -z "$HW/noise" -n upsd -s CN=ups.example.org -t CTu,CTu,CTu -v 12 >/dev/null 2>&1; chown -R nut $N/tls
  sed -i 's/^MODE=.*/MODE=netserver/' $N/nut.conf; printf '[ups1]\n driver = dummy-ups\n port = x.dev\n' >>$N/ups.conf; printf 'ups.status: OL\n' >$N/x.dev; printf 'CERTPATH %s/tls\nCERTIDENT "upsd" "Regen-Tonne-5512"\n' $N >>$N/upsd.conf
  rm -f /run/nut/*; /lib/nut/dummy-ups -a ups1 >/dev/null 2>&1; svc nut-server; svc_hook nut-server "pkill -x upsd; sleep 0.3; /sbin/upsd; sleep 0.5; pgrep -x upsd >\$PIDFILE"; "$FAKE/svc-do" restart nut-server
  tls() { timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3493; echo STARTTLS >&3; head -1 <&3' | tr -d '\r'; }
  eq "TLS is offered before" "OK STARTTLS" "$(tls)"; app_cycle $N/upsd.conf
  w=true; upsc -V 2>&1 | grep -q ' 2\.7' && w=""; eq "old TLS off (2.8), TLS still offered, the UPS still answers" "$w OK STARTTLS 1" "$(app_v DISABLE_WEAK_SSL $N/upsd.conf) $(tls) $(upsc ups1@127.0.0.1 2>/dev/null | grep -c 'ups.status: OL')"
  speaks() { python3 -I -W ignore -c 'import socket, ssl, sys
v = getattr(ssl.TLSVersion, sys.argv[1]); c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE; c.set_ciphers("ALL:@SECLEVEL=0")
c.minimum_version = c.maximum_version = v; s = socket.create_connection(("127.0.0.1", 3493), 5); s.sendall(b"STARTTLS\n"); s.recv(100)
try: t = c.wrap_socket(s); t.sendall(b"VER\n"); print(int(b"N" in t.recv(80)))
except Exception: print(0)' "$1"; }
  o=0; [[ -z $w ]] && o=1; eq "TLS 1.1 is refused (2.8), 1.2 and 1.3 are not" "$o 1 1" "$(speaks TLSv1_1) $(speaks TLSv1_2) $(speaks TLSv1_3)"
  eq "the certificate's password is not shown" 0 "$(cat "$OUT" "$LOG" | grep -c Regen-Tonne)"
  pkill -x upsd; pkill dummy-ups
else echo "SKIP upsd with a certificate: libnss3-tools could not be installed"; fi

apps_env linux time-iot; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Network UPS Tools is installed but not in REQUIRED_SERVICES')"

# ---------- apcupsd (its package takes the place of nut-server) ----------
OS=apcupsd; apps_need apcupsd apcupsd
A=/etc/apcupsd; cp -a $A "$HW/apc"
for sys in linux freebsd; do
  apps_env $sys time-iot; D=$A; [[ $sys == freebsd ]] && { D=/usr/local/etc/apcupsd; echo 'apcupsd_enable="YES"' >/etc/rc.conf; }
  rm -rf $D; cp -a "$HW/apc" $D; C=$D/apcupsd.conf
  sed -i "s/^UPSCABLE.*/UPSCABLE smart/; s/^UPSTYPE.*/UPSTYPE net/; s,^DEVICE.*,DEVICE 127.0.0.1:3999,; s/^NISIP.*/NISIP 0.0.0.0/; s,^EVENTSFILE .*,EVENTSFILE /dev/null,; s,^SCRIPTDIR.*,SCRIPTDIR /tmp/apc,; s,^STATFILE.*,STATFILE /tmp/apc.status,; s/^ONBATTERYDELAY.*/ONBATTERYDELAY 300/" $C
  sed -i 's/^BATTERYLEVEL.*/BATTERYLEVEL 0/; s/^MINUTES.*/MINUTES 0/' $C; printf 'SYSADMIN=root\n' >$D/config; chmod 666 $D/config
  [[ $sys == freebsd ]] && { cp $D/onbattery $D/onbattery.sample; cp $D/offbattery $D/offbattery.sample; echo '/bin/true' >>$D/offbattery; }
  mkdir -p /tmp/apc; cp $D/apccontrol /tmp/apc/; printf '#!/bin/sh\n' >$D/doshutdown; chmod 777 $D/doshutdown; printf '#!/bin/sh\nbash -i >& /dev/tcp/192.0.2.9/4444 0>&1\n' >$D/changeme2; chmod 755 $D/changeme2; chmod 666 $C; rm -f /var/log/apcupsd.events
  svc apcupsd; svc_hook apcupsd "pkill -9 -x apcupsd; sleep 0.3; /sbin/apcupsd -b -f $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart apcupsd
  mkdir -p "$HW/state/cp-state"; : >"$HW/state/cp-state/firewall-again"
  app_cycle $C $D/doshutdown $D/apccontrol $D/config
  eq "$sys: the status port moved off the network is left for the firewall to look at again" 1 "$(grep -c '^apcupsd 3551$' "$HW/state/cp-state/firewall-again")"
  eq "a script that hands out a shell no longer runs" "644 root:root 1" "$(mode $D/changeme2) $(has "$D/changeme2, which hands out a shell")"; rm -f $D/changeme2
  eq "the status file in its folder, a power failure noticed in time" "/var/log/apcupsd.status 6" "$(app_v STATFILE $C) $(app_v ONBATTERYDELAY $C)"
  eq "shuts down again before the battery is empty" "10 5" "$(app_v BATTERYLEVEL $C) $(app_v MINUTES $C)"
  eq "the file root's scripts read is only root's" "644 root:root" "$(mode $D/config)"
  [[ $sys == freebsd ]] && eq "a script unlike the port's sample is reported, the same one is not" "1 0" "$(has "runs $D/offbattery on a power event, which is not as") $(has "runs $D/onbattery on")"
  eq "event log and its own scripts" "/var/log/apcupsd.events $D" "$(app_v EVENTSFILE $C) $(app_v SCRIPTDIR $C)"
  eq "status port: this machine only, a user can still ask for the state" "127.0.0.1 1" "$(app_v NISIP $C) $([[ $sys == linux ]] && { setpriv --reuid=65534 --regid=65534 --clear-groups apcaccess 2>&1 | grep -c '^STATUS'; } || echo 1)"
  eq "unknown event script reported, only root's" "1 755 root:root" "$(has "runs $D/doshutdown on a power event") $(mode $D/doshutdown)"
  [[ $sys == linux ]] && eq "the package's scripts are not" 0 "$(has 'onbattery on a power event')"
  eq "the settings are only for root" "640 root:root" "$(mode $C)"
  eq "it runs, listens and writes its log" "1 1" "$(ss -H -lnt | grep -c ':3551 ') $(grep -c 'startup succeeded' /var/log/apcupsd.events | sed 's/[1-9].*/1/')"
  apps_conf 'APCUPSD_NISIP="0.0.0.0"' 'APCUPSD_BATTERYLEVEL="15"'; app_run --apply; eq "the README's battery level" "15 5" "$(app_v BATTERYLEVEL $C) $(app_v MINUTES $C)"; eq "APCUPSD_NISIP" "0.0.0.0 1" "$(app_v NISIP $C) $(ss -H -lnt | grep -c '0.0.0.0:3551 ')"
  sed -i 's/^UPSTYPE.*/UPSTYPE snmp/; s/^DEVICE.*/DEVICE 192.0.2.9:161:APC:private/; s/^BATTERYLEVEL.*/BATTERYLEVEL 0/; s/^MINUTES.*/MINUTES 0/; s/^TIMEOUT.*/TIMEOUT 120/' $C; apps_conf 'APCUPSD_BATTERYLEVEL=""'; "$FAKE/svc-do" restart apcupsd; sleep 2; app_run --apply
  eq "UPS on the network: settings private, weak community reported and not shown" "640 root:root 1 0 10" "$(mode $C) $(has 'community in DEVICE is short or well known') $(cat "$OUT" "$LOG" | grep -c APC:private) $(app_v BATTERYLEVEL $C)"
done
# rc.d/apcupsd can run one daemon for each of several files
printf 'apcupsd_configs="%s/one.conf %s/two.conf"\n' $D $D >>/etc/rc.conf; for f in one two; do cp "$HW/apc/apcupsd.conf" $D/$f.conf; sed -i 's/^EVENTSFILE .*/EVENTSFILE/' $D/$f.conf; done; a=$(md5sum $C); app_run --apply
eq "apcupsd_configs: each file" "/var/log/apcupsd.events /var/log/apcupsd.events $a" "$(app_v EVENTSFILE $D/one.conf) $(app_v EVENTSFILE $D/two.conf) $(md5sum $C)"
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(apcupsd)'; rm -rf $A; cp -a "$HW/apc" $A; svc apcupsd; a=$(_state $A/*); app_run --apply
eq "stock files: only root reads the settings, nothing else changes, nothing reported" "$(sed 's, 644 root:root,,' <<<"$a" | grep apcupsd.conf) 640 root:root|$(grep -v apcupsd.conf <<<"$a" | md5sum)|0" "$(_state $A/apcupsd.conf)|$(_state $A/* | grep -v apcupsd.conf | md5sum)|$(grep -c 'REPORT.*apcupsd' "$OUT")"
apps_end
