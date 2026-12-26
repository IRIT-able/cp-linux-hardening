#!/usr/bin/env bash
# lib/apps/time-iot.sh, the awkward cases, with the real ntpd, avahi-daemon, upsd and apcupsd: lines the program itself
# throws away, clients of a broadcast server, include folders, a file that is already broken while the program still runs
# with what it read earlier, settings only root can read. openHAB is not started here, only its files are looked at.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
P=ntp STOCK=/etc/ntp.conf KIND=classic; grep -qi '^ID=debian' /etc/os-release && { P=ntpsec STOCK=/etc/ntpsec/ntp.conf KIND=sec; }
apps_need ntpq $P iproute2 procps
apps_need avahi-daemon avahi-daemon dbus
apps_need upsd nut-server nut-client
IP=$(hostname -I | awk '{print $1}'); NT=""; [[ $KIND == classic ]] && NT=" notrap"
asks() { timeout 5 ntpq -c rv "$1" 2>&1 | grep -c 'associd='; }
line() { grep -cxF -- "$1" "$2"; }
start() { svc $P; svc_hook $P "/usr/sbin/ntpd -n -c $STOCK & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart $P; }
fresh() { apps_env linux time-iot; apps_conf "$@"; }

# ---------- ntpd ----------
if [[ $KIND == classic ]]; then
  # ntpd ignores a whole line for one word it does not know: putting the flags on that line would change nothing
  fresh 'REQUIRED_SERVICES=(ntp)'; printf 'restrict default nomodify nosuchflag\nrestrict 127.0.0.1\n' >$STOCK; start
  eq "a line with an unknown word protects nothing" 1 "$(asks "$IP")"; app_cycle $STOCK
  eq "a working line instead of it" "1 1 0" "$(line '# disabled by cp scripts: restrict default nomodify nosuchflag' $STOCK) $(line 'restrict default kod limited nomodify notrap nopeer noquery' $STOCK) $(asks "$IP")"
  fresh 'REQUIRED_SERVICES=(ntp)'; printf 'restrict default ippeerlimit 3 noepeer\nrestrict 127.0.0.1\n' >$STOCK; start; app_cycle $STOCK
  eq "newer words are known" "1 0" "$(line 'restrict default ippeerlimit 3 noepeer kod limited nomodify notrap nopeer noquery' $STOCK) $(asks "$IP")"
  # nopeer also refuses an unsigned broadcast server
  for w in 'broadcastclient' 'enable bclient'; do fresh 'REQUIRED_SERVICES=(ntp)'; printf '%s\ndisable auth\nrestrict default nomodify\n' "$w" >$STOCK; start; app_cycle $STOCK
    eq "$w: still takes the time from the broadcast server" "1 1 1 0" "$(line 'disable auth' $STOCK) $(line 'restrict default nomodify kod limited notrap noquery' $STOCK) $(has 'believes any time that is broadcast') $(asks "$IP")"; done
else
  # NTPsec reads every .conf of a folder, and included files of included files
  mkdir -p /etc/ntpsec/site.d; fresh 'REQUIRED_SERVICES=(ntpsec)'; printf 'unrestrict default noquery limited\nincludefile site.d\n' >$STOCK
  printf 'restrict default\nincludefile more.inc\n' >/etc/ntpsec/site.d/a.conf; printf 'server 192.0.2.88\nlogfile /dev/null\n' >/etc/ntpsec/site.d/more.inc; start
  app_cycle $STOCK /etc/ntpsec/site.d/a.conf /etc/ntpsec/site.d/more.inc
  eq "include folder: the lines in it, none twice" "1 0 0" "$(line 'restrict default kod limited nomodify nopeer noquery' /etc/ntpsec/site.d/a.conf) $(grep -c '^restrict.*default' $STOCK) $(asks "$IP")"
  eq "a file included from there too" "1 1" "$(has 'takes the time from 192.0.2.88') $(line '# disabled by cp scripts: logfile /dev/null' /etc/ntpsec/site.d/more.inc)"
  rm -r /etc/ntpsec/site.d
  fresh 'REQUIRED_SERVICES=(ntpsec)' 'NTP_SERVERS=(time.example.org)'; printf 'server time.example.org:4460 nts\nrestrict default kod limited nomodify nopeer noquery\nrestrict 127.0.0.1\nrestrict ::1\n' >$STOCK; svc $P; app_run --apply
  eq "a server with its port is the README's server: NTS stays" "1 0" "$(line 'server time.example.org:4460 nts' $STOCK) $(grep -c 'time.example.org iburst' $STOCK)"
fi
fresh 'REQUIRED_SERVICES=(ntp)' 'NTP_SERVERS=(192.0.2.7)'; printf 'restrict default ignore\nrestrict 127.0.0.1\nrestrict ::1\nrestrict 192.0.2.1\nserver 192.0.2.1\n' >$STOCK; svc $P; app_cycle $STOCK
eq "everything is ignored: the README's new server may answer" "1 1 1" "$(line 'restrict default ignore' $STOCK) $(line 'server 192.0.2.7 iburst' $STOCK) $(line "restrict source nomodify$NT noquery" $STOCK)"
timeout 3 /usr/sbin/ntpd -n -c $STOCK >"$HW/n" 2>&1; eq "ntpd knows that line" 0 "$(grep -ci 'syntax error' "$HW/n")"
fresh "REQUIRED_SERVICES=($P)"; printf 'restrict default kod limited nomodify%s nopeer noquery\nrestrict 127.0.0.1\nrestrict ::1\n' "$NT" >$STOCK; svc $P
mkdir -p /etc/systemd/system/$P.service.d; printf '[Service]\nUser=%s\nAmbientCapabilities=CAP_SYS_TIME CAP_NET_BIND_SERVICE\nExecStart=\nExecStart=/usr/sbin/ntpd -g\n' $P >/etc/systemd/system/$P.service.d/x.conf; app_run --apply
eq "systemd already gives it an account: no -u, which only root may use" 1 "$(line 'ExecStart=/usr/sbin/ntpd -g' /etc/systemd/system/$P.service.d/x.conf)"; rm -r /etc/systemd/system/$P.service.d

# ---------- Avahi ----------
A=/etc/avahi/avahi-daemon.conf; cp $A "$HW/avahi"; mkdir -p /run/dbus; dbus-daemon --system --fork 2>/dev/null; B=$(command -v avahi-daemon)
fresh 'REQUIRED_SERVICES=(avahi-daemon)'; svc avahi-daemon; svc_hook avahi-daemon "$B -k; sleep 0.5; $B -D -f $A || exit 1; sleep 1; cat /run/avahi-daemon/pid >\$PIDFILE"; "$FAKE/svc-do" restart avahi-daemon
for w in 'no-such-key=1' '[nosuch]' 'half a line' 'cache-entries-max=lots'; do
  W=$w awk '{ sub(/^publish-hinfo=.*/, "publish-hinfo=yes"); print } $0 == "[server]" { print ENVIRON["W"] }' "$HW/avahi" >$A; a=$(md5sum $A); p=$(cat "$SD/pid/avahi-daemon"); app_run --apply
  eq "Avahi, '$w': the file is named, the running daemon left alone" "$a 1 0" "$(md5sum $A) $(has 'already fails with the settings as they are') $(kill -0 "$p"; echo $?)"
done
X=/etc/avahi/site.conf; sed 's/^publish-hinfo=.*/publish-hinfo=yes/' "$HW/avahi" >$X; cp "$HW/avahi" $A; U=/etc/systemd/system/avahi-daemon.service.d/x.conf; mkdir -p "${U%/*}"; printf '[Service]\nExecStart=\nExecStart=%s -s -f %s\n' "$B" $X >$U
fresh 'REQUIRED_SERVICES=(avahi-daemon)'; svc avahi-daemon; app_run --apply; eq "Avahi: the file named with -f is the one looked at" "no " "$(app_v publish-hinfo $X) $(diff "$HW/avahi" $A)"
"$B" -k 2>/dev/null; rm -rf "${U%/*}" $X; cp "$HW/avahi" $A

# ---------- Network UPS Tools ----------
N=/etc/nut; cp -a $N "$HW/nut"; mkdir -p /run/nut; chown root:nut /run/nut; chmod 770 /run/nut
nut_base() { pkill -x upsd; pkill dummy-ups; sleep 0.3; rm -rf $N; cp -a "$HW/nut" $N; sed -i 's/^MODE=.*/MODE=standalone/' $N/nut.conf; printf '[ups1]\n driver = dummy-ups\n port = x.dev\n' >>$N/ups.conf; printf 'ups.status: OL\n' >$N/x.dev; chmod 644 $N/x.dev; }
# Root in a container may not look into a process of another account, so ss cannot say that the port is upsd's: "svc ... 3493" says it.
up() { rm -f /run/nut/*; /lib/nut/dummy-ups -a ups1 >/dev/null 2>&1; svc nut-server 3493; svc_hook nut-server "pkill -x upsd; sleep 0.3; \$(grep -h '^ExecStart=/' /etc/systemd/system/nut-server.service.d/x.conf 2>/dev/null | cut -d= -f2-) || exit 1; sleep 0.5; pgrep -x upsd >\$PIDFILE"; "$FAKE/svc-do" restart nut-server; }
U=/etc/systemd/system/nut-server.service.d/x.conf; mkdir -p "${U%/*}"; printf '[Service]\nExecStart=\nExecStart=/sbin/upsd -u root\n' >$U
nut_base; chown root:root $N/*; chmod 600 $N/*.conf $N/upsd.users; chown root:nut /run/nut
fresh 'REQUIRED_SERVICES=(nut-server)'; up; eq "upsd runs as root, with files only root can read" root "$(ps -o user= -C upsd)"
app_cycle $U $N/ups.conf $N/upsd.conf $N/upsd.users
eq "upsd is nut and can read them" "nut 1 640 root:nut 640 root:nut 640 root:nut" "$(ps -o user= -C upsd) $(upsc ups1 2>/dev/null | grep -c 'ups.status: OL') $(mode $N/ups.conf) $(mode $N/upsd.conf) $(mode $N/upsd.users)"
rm -r "${U%/*}"
nut_base; mkdir -p "${U%/*}"; printf '[Service]\nExecStart=\nExecStart=/sbin/upsd\n' >$U; fresh 'REQUIRED_SERVICES=(nut-server)'; up; p=$(cat "$SD/pid/nut-server"); cp "$HW/nut/ups.conf" $N/ups.conf; echo 'DEBUG_MIN 2' >>$N/upsd.conf; app_run --apply
eq "NUT: no UPS is left in ups.conf: named, the running upsd left alone" "1 0" "$(has 'already fails with the settings as they are') $(kill -0 "$p"; echo $?)"
nut_base; fresh 'REQUIRED_SERVICES=(nut-server)'; svc nut-server
printf '[ann]\n\tpassword = short\n\tactions = SET\n\tinstcmds = ALL\n\tupsmon master\n' >>$N/upsd.users; printf 'MONITOR ups1@localhost 1 ann short master\n' >>$N/upsmon.conf; M=/etc/systemd/system/nut-monitor.service.d/x.conf; mkdir -p "${M%/*}"; printf '[Service]\nExecStart=\nExecStart=/sbin/upsmon -u root\n' >$M; app_run --apply; rm -r "${M%/*}"
eq "upsmon as root in its own unit: reported" 1 "$(has 'nut-monitor starts upsmon with -u root')"
eq "a weak password that also controls the UPS may be a person's: reported, kept" "1 1 1" "$(has "user 'ann'") $(grep -c 'password = short' $N/upsd.users) $(grep -c '1 ann short master' $N/upsmon.conf)"
rm -rf "${U%/*}"; pkill dummy-ups; pkill -x upsd

# ---------- openHAB, files only ----------
mkdir -p /usr/share/openhab /etc/openhab/{services,things} /var/lib/openhab/{etc,jsondb}; : >/usr/share/openhab/start.sh; useradd -r openhab 2>/dev/null; groupadd -f homeadm; chown -R openhab:openhab /etc/openhab /var/lib/openhab
O=/etc/openhab; printf 'password = Regen-Tonne-5512\n' | tee $O/services/mail.cfg $O/services/mqtt.cfg >$O/services/own.cfg; printf 'Thing a:b:c [ password="Regen-Tonne-5512" ]\n' >$O/things/hall.things; : >$O/services/runtime.cfg
chmod 644 $O/services/* $O/things/*; chown openhab:openhab $O/services/own.cfg; chmod 664 $O/services/own.cfg; chown root:homeadm $O/services/mqtt.cfg; chmod 664 $O/services/mqtt.cfg
reads() { runuser -u openhab -- cat "$1" >/dev/null 2>&1 && echo yes || echo no; }
fresh 'REQUIRED_SERVICES=(openhab)'; svc openhab; app_cycle $O/services/mail.cfg $O/services/mqtt.cfg $O/services/own.cfg $O/things/hall.things
eq "openHAB: root's files with a password are private, and openHAB still reads them" "640 root:openhab yes 640 root:openhab yes" "$(mode $O/services/mail.cfg) $(reads $O/services/mail.cfg) $(mode $O/things/hall.things) $(reads $O/things/hall.things)"
eq "openHAB: its own file keeps the group's rights" "660 openhab:openhab" "$(mode $O/services/own.cfg)"
eq "openHAB: a file another group works with is reported, not taken from them" "664 root:homeadm 1" "$(mode $O/services/mqtt.cfg) $(has "$O/services/mqtt.cfg")"

# ---------- apcupsd (its package takes the place of nut-server) ----------
OS=apcupsd; apps_need apcupsd apcupsd; C=/etc/apcupsd/apcupsd.conf; cp $C "$HW/apc"
sed -i 's/^UPSCABLE.*/UPSCABLE smart/; s/^UPSTYPE.*/UPSTYPE net/; s,^DEVICE.*,DEVICE 127.0.0.1:3999,; s,^EVENTSFILE .*,EVENTSFILE /dev/null,' $C; cp $C "$HW/apc2"
fresh 'REQUIRED_SERVICES=(apcupsd)'; svc apcupsd; svc_hook apcupsd "pkill -9 -x apcupsd; sleep 0.3; /sbin/apcupsd -b -f $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart apcupsd
for w in 'NOSUCHWORD 1' 'ANNOY lots'; do
  cp "$HW/apc2" $C; echo "$w" >>$C; a=$(md5sum $C); p=$(cat "$SD/pid/apcupsd"); app_run --apply
  eq "apcupsd, '$w': the file is named, the running daemon left alone" "$a 1 0" "$(md5sum $C) $(has 'already fails with the settings as they are') $(kill -0 "$p"; echo $?)"
done
cp "$HW/apc2" $C; echo "BATTERYLEVEL lots" >>$C; app_run --apply; eq "a limit that is no number is one the script knows: repaired" "10 1" "$(app_v BATTERYLEVEL $C) $(grep -c 'CHANGED.*apcupsd' "$OUT")"
apps_end
