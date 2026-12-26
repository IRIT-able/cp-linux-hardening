#!/usr/bin/env bash
# lib/apps/time-iot.sh, the time servers NTPsec and classic ntpd, with the real ntpd of the package (NTPsec on Debian,
# ntpd 4.2.8 on Ubuntu, the version FreeBSD has in its base system): a weak ntp.conf is repaired on a stand-in Linux and a
# stand-in FreeBSD, ntpd starts with the result, listens and answers this machine but no longer the network. The
# other programs of the file have their own tests: test-app-time-iot-*.sh.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
P=ntp U=ntp STOCK=/etc/ntp.conf KIND=classic; grep -qi '^ID=debian' /etc/os-release && { P=ntpsec U=ntpsec STOCK=/etc/ntpsec/ntp.conf KIND=sec; }
apps_need ntpq $P iproute2 procps
DEF=/etc/default/$P; cp $DEF "$HW/def"; cp $STOCK "$HW/stock"; N=0; id ntpd >/dev/null 2>&1 || { useradd -r ntpd; N=1; }
NT=""; [[ $KIND == classic ]] && NT=" notrap"
IP=$(hostname -I | awk '{print $1}')
asks() { timeout 5 ntpq -c rv "$1" 2>&1 | grep -c 'associd='; }
gets_time() { local n i; for i in 1 2 3; do n=$(timeout 3 bash -c 'exec 3<>"/dev/udp/$1/123"; printf "\\043%047d" 0 >&3; dd bs=100 count=1 <&3 2>/dev/null | wc -c' - "$1"); [[ $n == 48 ]] && break; sleep 2; done; echo "$n"; }   # asks as an ordinary client
line() { grep -cxF -- "$1" "$2"; }
start() { svc $1; svc_hook $1 "/usr/sbin/ntpd -n -c $2 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart $1; }

for sys in linux freebsd; do
  apps_env $sys time-iot; apps_conf 'REQUIRED_SERVICES=(ntp)'
  if [[ $sys == linux ]]; then C=$STOCK S=$P A=$U; else C=/etc/ntp.conf S=ntpd A=ntpd; printf 'ntpd_enable="YES"\nntpd_user="root"\nntpd_flags="-g -l /dev/null"\n' >/etc/rc.conf; fi
  K=${C%/*}/ntp.test-keys; I=${C%/*}/ntp-site.conf
  printf '%s\n' 'driftfile /var/lib/none/drift' 'pool 0.debian.pool.ntp.org iburst' 'server 192.0.2.77 iburst  # hall clock' "keys $K" 'trustedkey 1 2' "includefile $I" \
    'restrict -4 default nomodify # everybody' 'restrict 10.9.0.0 mask 255.255.0.0' 'restrict 10.9.1.5' 'logfile /dev/null' 'tinker panic 0' >$C
  [[ $KIND == classic ]] && printf 'enable mode7 monitor\ndisable auth\n' >>$C
  [[ $KIND == sec ]] && printf 'unrestrict default noquery limited\n' >>$C
  printf 'restrict -6 default\n' >$I; printf '1 MD5 secret\n2 SHA1 0f3b1c77aa90de4412bc7f3e9c0a7755d1e2f3a4\n' >$K; chmod 644 $C $I $K; chmod o+w $I
  start $S $C
  eq "the weak server tells the network about itself" 1 "$(asks "$IP")"
  app_cycle $C $I $K /etc/rc.conf
  eq "everybody: only the time" 1 "$(line "restrict -4 default nomodify kod limited$NT nopeer noquery # everybody" $C)"
  eq "IPv6 in the included file too" 1 "$(line "restrict -6 default kod limited nomodify$NT nopeer noquery" $I)"
  eq "a network may not change the server, one named machine is left" "1 1" "$(line "restrict 10.9.0.0 mask 255.255.0.0 nomodify$NT" $C) $(line 'restrict 10.9.1.5' $C)"
  eq "this machine may ask" "1 1" "$(line 'restrict 127.0.0.1' $C) $(line 'restrict ::1' $C)"
  [[ $KIND == classic ]] && eq "pool servers still get through, no mode 7, checks on" "1 1 1" "$(line 'restrict source nomodify notrap noquery' $C) $(line 'enable monitor' $C) $(line '# disabled by cp scripts: disable auth' $C)"
  [[ $KIND == sec ]] && eq "the built-in protection is not taken off" 1 "$(line '# disabled by cp scripts: unrestrict default noquery limited' $C)"
  eq "log on" 1 "$(line '# disabled by cp scripts: logfile /dev/null' $C)"
  eq "keys private, included file only root's" "640 root:$A 644 root:root" "$(mode $K) $(mode $I)"
  eq "weak key reported, the good one not, no key shown" "1 0 0" "$(has 'key 1 in') $(has 'key 2 in') $(cat "$OUT" "$LOG" | grep -cE 'MD5 secret|0f3b1c77')"
  eq "unnamed server reported, the pool not; clock jumps reported" "1 0 1" "$(has 'takes the time from 192.0.2.77') $(has 'takes the time from 0.debian') $(has 'tinker panic 0')"
  eq "servers kept" 2 "$(grep -cE '^(pool 0.debian|server 192.0.2.77 iburst  # hall)' $C)"
  eq "it answers this machine, not the network" "1 0" "$(asks 127.0.0.1) $(asks "$IP")"
  eq "clients on the network still get the time" 48 "$(gets_time "$IP")"
  eq "it runs and listens" 1 "$(ss -H -lnup | grep -c "127.0.0.1:123 .*pid=$(cat "$SD/pid/$S"),")"
  [[ $sys == freebsd ]] && eq "own account, log on" "1 1" "$(grep -c '^# disabled by cp scripts: ntpd_user="root"' /etc/rc.conf) $(grep -cx 'ntpd_flags="-g"' /etc/rc.conf)"
  # the README's servers
  apps_conf 'NTP_SERVERS=(192.0.2.77 time.example.org 2.freebsd.pool.ntp.org)'; app_run --apply
  eq "NTP_SERVERS: named ones only" "0 1 1 1" "$(grep -c '^pool 0.debian' $C) $(grep -c '^server 192.0.2.77 iburst' $C) $(line 'server time.example.org iburst' $C) $(line 'pool 2.freebsd.pool.ntp.org iburst' $C)"
  a=$(md5sum $C $I); app_run --apply; eq "NTP_SERVERS: once" "$a" "$(md5sum $C $I)"
  apps_stop; rm -f $K $I
done

# a unit that starts ntpd itself, without the account the package's wrapper gives it
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(ntpd)'; cp "$HW/stock" $STOCK; svc $P
mkdir -p /etc/systemd/system/$P.service.d; printf '[Service]\nExecStart=\nExecStart=/usr/sbin/ntpd -g -u root\n' >/etc/systemd/system/$P.service.d/x.conf
app_cycle $STOCK /etc/systemd/system/$P.service.d/x.conf
eq "gives up root" 1 "$(grep -cE "^ExecStart=/usr/sbin/ntpd -g -u $U:$U\$" /etc/systemd/system/$P.service.d/x.conf)"
rm -r /etc/systemd/system/$P.service.d

# DHCP names a time server: the package's start script runs a copy of ntp.conf with it, and that one counts
WR=/usr/lib/ntp/ntp-systemd-wrapper L=/run/ntp.conf.dhcp; [[ $KIND == sec ]] && WR=/usr/libexec/ntpsec/ntp-systemd-wrapper L=/run/ntpsec/ntp.conf.dhcp
# A container may not set the clock, and without that right NTPsec cannot change its account: the script runs without -u.
sed '/NTPD_OPTS -u ntpsec/d' $WR >"$HW/wrapper"; WR=$HW/wrapper
cp "$HW/def" $DEF; mkdir -p ${L%/*}; pkill -x ntpd; sleep 1; rm -f /run/ntpd.pid
apps_env linux time-iot; apps_conf "REQUIRED_SERVICES=($P)"; printf 'pool 0.debian.pool.ntp.org iburst\nrestrict default nomodify\n' >$STOCK; printf '# This file was copied\nserver 192.0.2.5 iburst\n\nrestrict default nomodify\n' >$L; chmod 666 $L
[[ $KIND == sec ]] && echo 'unrestrict default noquery limited' >>$L   # without it NTPsec keeps its built-in protection
svc $P; svc_hook $P "sh $WR; for i in 1 2 3 4 5 6 7 8; do sleep 0.5; [[ -s /run/ntpd.pid ]] && kill -0 \$(cat /run/ntpd.pid) && break; done; cat /run/ntpd.pid >\$PIDFILE"; "$FAKE/svc-do" restart $P
for i in 1 2 3 4 5 6; do [[ $(asks "$IP") == 1 ]] && break; sleep 1; done
eq "DHCP: the copy runs and tells the network about itself" "1 1" "$(tr '\0' ' ' <"/proc/$(cat /run/ntpd.pid)/cmdline" | grep -c -- "-c $L") $(asks "$IP")"
app_cycle $STOCK $L $DEF
eq "DHCP: both files are right, its server stays" "1 1 1 1" "$(line "restrict default nomodify kod limited$NT nopeer noquery" $STOCK) $(line "restrict default nomodify kod limited$NT nopeer noquery" $L) $(line 'restrict 127.0.0.1' $L) $(line 'server 192.0.2.5 iburst' $L)"
eq "DHCP: answers this machine, not the network; only root writes the copy" "1 0 644" "$(asks 127.0.0.1) $(asks "$IP") $(/usr/bin/stat -c %a $L)"
eq "DHCP: said" 1 "$(has 'runs with the time servers DHCP names: 192.0.2.5')"
apps_conf 'NTP_SERVERS=(192.0.2.77)'; : >"$SD/calls"; app_cycle $STOCK $L $DEF; c=$(tr '\0' ' ' <"/proc/$(cat /run/ntpd.pid)/cmdline")
if [[ $KIND == sec ]]; then eq "DHCP: the README's servers win" "1 0 1" "$(grep -cx 'IGNORE_DHCP="yes"' $DEF) $(grep -c -- "-c $L" <<<"$c") $(grep -c -- "-c $STOCK" <<<"$c")"
else eq "DHCP: the README's servers in the copy too, and why they will not stay" "1 0 1" "$(line 'server 192.0.2.77 iburst' $L) $(grep -c '^server 192.0.2.5' $L) $(has 'take ntp-servers out of the request')"; fi
apps_stop; sleep 0.5; rm -f $L; cp "$HW/def" $DEF

# another file than the package's
apps_env linux time-iot; apps_conf "REQUIRED_SERVICES=($P)"; X=${STOCK%/*}/site-ntp.conf; cp "$HW/stock" $STOCK; printf 'pool 0.debian.pool.ntp.org iburst\n' >$X; printf 'NTPD_OPTS="-g -c %s -l /dev/null"\n' $X >$DEF; svc $P
app_cycle $X $STOCK $DEF; eq "the file named in NTPD_OPTS is the one looked at" "1 1 " "$(line "restrict default kod limited nomodify$NT nopeer noquery" $X) $(grep -cx "NTPD_OPTS=\"-g -c $X\"" $DEF) $(diff "$HW/stock" $STOCK)"
rm -f $X; cp "$HW/def" $DEF

# the package's own file is right as it is; no restrict line at all is not
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(ntpsec)'; cp "$HW/stock" $STOCK; start $P $STOCK
app_run --apply; eq "stock file: untouched, not restarted" " " "$(diff "$HW/stock" $STOCK) $(svc_calls | grep -v daemon-reload)"
eq "stock file: nothing to report" 0 "$(grep -c 'REPORT.*NTP' "$OUT")"
# the lines of FreeBSD's own /etc/ntp.conf
apps_env freebsd time-iot; apps_conf 'REQUIRED_SERVICES=(ntpd)'; echo 'ntpd_enable="YES"' >/etc/rc.conf; svc ntpd
printf '%s\n' 'tos minclock 3 maxclock 6' 'pool 0.freebsd.pool.ntp.org iburst' 'pool 2.freebsd.pool.ntp.org iburst' 'restrict default limited kod nomodify notrap noquery nopeer' 'restrict source  limited kod nomodify notrap noquery' 'restrict 127.0.0.1' 'restrict ::1' 'leapfile "/var/db/ntpd.leap-seconds.list"' >/etc/ntp.conf
a=$(md5sum /etc/ntp.conf); app_run --apply; eq "FreeBSD's own file: untouched, nothing reported" "$a 0 " "$(md5sum /etc/ntp.conf) $(grep -c 'REPORT.*NTP' "$OUT") $(svc_calls)"
[[ $KIND == classic ]] || rm -f /etc/ntp.conf
apps_env linux time-iot; apps_conf 'REQUIRED_SERVICES=(ntpsec)'; start $P $STOCK
grep -v '^restrict' "$HW/stock" >$STOCK; app_cycle $STOCK
eq "no restrict lines: added" 1 "$(line "restrict default kod limited nomodify$NT nopeer noquery" $STOCK)"
apps_conf 'NTPSEC_FIX="no"'; printf 'restrict default\n' >$STOCK; a=$(md5sum $STOCK); app_run --apply; eq "NTPSEC_FIX=no only reports" "$a 1" "$(md5sum $STOCK) $(has 'NTPSEC_FIX=no')"
apps_env linux time-iot; app_run --audit; eq "not required: not reviewed" 1 "$(has 'NTP server (ntpd) is installed but not in REQUIRED_SERVICES')"
(( N )) && userdel ntpd   # OpenNTPD's package has an account of the same name, with a home
apps_end
