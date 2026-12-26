#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, what module 110 leaves of Tor on FreeBSD (/usr/local/etc/tor, account _tor, tor_* in rc.conf), with the real
# tor: rc.conf, a second instance, an included file, log, way out, folders; the port's sample gets two lines.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need tor tor; command -v ss >/dev/null || apps_need ss iproute2
id _tor >/dev/null 2>&1 || useradd -r _tor
E=/usr/local/etc/tor; C=$E/torrc; D=/var/db/tor; L=/var/log/tor
fresh() { apps_env freebsd bsd-dns; rm -rf $E $D $L /var/run/tor /srv/onion; mkdir -p $E/d $D $L /var/run/tor; chown _tor $D $L /var/run/tor; chmod 700 $D; chmod 750 $L; printf 'tor_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(tor)'; }
# as rc.d does it: su to tor_user, or --User with tor_setuid
real() { svc tor; svc_hook tor "u=\$(sed -n 's/^tor_user=\"\(.*\)\"/\1/p' /etc/rc.conf); u=\${u:-_tor}; o=''; grep -q '^tor_setuid=.YES' /etc/rc.conf && { o=\"--User \$u\"; u=root; }; fl=\$(sed -n 's/^tor_flags=\"\(.*\)\"/\1/p' /etc/rc.conf); runuser -u \$u -- tor -f $C --DataDirectory $D --DisableNetwork 1 \$o \$fl & sleep 2; pgrep -n -x tor >\$PIDFILE; kill -0 \$(cat \$PIDFILE)"; "$FAKE/svc-do" restart tor; }
act() { grep -vE '^[[:space:]]*#' "$1" | grep -cE -- "$2"; }
who() { ps -o user:20= -p "$(cat "$SD/pid/tor")"; }

fresh; printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/obfs; chmod 755 /usr/local/bin/obfs; mkdir -p /srv/onion; chown _tor /srv/onion; chmod 755 /srv/onion
cat >$C <<X
# relay of the office
SocksPort 9050
SocksPort 192.168.4.1:9050
SafeSocks 1
ORPort 9001
Nickname office
ExitPolicy accept *:80
Log debug file /var/log/tor/debug.log
HiddenServiceDir /srv/onion
HiddenServicePort 80 127.0.0.1:80
HashedControlPassword 16:872860B76453A77D60CA2BB8C1A7042072093276A3D701AD684053EC4C
%include $E/d/*.conf
X
printf 'ControlPort 9051\nHTTPTunnelPort 8118\nClientTransportPlugin obfs4 exec /usr/local/bin/obfs\nSafeLogging 0\n' >$E/d/a.conf
sed -i '/192.168.4.1/d' $C
printf 'tor_user="root"\ntor_group="wheel"\ntor_flags="--SafeLogging 0 --HTTPTunnelPort 0.0.0.0:8119"\n' >>/etc/rc.conf; chown -R root $D; chown root /srv/onion; chmod 700 /srv/onion; chmod 666 $C; chmod 777 $E; chmod 755 $D; chmod 777 $L
real; eq "the weak one runs as root" root "$(who)"
app_cycle $C $E/d/a.conf /etc/rc.conf
eq "rc.conf" 'tor_user="_tor" tor_group="_tor" tor_flags=""' "$(grep -E 'user|group|flags' /etc/rc.conf | paste -sd' ')"
eq "included file: tunnel, plugin and unsafe log off, control port with a password stays, no line added" "0 1 4" "$(act $E/d/a.conf 'HTTPTunnelPort|ClientTransportPlugin|SafeLogging') $(act $E/d/a.conf 'ControlPort 9051') $(wc -l <$E/d/a.conf)"
eq "log and way out" "0 1 1 1" "$(act $C 'debug') $(act $C '^Log notice file /var/log/tor/notices.log') $(act $C '^ExitRelay 0') $(act $C '^ExitPolicy accept')"
eq "modes" "644 755 700 750" "$(for x in $C $E $D $L; do /usr/bin/stat -c %a $x; done | paste -sd' ')"
eq "it runs as _tor and logs" "_tor 1" "$(who) $([[ -s $L/notices.log ]] && echo 1)"
eq "tor accepts it" 0 "$(tor --verify-config -f $C --User _tor --DataDirectory $D >/dev/null 2>&1; echo $?)"
eq "the folder of its onion service is its own" _tor "$(/usr/bin/stat -c %U /srv/onion)"
# Tor does not start with a folder of keys others can look into
chmod 755 /srv/onion; rm -f "$SD/active/tor"; kill "$(cat "$SD/real/tor")"; sleep 1; app_run --apply; eq "... private again, and Tor is up" "700 _tor" "$(/usr/bin/stat -c %a /srv/onion) $(who)"

# a port below 1024, an open SocksPort, the README's exit, a second instance
fresh; printf 'SocksPort 0.0.0.0:9050\nSafeSocks 1\nDNSPort 127.0.0.1:53\nORPort 9001\nExitPolicy accept *:*\nLog notice syslog\n' >$C; printf 'SocksPort 9060\nControlPort 0.0.0.0:9061\n' >$C@two; mkdir -p $D/instance@two; chown _tor $D/instance@two
printf 'tor_user="root"\ntor_instances="two"\n' >>/etc/rc.conf; apps_conf 'TOR_EXIT="yes"'; svc tor; app_cycle $C $C@two /etc/rc.conf
eq "root only opens the port" 'tor_user="_tor" tor_setuid="YES"' "$(grep -E 'user|setuid' /etc/rc.conf | paste -sd' ')"
eq "README: a way out" 0 "$(act $C '^ExitRelay')"
eq "open SocksPort named" 1 "$(has "the SocksPort of $C is open to the network")"
eq "the second instance" "0 1 1" "$(act $C@two ControlPort) $(act $C@two '^SafeSocks 1') $(act $C@two 'notices-two.log')"

# the port's sample: everything commented out
fresh; printf '## Configuration file for a typical Tor user\n#SocksPort 9050\n#Log notice file /var/log/tor/notices.log\n#ControlPort 9051\n#ExitPolicy reject *:*\n' >$C; cp $C "$HW/s"; real; app_cycle $C
eq "the sample gets two lines" "> SafeSocks 1 > Log notice file /var/log/tor/notices.log" "$(diff "$HW/s" $C | grep '^[<>]' | paste -sd' ')"; eq "it runs" _tor "$(who)"
fresh; printf 'SafeSocks 1\nORPort 9001\nReducedExitPolicy 1\nLog notice stdout' >$C; svc tor; app_cycle $C; eq "a short list of ports is a way out too; what goes to the screen is lost; no line end" "1 1 1" "$(act $C '^ExitRelay 0$') $(act $C '^Log notice file') $(act $C '^Log notice stdout$')"
apps_conf 'TOR_FIX="no"\'; printf 'Log debug syslog\n' >>$C; cp $C "$HW/s"; app_run --apply; eq "TOR_FIX=no only reports" "" "$(diff "$HW/s" $C)"
apps_env linux bsd-dns; app_run --audit; eq "Linux: Tor is 50-services.sh's" 0 "$(has 'Tor')"
apps_end
