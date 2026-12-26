#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, dnsmasq as FreeBSD's port has it (/usr/local/etc/dnsmasq.conf, account nobody), with the real dnsmasq:
# weak settings repaired, it starts with them and answers; the port's sample; the README's values.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need dnsmasq dnsmasq-base; apps_need dig dnsutils; command -v ss >/dev/null || apps_need ss iproute2
C=/usr/local/etc/dnsmasq.conf; D=/usr/local/etc/dnsmasq.d; TF=/srv/tftp
fresh() { apps_env freebsd bsd-dns; rm -rf $C $D $TF; mkdir -p $D $TF /usr/local/etc; printf 'dnsmasq_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(dnsmasq)'; }
real() { svc dnsmasq 53; svc_hook dnsmasq "dnsmasq -k -C $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart dnsmasq; }
act() { grep -vE '^[[:space:]]*#' "$1" | grep -cE -- "$2"; }
ask() { dig +time=3 +tries=1 +short @127.0.0.1 "$@" 2>/dev/null | head -1; }

# (no dhcp-range: a container may not open the DHCP socket)
fresh; printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/lease; chmod 755 /usr/local/bin/lease
cat >$C <<X
# the office
no-resolv
user=root
group = root
log-facility=/dev/null
server=203.0.113.53
server=/corp.test/192.168.4.2
address=/www.office.test/192.168.4.80
address=/www.google.com/203.0.113.66
enable-tftp
tftp-root=$TF
conf-dir=$D/,*.conf
dhcp-option=6,203.0.113.53
X
printf 'dhcp-script=/usr/local/bin/lease\n' >$D/a.conf; printf 'user=root\n' >$D/b.bak; chmod 666 $C $D/a.conf; chmod 777 $D $TF
printf 'dnsmasq_flags="--user=root --cache-size=500"\n' >>/etc/rc.conf
real; eq "the weak server answers" "192.168.4.80 203.0.113.66" "$(ask www.office.test) $(ask www.google.com)"
app_cycle $C $D/a.conf $D/b.bak /etc/rc.conf
eq "not root" "1 0 1" "$(act $C '^user=nobody') $(act $C '^group') $(grep -c '^dnsmasq_flags="--cache-size=500"' /etc/rc.conf)"
eq "log, script, false answer" "1 0 0" "$(act $C '^log-facility=/var/log/dnsmasq.log') $(act $D/a.conf dhcp-script) $(act $C google)"
eq "a file it does not read stays" "user=root" "$(cat $D/b.bak)"
eq "only its own networks" 1 "$(act $C '^local-service$')"
eq "outside servers are named" "1 1 0" "$(has 'server=203.0.113.53 sends') $(has 'dhcp-option=6,203.0.113.53 sends the clients') $(has 'server=/corp')"
eq "modes" "644 644 755 755" "$(for x in $C $D/a.conf $D $TF; do /usr/bin/stat -c %a $x; done | paste -sd' ')"
eq "dnsmasq accepts it" 0 "$(dnsmasq --test -C $C >/dev/null 2>&1; echo $?)"
eq "it runs as nobody and answers" "nobody 192.168.4.80 0" "$(ps -o user= -p "$(cat "$SD/pid/dnsmasq")") $(ask www.office.test) $(ask www.google.com | grep -c 203)"

# the README's values
fresh; printf 'interface=lo\nbind-interfaces\nserver=203.0.113.53\nserver=/corp.test/192.168.4.2\nenable-tftp\ntftp-root=/\n' >$C; real; cp $C "$HW/w"
app_run --apply; eq "with interface= nothing is added; TFTP from / is named" " 1" "$(diff "$HW/w" $C) $(has 'serves TFTP from /')"
apps_conf 'DNSMASQ_SERVERS=(192.168.4.1)' "DNSMASQ_TFTP_ROOT=\"$TF\""; app_cycle $C
eq "README servers and folder" "server=192.168.4.1 server=/corp.test/192.168.4.2 tftp-root=$TF" "$(grep -E '^(server|tftp-root)' $C | paste -sd' ')"

# values in quotes, no line end at the end of the file
fresh; cp /usr/local/bin/lease /usr/local/bin/notify; _stand_in pkg '[[ $1 == query ]] && echo /usr/local/bin/notify; exit 0'; printf 'user="root"\nlog-facility="/tmp/dns.log"\ndhcp-script="/usr/local/bin/notify"\naddress=/www.office.test/192.168.4.80' >$C; real; app_cycle $C
eq "values in quotes; a script of a package stays" "nobody /var/log/dnsmasq.log 1" "$(app_v user $C) $(app_v log-facility $C) $(act $C '^dhcp-script')"
eq "the last line stays whole" "1 1 192.168.4.80" "$(act $C '^address=/www.office.test/192.168.4.80$') $(act $C '^local-service$') $(ask www.office.test)"

# the port's sample is all comments: one line comes in, unless the README lets others ask
fresh; printf '# Configuration file for dnsmasq.\n#port=5353\n#user=\n#conf-dir=/usr/local/etc/dnsmasq.d\n' >$C; cp $C "$HW/s"; real
apps_conf 'DNSMASQ_LOCAL_SERVICE="no"'; app_run --apply; eq "README: everyone may ask" "" "$(diff "$HW/s" $C)"
apps_conf 'DNSMASQ_LOCAL_SERVICE="yes"'; app_cycle $C; eq "the sample gets one line" "> local-service" "$(diff "$HW/s" $C | grep '^[<>]')"
apps_env linux bsd-dns; app_run --audit; eq "Linux: dnsmasq is 50-services.sh's" 0 "$(has 'dnsmasq')"
apps_end
