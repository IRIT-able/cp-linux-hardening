#!/usr/bin/env bash
# lib/apps/bsd-media.sh, BitlBee: a weak bitlbee.conf on the stand-in FreeBSD is repaired and the real gateway starts with it.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need bitlbee bitlbee
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
D=/usr/local/etc/bitlbee; C=$D/bitlbee.conf; S=/var/db/bitlbee
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D $S; mkdir -p $D $S; chown bitlbee:bitlbee $S; apps_conf 'REQUIRED_SERVICES=(bitlbee)'; }
sed -e 's,/var/lib/bitlbee,/var/db/bitlbee,' /etc/bitlbee/bitlbee.conf | grep -v '^User = ' >"$HW/stock"
weak() { sed -e 's,^\[settings\],&\nUser = root\nAuthMode = Open\nAuthPassword = ItllBeBitlBee\nOperPassword = ChangeMe!\nProxy = socks5://192.0.2.77\nPingInterval = 0\nDaemonInterface = 127.0.0.1\nDaemonPort = 16667,' "$HW/stock" >$C; chmod 644 $C; echo '<user/>' >$S/bob.xml; chmod 644 $S/bob.xml; chown bitlbee $S/bob.xml; chmod 755 $S; }
v() { awk -v k="$1" '/^[ \t]*#/ { next } { l = $0; sub(/[ \t]*=.*/, "", l); if (l == k) { sub(/^[^=]*=[ \t]*/, ""); print } }' $C; }
bsd; weak; printf 'bitlbee_enable="YES"\nbitlbee_user="root"\n' >/etc/rc.conf; svc bitlbee
svc_hook bitlbee "bitlbee -D -n -v -u \$(sed -n 's/^bitlbee_user=\"\\(.*\\)\"/\\1/p' /etc/rc.conf) -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart bitlbee
app_cycle $C $S/bob.xml /etc/rc.conf
eq "own account" "bitlbee bitlbee_user=\"bitlbee\"" "$(v User) $(tail -1 /etc/rc.conf)"
eq "no plain operator password, no proxy, clients are pinged" "  180" "$(v OperPassword) $(v Proxy) $(v PingInterval)"
eq "AuthMode Open and the weak password stay, reported" "Open 1 1" "$(v AuthMode) $(has 'AuthMode = Open lets everybody') $(has 'AuthPassword is weak')"
eq "closed" "640 root:bitlbee 700 bitlbee:bitlbee 600 bitlbee:root" "$(mode $C) $(mode $S) $(mode $S/bob.xml)"
eq "it runs as its own account" bitlbee "$(ps -o user= -p "$(cat "$SD/real/bitlbee")")"
eq "no password in the output" 0 "$(grep -cE 'ItllBe|ChangeMe' "$OUT")"
bsd; weak; svc bitlbee; apps_conf 'BITLBEE_AUTHMODE="Registered"' 'BITLBEE_PROXY="yes"'; app_run --apply
eq "the README's AuthMode, its Proxy stays" "Registered socks5://192.0.2.77" "$(v AuthMode) $(v Proxy)"
bsd; cp "$HW/stock" $C; svc bitlbee; app_run --apply; eq "stock file: only its mode" " 640 root:bitlbee" "$(diff "$HW/stock" $C) $(mode $C)"
# the port makes no folder for the accounts: one made by hand, open to everybody
bsd; weak; svc bitlbee; echo '<user/>' >/var/db/bitlbee/carol.xml; chown -R root:root /var/db/bitlbee; chmod 777 /var/db/bitlbee; chmod 644 /var/db/bitlbee/carol.xml; app_cycle $C /var/db/bitlbee/carol.xml
eq "saved accounts: the gateway's and closed" "700 bitlbee:root 600 bitlbee:root" "$(mode /var/db/bitlbee) $(mode /var/db/bitlbee/carol.xml)"
apps_end
