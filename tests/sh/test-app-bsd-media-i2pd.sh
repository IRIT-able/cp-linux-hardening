#!/usr/bin/env bash
# lib/apps/bsd-media.sh, i2pd: weak settings and tunnels are repaired on the stand-in Linux and FreeBSD, the real router starts with
# them; the package's own files.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need i2pd i2pd procps iproute2   # the options in svc_hook keep it from asking the outside for first contacts
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
cp -rL /etc/i2pd "$HW/stock"; id _i2pd >/dev/null 2>&1 || useradd -r _i2pd; mkdir -p /usr/local/share/i2pd
iv() { awk -v s="$1" -v k="$2" '/^[ \t]*\[/ { c = $0; gsub(/[][ \t]/, "", c); next } !/^[ \t]*#/ && c == s { l = $0; sub(/[ \t]*=.*/, "", l); if (l == k) { sub(/^[^=]*=[ \t]*/, ""); v = $0 } } END { print v }' $C; }
for sys in linux freebsd; do
  if [[ $sys == linux ]]; then D=/etc/i2pd; A=i2pd; V=/var/lib/i2pd; else D=/usr/local/etc/i2pd; A=_i2pd; V=/var/db/i2pd; fi; C=$D/i2pd.conf
  begin() { if [[ $sys == linux ]]; then userdel _i2pd 2>/dev/null; else id _i2pd >/dev/null 2>&1 || useradd -r _i2pd; fi
    apps_env $sys bsd-media; [[ $sys == freebsd ]] && command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; rm -rf $D; cp -r "$HW/stock" $D; [[ $sys == freebsd ]] && rm -rf $D/tunnels.conf.d; mkdir -p $V /var/log/i2pd; chown $A $V /var/log/i2pd; apps_conf 'REQUIRED_SERVICES=(i2pd)'; : >/etc/rc.conf
    svc i2pd; svc_hook i2pd "for i in \$(seq 1 30); do pgrep -x i2pd >/dev/null || break; sleep 0.5; done; setpriv --reuid=$A --regid=\$(id -g $A) --clear-groups i2pd --reseed.threshold=0 --reseed.urls=https://127.0.0.1:9/ --conf=$C --tunconf=$D/tunnels.conf --datadir=$V & echo \$! >\$PIDFILE; for i in \$(seq 1 30); do ss -Hlnt | grep -q ':1*7070 ' && break; sleep 0.5; done; kill -0 \$!"; }
  weak() { cat >$C <<'X'
ipv4 = true
loglevel = none
[http]
enabled = true
address = 0.0.0.0
port = 17070
strictheaders = false
[httpproxy]
address = 0.0.0.0
port = 14444
[socksproxy]
address = 127.0.0.1
port = 14447
[sam]
enabled = true
address = 0.0.0.0
port = 17656
[i2pcontrol]
enabled = true
address = 0.0.0.0
port = 17650
password = itoopie
[reseed]
threshold = 1
X
    printf '[IRC]\ntype = client\naddress = 127.0.0.1\nport = 16668\ndestination = irc.example.i2p\nkeys = irc.dat\n[SHELL]\ntype = server\nhost = 127.0.0.1\nport = 22\nkeys = shell.dat\n[WIDE]\ntype = client\naddress = 0.0.0.0\nport = 16669\ndestination = x.example.i2p\n' >$D/tunnels.conf; chmod 666 $C $D/tunnels.conf; }
  begin; weak; [[ $sys == freebsd ]] && { printf 'i2pd_enable="YES"\ni2pd_user="root"\ni2pd_flags="--http.address=192.0.2.1 --sam.address=0.0.0.0"\n' >/etc/rc.conf; echo x >$V/router.info; }; "$FAKE/svc-do" restart i2pd
  app_cycle $C $D/tunnels.conf /etc/rc.conf
  eq "console and control ports local" "127.0.0.1 127.0.0.1 127.0.0.1 true" "$(iv http address) $(iv sam address) $(iv i2pcontrol address) $(iv http strictheaders)"
  eq "not the shipped password; saved, not shown" "1 1 0" "$(iv i2pcontrol password | grep -cE '^[A-Za-z0-9]{24}$') $(grep -c "$(iv i2pcontrol password)" "$HW/state/cp-state/generated-passwords.txt" | sed 's/[2-9]/1/') $(grep -c "$(iv i2pcontrol password)" "$OUT")"
  eq "a log, signed first contacts" "1 true" "$(grep -c '^loglevel = warn' $C) $(iv reseed verify)"
  eq "the open proxy stays and is reported, so are the tunnels" "0.0.0.0 1 1 1 0" "$(iv httpproxy address) $(has 'an open proxy') $(has '[SHELL] lets everybody in the I2P network reach port 22') $(has '[WIDE] answers other machines') $(has '[IRC]')"
  eq "the local proxy is not called open" 1 "$(has '[httpproxy] on 0.0.0.0')$(has '[socksproxy] on' | sed 's/0//')"
  eq "closed" "640 root:$A 644 root:root" "$(mode $C) $(mode $D/tunnels.conf)"
  [[ $sys == freebsd ]] && eq "own account, no open ports from the command line" 'i2pd_user="_i2pd" i2pd_flags="" _i2pd' "$(grep user /etc/rc.conf) $(grep flags /etc/rc.conf) $(/usr/bin/stat -c %U $V/router.info)"
  eq "the router runs, console on this machine" "$A 127.0.0.1:17070" "$(ps -o user= -p "$(cat "$SD/real/i2pd")") $(ss -Hlnt | awk '{ print $4 }' | grep ':17070$')"
  begin; weak; "$FAKE/svc-do" restart i2pd; apps_conf 'I2PD_PROXY_LOCAL="yes"' 'I2PD_TUNNELS_KEEP=(IRC)'; app_run --apply
  eq "the README's: no open proxy, only its tunnel" "127.0.0.1 [IRC]" "$(iv httpproxy address) $(grep '^\[' $D/tunnels.conf | paste -sd,)"
  eq "the port of the tunnel that went is closed, the other one is open" "0 1" "$(ss -Hlnt | grep -c ':16669 ') $(ss -Hlnt | grep -c ':16668 ')"
  begin; app_run --apply; eq "stock files: untouched" "" "$(diff -r "$HW/stock" $D | grep -v 'tunnels.conf.d')"
  begin; weak; sed -i 's/^\[http\]/&\nauth = true\nuser = alice\npass = Kiln-Sash-2027/' $C; "$FAKE/svc-do" restart i2pd; app_run --apply
  eq "a console with a login stays usable from other machines" "0.0.0.0 false" "$(iv http address) $(iv http strictheaders)"
done
apps_end
