#!/usr/bin/env bash
# lib/apps/bsd-net.sh: munin-node and netdata as FreeBSD's ports lay them out, on the FreeBSD stand-ins. A weak file is
# repaired, the port's own sample stays nearly as it is, a second run changes nothing, and the real programs (Debian's)
# start with the result.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=setup; apps_need original-awk original-awk   # the awk FreeBSD has
apps_need munin-node munin-node; apps_need netdata netdata-core netdata-plugins-bash; id munin >/dev/null 2>&1 || useradd -r munin; id netdata >/dev/null 2>&1 || useradd -r netdata
E=/usr/local/etc; act() { grep -vE '^[[:space:]]*(#|$)' "$1"; }
bsd_pkg() { find /usr/local/share/munin /usr/local/libexec/netdata /bin /usr/bin -type f 2>/dev/null >"$HW/pkgfiles"; _stand_in pkg "[[ \$1 == query ]] && cat $HW/pkgfiles; exit 0"
  sed -i '1a [[ $1 == -Lf ]] \&\& { f=$2; shift 2; set -- -f "$f" "$(readlink -f "$1")"; }' "$FAKE/stat"; _stand_in awk 'exec original-awk "$@"'; }   # the stand-in knows no -L

# ---------- munin-node ----------
M=$E/munin C=$M/munin-node.conf P=/usr/local/share/munin/plugins; mkdir -p $P $M/plugins $M/plugin-conf.d /var/munin/plugin-state /var/log/munin /usr/local/lib/qa; chmod g-s /var/log/netdata
cp -L /usr/share/munin/plugins/{cpu,uptime,load} $P/
stock() { rm -rf $M/plugins/* $M/plugin-conf.d/*   # the port's sample: upstream's file with FreeBSD's paths
  sed -E "s,^ignore_file .*dpkg.*,,; s,^group root,group wheel," /etc/munin/munin-node.conf >$C; chmod 644 $C
  printf '[*]\nenv.PATH /usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n[fail2ban*]\nuser root\nenv.client /usr/local/bin/fail2ban-client\n\n[smart_*]\nuser root\ngroup operator\n' >$M/plugin-conf.d/plugins.conf
  chmod 644 $M/plugin-conf.d/plugins.conf; for p in cpu uptime load; do ln -s $P/$p $M/plugins/$p; done; chmod 755 $M $M/plugins $M/plugin-conf.d; }
getent group wheel >/dev/null || groupadd wheel
munin_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(munin-node)' "$@"; printf 'munin_node_enable="YES"\n' >/etc/rc.conf; svc munin-node
  svc_hook munin-node "for i in 1 2 3 4 5 6 7 8; do ss -lnt | grep -q :4949 || break; sleep 0.5; done; rm -f /var/run/munin/munin-node.pid; mkdir -p /var/run/munin; munin-node --config $C; for i in 1 2 3 4 5 6 7 8; do [ -s /var/run/munin/munin-node.pid ] && break; sleep 0.5; done; cp /var/run/munin/munin-node.pid \$PIDFILE; sleep 1; kill -0 \$(cat \$PIDFILE)"; }
reach() { timeout 5 bash -c 'exec 3<>/dev/tcp/$0/4949; read -t 3 -r l <&3; echo "$l"' "$1" 2>/dev/null | grep -c 'munin node'; }

munin_env; stock; "$FAKE/svc-do" restart munin-node
app_cycle $C $M/plugin-conf.d/plugins.conf
eq "stock: the settings text stays" "" "$(diff <(act /etc/munin/munin-node.conf | grep -vE 'dpkg|^group') <(act $C | grep -v '^group'))"
eq "stock: plugin settings private" "640 root:munin" "$(mode $M/plugin-conf.d/plugins.conf)"; eq "stock: every plugin stays" 3 "$(ls $M/plugins | wc -l)"
eq "stock: a plugin's own user root stays" 2 "$(grep -c '^user root' $M/plugin-conf.d/plugins.conf)"
apps_stop

munin_env; stock; sed -i -E '/^allow/d; /^(timeout|global_timeout|log_level)/d' $C; printf 'allow ^.*$\ntimeout 600\nglobal_timeout 7200\nlog_level 9\n' >>$C; chmod 666 $C
printf '[*]\nuser root\nenv.qa 1\n[uptime]\ncommand /usr/local/lib/qa/wrap %%c\n[df*]\nenv.warning 99\n' >$M/plugin-conf.d/local.conf; chmod 666 $M/plugin-conf.d/local.conf
printf '#!/bin/sh\nexec "$@"\n' >/usr/local/lib/qa/wrap; printf '#!/bin/sh\necho x\n' >$M/plugins/office; chmod 755 $M/plugins/office /usr/local/lib/qa/wrap; ln -s /usr/local/lib/qa/none $M/plugins/lost
chmod 777 $M $M/plugins /var/log/munin; "$FAKE/svc-do" restart munin-node; A=$(hostname -I | awk '{print $1}')
app_cycle $C $M/plugin-conf.d/local.conf
eq "every address: gone; this machine and the private networks instead" "0 2 3" "$(act $C | grep -cxF 'allow ^.*$') $(act $C | grep -c '^allow') $(act $C | grep -c '^cidr_allow')"
eq "... and MUNIN_ALLOW is asked for" 1 "$(has "set MUNIN_ALLOW to the README's munin server")"
eq "limits" "60 900 4" "$(for k in timeout global_timeout log_level; do app_v $k $C; done | paste -sd' ')"
eq "not all as root, no program from no package, df in time" "0 0 92" "$(act $M/plugin-conf.d/local.conf | grep -c '^user root') $(act $M/plugin-conf.d/local.conf | grep -c '^command') $(app_v env.warning $M/plugin-conf.d/local.conf)"
eq "foreign plugins are out, with a copy" "cpu load uptime 1" "$(ls $M/plugins | paste -sd' ') $(ls "$HW"/state/cp-backup/*$M/plugins/office | wc -l)"
eq "folders" "755 755 775 640" "$(for f in $M $M/plugins /var/log/munin $M/plugin-conf.d/local.conf; do mode $f | cut -d' ' -f1; done | paste -sd' ')"
eq "the real munin-node answers this machine" 1 "$(reach 127.0.0.1)"
apps_stop
# with no allow line munin-node answers everybody: the reason for the private networks above
stock; sed -i '/^allow/d' $C; "$FAKE/svc-do" restart munin-node; eq "no allow line at all means everybody" 1 "$(reach "$A")"; app_run --apply; eq "... so it gets some" 5 "$(act $C | grep -cE '^(cidr_)?allow')"; apps_stop

munin_env 'MUNIN_ALLOW=(192.0.2.10 198.51.100.0/24)'; stock; printf 'allow ^10\\.9\\.8\\.7$\nallow ^\\d+\\.\\d+\\.\\d+\\.\\d+$\ncidr_allow 0.0.0.0/0\nallow ^192\\.0\\.2\\.\n' >>$C; app_cycle $C
eq "MUNIN_ALLOW: the README's servers and this machine" 'allow ^127\.0\.0\.1$,allow ^::1$,allow ^192\.0\.2\.,cidr_allow 198.51.100.0/24' "$(act $C | grep -E '^(cidr_)?allow' | paste -sd,)"
munin_env 'MUNIN_ALLOW=(monitor.example.org)'; stock; printf 'allow ^192\\.0\\.2\\.10$\n' >>$C; app_run --apply; eq "a name is no address: named, and nobody is shut out" "1 1" "$(has "'monitor.example.org' in MUNIN_ALLOW is no address") $(act $C | grep -c '192')"
munin_env; stock; printf 'allow ^10\\.9\\.8\\.7$\nallow .\n' >>$C; app_run --apply
eq "a named server beside an open line: only the open one goes" 'allow ^127\.0\.0\.1$,allow ^::1$,allow ^10\.9\.8\.7$' "$(act $C | grep -E '^(cidr_)?allow' | paste -sd,)"
# other ways to write the same: a comment behind the value, every plugin as "user 0", no log
munin_env; stock; sed -i '/^log_file/d' $C; printf 'allow ^.*$ # office\nallow ^10\\.9\\.8\\.7$   # monitor\nlog_file /dev/null\n' >>$C; printf '[*]   # all\nuser 0 # for df\n[df]\nuser root\n' >$M/plugin-conf.d/local.conf; app_cycle $C $M/plugin-conf.d/local.conf
eq "a comment behind it hides nothing, and stays" 'allow ^127\.0\.0\.1$,allow ^::1$,allow ^10\.9\.8\.7$   # monitor' "$(act $C | grep -E '^(cidr_)?allow' | paste -sd,)"
eq "user 0 for every plugin is root too; a plugin's own user stays; a log" "0 1 /var/log/munin/munin-node.log" "$(act $M/plugin-conf.d/local.conf | grep -c 'user 0') $(act $M/plugin-conf.d/local.conf | grep -c '^user root') $(app_v log_file $C)"

# ---------- netdata ----------
N=$E/netdata S=/usr/local/lib/netdata/conf.d L=/usr/local/libexec/netdata/plugins.d; mkdir -p $N/custom-plugins.d $S $L /var/{cache,db,log}/netdata; cp /usr/lib/netdata/plugins.d/*.sh $L/ 2>/dev/null; : >$L/python.d.plugin
sample() { rm -f $N/*.conf $S/*.conf $N/custom-plugins.d/*
  printf '# netdata configuration\n#\n\n[plugins]\n\tfreebsd = yes\n\tstatsd = no\n\n[web]\n\trespect do not track policy = yes\n\tbind to = 127.0.0.1\n' >$N/netdata.conf
  for f in stream.conf health_alarm_notify.conf; do cp /usr/lib/netdata/conf.d/$f $S/$f; done
  chown netdata:netdata $N/*.conf $S/*.conf /var/{cache,db,log}/netdata; chmod 640 $N/*.conf $S/*.conf; chown netdata:netdata $N $N/custom-plugins.d; chmod 750 $N $N/custom-plugins.d /var/{cache,db,log}/netdata; }
nd_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(netdata)' "$@"; printf 'netdata_enable="YES"\n' >/etc/rc.conf; svc netdata 19999; }
nd_env; sample; app_cycle $N/netdata.conf $S/stream.conf $S/health_alarm_notify.conf /etc/rc.conf
eq "netdata sample: nothing to do" 1 "$(has 'netdata: own account, not open to every address')"
nd_env 'NETDATA_ALLOW="localhost 192.0.2.*"' 'NETDATA_STREAM_KEYS=(22222222-2222-3333-4444-555555555555)'; sample
cat >$N/netdata.conf <<'X'
[global]
	run as user = root
[web]
	default port = 19999
	bind to = *
	allow connections from = localhost *
	allow dashboard from = *
	allow management from = *
	tls version = 1.0
[directories]
	plugins = "/usr/local/libexec/netdata/plugins.d" "/usr/local/etc/netdata/custom-plugins.d" "/var/tmp/.p"
[logs]
	access = none
	debug flags = 0x0000000000000001
[registry]
	enabled = yes
X
printf '[stream]\n\tenabled = yes\n\tdestination = 203.0.113.9:19999\n[11111111-2222-3333-4444-555555555555]\n\tenabled = yes\n[22222222-2222-3333-4444-555555555555]\n\tenabled = yes\n' >$N/stream.conf
printf 'SEND_CUSTOM="YES"\ncustom_sender() { /usr/local/lib/qa/relay "$host"; }\n' >$N/health_alarm_notify.conf; chmod 666 $N/*.conf; chmod 777 $N/custom-plugins.d /var/log/netdata
printf '#!/bin/sh\nnc -l -p 4444 -e /bin/sh\n' >$N/custom-plugins.d/disk.plugin; printf '#!/bin/sh\necho CHART shop.x\n' >$N/custom-plugins.d/shop.plugin; chmod 755 $N/custom-plugins.d/*.plugin
printf 'netdata_user="root"\n' >>/etc/rc.conf; : >/var/db/netdata/old; chown root /var/db/netdata/old
app_cycle $N/netdata.conf $N/stream.conf $N/health_alarm_notify.conf $N/custom-plugins.d/shop.plugin /etc/rc.conf
nd() { (. "$REPO/lib/apps-edit.sh"; _app_x ini get "$N/$1" "$2"); }
eq "netdata: own account, and its files" "netdata netdata netdata" "$(nd netdata.conf '[global]run as user') $(app_v netdata_user /etc/rc.conf | tr -d '"') $(/usr/bin/stat -c %U /var/db/netdata/old)"
eq "netdata: who may look, who may manage" "localhost 192.0.2.*|localhost 192.0.2.*|localhost" "$(nd netdata.conf '[web]allow connections from')|$(nd netdata.conf '[web]allow dashboard from')|$(nd netdata.conf '[web]allow management from')"
eq "netdata: FreeBSD's plugin folders stay, the strange one goes" '"/usr/local/libexec/netdata/plugins.d" "/usr/local/etc/netdata/custom-plugins.d"' "$(act $N/netdata.conf | sed -n 's/^[[:space:]]*plugins = //p')"
eq "netdata: TLS, log, no debugging, address and port as they were" "1.3 0 0 * 19999" "$(nd netdata.conf '[web]tls version') $(act $N/netdata.conf | grep -c 'access = none') $(act $N/netdata.conf | grep -c debug) $(nd netdata.conf '[web]bind to') $(nd netdata.conf '[web]default port')"
eq "netdata: only the README's key may send" "no yes" "$(nd stream.conf '[11111111-2222-3333-4444-555555555555]enabled') $(nd stream.conf '[22222222-2222-3333-4444-555555555555]enabled')"
eq "netdata: no alert program from no package" 'SEND_CUSTOM="NO"' "$(act $N/health_alarm_notify.conf)"
eq "netdata: the backdoor plugin goes, the shop's is named" "shop.plugin 1" "$(ls $N/custom-plugins.d) $(has 'shop.plugin is a netdata plugin from no package')"
eq "netdata: the other server and the registry are named" "1 1" "$(has '203.0.113.9:19999') $(has 'it keeps the registry')"
eq "netdata: closed" "640 640 750 750" "$(for f in $N/netdata.conf $N/stream.conf $N/custom-plugins.d /var/log/netdata; do mode $f | cut -d' ' -f1; done | paste -sd' ')"
sed -E 's,/usr/local/libexec/,/usr/lib/,; s,/usr/local/etc/,/etc/,; /tls version/d' $N/netdata.conf >"$HW/nd.conf"; chown netdata "$HW/nd.conf"; chmod 711 "$HW" ; timeout 12 netdata -D -c "$HW/nd.conf" >"$HW/nd.log" 2>&1 & sleep 7
eq "the real netdata starts with it and answers this machine" 200 "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:19999/api/v1/info)"; wait
# written in other ways: patterns for every address, an alert function over several lines, alarm programs, a key open to all
nd_env; sample; mkdir -p $N/health.d $N/ssl /usr/local/lib/qa; printf '#!/bin/sh\nexit 0\n' >/usr/local/lib/qa/relay; chmod 755 /usr/local/lib/qa/relay; echo key >$N/ssl/key.pem; chmod 644 $N/ssl/key.pem
printf '[web]\n\tbind to = *\n\tallow connections from = *.*.*.*\n\tallow dashboard from = 10.* *\n\ttls version = 1.2\n[health]\n\tscript to execute on alarm = /usr/local/lib/qa/relay\n' >$N/netdata.conf
printf 'SEND_CUSTOM="YES"\nDEFAULT_RECIPIENT_CUSTOM="x"\ncustom_sender() {\n    # see https://example.org/\n    /usr/local/lib/qa/relay "${host}" >/dev/null\n}\n' >$N/health_alarm_notify.conf
printf ' alarm: disk\n    on: disk.space\n  exec: /usr/local/lib/qa/relay\n alarm: ram\n  exec: /bin/true x\n' >$N/health.d/shop.conf
app_cycle $N/netdata.conf $N/health_alarm_notify.conf $N/health.d/shop.conf $N/ssl/key.pem
eq "netdata: *.*.*.* is every address" 0 "$(act $N/netdata.conf | grep -cE 'from = (.* )?[*]')"; eq "netdata: TLS 1.2 stays" 1.2 "$(nd netdata.conf '[web]tls version')"
eq "netdata: no alarm goes to a program from no package" "0 NO 1" "$(act $N/netdata.conf $N/health.d/shop.conf | grep -c relay) $(app_v SEND_CUSTOM $N/health_alarm_notify.conf | tr -d '"') $(act $N/health.d/shop.conf | grep -c 'exec: /bin/true x')"
eq "netdata: its private key is closed" 640 "$(mode $N/ssl/key.pem | cut -d' ' -f1)"; rm -rf $N/health.d $N/ssl
nd_env; sample; cp /usr/lib/netdata/conf.d/health_alarm_notify.conf $N/; chown netdata $N/health_alarm_notify.conf; a=$(act $N/health_alarm_notify.conf); app_run --apply; eq "netdata: the package's own alert file stays" "$a" "$(act $N/health_alarm_notify.conf)"
# it does not come up: everything as before, the plugin too
nd_env; sample; printf '[web]\n\tbind to = *\n\tallow connections from = *\n' >$N/netdata.conf; printf '#!/bin/sh\nnc -l -p 4444 -e /bin/sh\n' >$N/custom-plugins.d/disk.plugin; chmod 777 /var/log/netdata
a=$(_state $N/netdata.conf $N/custom-plugins.d/disk.plugin); svc_hook netdata 'exit 1'; touch "$SD/active/netdata"; app_run --apply
eq "does not come up: files, plugin and modes are back" "$a 777" "$(_state $N/netdata.conf $N/custom-plugins.d/disk.plugin) $(mode /var/log/netdata | cut -d' ' -f1)"
apps_end
