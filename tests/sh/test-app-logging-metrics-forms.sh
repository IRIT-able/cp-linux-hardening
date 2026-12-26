#!/usr/bin/env bash
# lib/apps/logging-metrics.sh: weak settings written in other ways the programs accept too (folders below folders, lines
# that go on, other words for "yes", options in other places), files that were broken before the run, and folders of their
# own. The real syslog-ng, collectd, carbon and Telegraf where this system has the package; Kibana and Loki as files.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
A=logging-metrics; export DEBIAN_FRONTEND=noninteractive; PATH=$PATH:/usr/sbin:/sbin
apt-get update -qq >/dev/null 2>&1 </dev/null
for p in procps iproute2 python3 curl openssl syslog-ng-core collectd-core graphite-carbon telegraf; do apt-get install -y -qq --no-install-recommends $p >"$HW/apt" 2>&1 </dev/null || echo "SKIP the real $p: not installed ($(tail -1 "$HW/apt" | cut -c1-80))"; done; hash -r
# Debian has no Telegraf, and FreeBSD ships a much newer one than Ubuntu: the maker's package stands for both.
if ! command -v telegraf >/dev/null; then { apt-get install -y -qq --no-install-recommends ca-certificates && curl -sSf -m 120 -o "$HW/t.deb" https://dl.influxdata.com/telegraf/releases/telegraf_1.40.1-1_amd64.deb && dpkg -i "$HW/t.deb"; } >"$HW/apt" 2>&1 </dev/null; rm -f "$HW/t.deb"; hash -r; command -v telegraf >/dev/null || echo "SKIP the maker's telegraf: $(tail -1 "$HW/apt" | cut -c1-120)"; fi
real() { command -v "$1" >/dev/null; }
off() { grep -c "^[[:space:]]*# disabled by cp scripts: .*$1" "$2"; }
gone() { echo "for i in {1..60}; do kill -0 \$(cat $SD/pid/$1) 2>/dev/null || break; sleep 0.25; done"; }
runs_as() { ps -o user= -p "$(cat "$SD/pid/$1" 2>/dev/null)" 2>/dev/null | tr -d ' '; }
calls() { svc_calls | grep -cE "^(re)?start $1"; }
printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/bin/feed.sh; chmod 755 /usr/local/bin/feed.sh
printf '#!/bin/sh\necho m v=1\n' >/usr/local/bin/m.sh; chmod 755 /usr/local/bin/m.sh

if real syslog-ng; then
  V="@version: $(syslog-ng --version | sed -nE 's/^Config version: //p' | head -1)"
  C=/etc/syslog-ng/syslog-ng.conf; D=/etc/syslog-ng/site; mkdir -p $D
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(syslog-ng)'
  cat >$C <<E
$V
options { create-dirs(yes); perm(438); };
source 's src' { internal(); unix-dgram("$HW/log"); };
destination "d_auth" { file("$HW/auth.log"); };
filter f_auth { facility(auth, authpriv); };
log { source("s src"); destination("d_auth"); };
@include '$D/one.conf'
E
  printf '@include "%s/two.inc"\n' $D >$D/one.conf
  printf 'destination d_out { program("/usr/local/bin/feed.sh"); };\nlog { source("s src"); destination(d_out); };\n' >$D/two.inc
  svc syslog-ng; svc_hook syslog-ng "$(gone syslog-ng); syslog-ng -F --no-caps -f $C -R $HW/p -c $HW/ctl -p $HW/pid & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart syslog-ng
  eq "syslog-ng reads such a file, its 438 is a mode for everybody" "0 666" "$("$FAKE/svc-do" status syslog-ng; echo $?) $(mode $HW/auth.log | cut -d' ' -f1)"
  app_cycle $C $D/one.conf $D/two.inc
  eq "a file included by an included file, a mode as a decimal number" "1 1" "$(off feed.sh $D/two.inc) $(grep -c 'perm(0640)' $C)"
  eq "a log path with quoted names is a log path" "1 0" "$(grep -c '^log ' $C) $(has 'no log path writes to it')"

  # an account of its own must still read its key and its passwords
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(syslog-ng)'; useradd -r sng 2>/dev/null; rm -rf $D
  printf 'SYSLOGNG_OPTS="--user=sng"\n' >/etc/default/syslog-ng; openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/syslog-ng/k.pem -out /etc/syslog-ng/c.pem -days 9 -subj /CN=log >/dev/null 2>&1; chmod 644 /etc/syslog-ng/k.pem
  printf '%s\nsource s { system(); network(port(6514) transport("tls") tls(key-file("/etc/syslog-ng/k.pem") cert-file("/etc/syslog-ng/c.pem") peer-verify(optional-untrusted))); };\ndestination d_auth { file("/var/log/auth.log"); };\nlog { source(s); destination(d_auth); };\n' "@include \"scl.conf\"" | sed "1i $V" >$C
  svc syslog-ng; app_run --apply; eq "the key stays readable for the account syslog-ng runs as" "640 root:sng" "$(mode /etc/syslog-ng/k.pem)"
  rm -f /etc/default/syslog-ng

  # what other machines send has files of its own: this machine's messages do not go there
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(syslog-ng)'
  printf '%s\nsource s { system(); };\nfilter f_auth { facility(auth); };\ndestination d_auth { file("/var/log/auth.log"); };\ndestination d_far { file("/var/log/far/$HOST/auth.log"); };\nlog { source(s); destination(d_auth); };\n' "@include \"scl.conf\"" | sed "1i $V" >$C; b=$(md5sum <$C)
  svc syslog-ng; app_run --apply; eq "a file for the messages of others" "$b" "$(md5sum <$C)"

  # broken before the run
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(syslog-ng)'; printf '%s\noptions { perm(0666); };\nsource s { internal( };\n' "$V" >$C; b=$(md5sum <$C)
  svc syslog-ng; APPS_ERR_OK='syntax error' app_run --apply; eq "a file that is broken already: untouched, no restart, said" "$b 0 1" "$(md5sum <$C) $(calls syslog-ng) $(has 'already fails with the settings as they are')"
fi

if real collectd; then
  C=/etc/collectd/collectd.conf; mkdir -p /etc/collectd; [[ -f $C ]] || printf 'FQDNLookup false\n' >$C; D=/etc/collectd/extra; O=/etc/collectd/other; mkdir -p $D/below $O /opt/mods /tmp/mods; cp $C $HW/collectd.conf
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(collectd)'
  printf 'import collectd\n' >/tmp/mods/probe.py; cp /tmp/mods/probe.py /opt/mods/good.py; cp /tmp/mods/probe.py /tmp/mods/good.py
  printf 'FQDNLookup false\nLoadPlugin exec\nInclude "%s"\n<Include "%s">\n  Filter "*.on"\n</Include>\n' $D $O >$C
  printf '<Plugin exec>\n  Exec "nobody" "/usr/local/bin/feed.sh"\n</Plugin>\n' | tee $D/below/noname >$O/x.off
  printf '<Plugin "exec">\n  Exec "nobody" \\\n    "/usr/local/bin/feed.sh" \\\n    "-a"\n  NotificationExec "nobody" "/usr/bin/logger"\n</Plugin>\n' >$O/x.on
  printf '<LoadPlugin python>\n</LoadPlugin>\n<Plugin python>\n  ModulePath "/opt/mods"\n  ModulePath "/tmp/mods"\n  Import "probe"\n  Import "good"\n</Plugin>\n' >$D/py
  svc collectd; app_cycle $C $D/below/noname $D/py $O/x.on $O/x.off
  eq "a file without .conf two folders down" 1 "$(off feed.sh $D/below/noname)"
  eq "a statement over three lines goes as a whole, its neighbour stays" "3 1" "$(grep -c '^# disabled' $O/x.on) $(grep -c '^  NotificationExec' $O/x.on)"
  eq "a file the Filter leaves out" 0 "$(off feed.sh $O/x.off)"
  eq "the module of the temp folder goes, the one of the first folder stays" "1 1 1" "$(off 'Import "probe"' $D/py) $(grep -c '^  Import "good"' $D/py) $(has 'loads /opt/mods/good.py')"
  eq "collectd accepts the result" 0 "$(collectd -T -C $C 2>&1 | grep -ciE 'parse error|syntax error')"
  cp $HW/collectd.conf $C; rm -rf $D $O

  # another file on the command line is the one that counts
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(collectd)'; U=/etc/systemd/system/collectd.service.d; mkdir -p $U
  printf '[Service]\nExecStart=\nExecStart=/usr/sbin/collectd -C /etc/collectd/mine.conf\n' >$U/o.conf
  printf 'FQDNLookup false\nLoadPlugin unixsock\n<Plugin unixsock>\n  SocketPerms "0777"\n</Plugin>\n' >/etc/collectd/mine.conf
  useradd -r coll 2>/dev/null; printf '[Service]\nUser=coll\n' >$U/u.conf; printf 'LoadPlugin network\n<Plugin network>\n  <Listen "127.0.0.1">\n    SecurityLevel Sign\n    AuthFile "/etc/collectd/auth"\n  </Listen>\n</Plugin>\n' >>/etc/collectd/mine.conf; printf 'bob: x\n' >/etc/collectd/auth; chmod 644 /etc/collectd/auth
  svc collectd; app_run --apply; eq "the file named with -C" 1 "$(grep -c 'SocketPerms "0660"' /etc/collectd/mine.conf)"; rm -r $U
  eq "its passwords stay readable for the account it runs as" "640 root:coll" "$(mode /etc/collectd/auth)"
fi

if real carbon-cache; then
  C=/etc/carbon/carbon.conf; cp $C $HW/carbon.conf; W=/srv/metrics
  hook() { svc_hook carbon-cache "$(gone carbon-cache); rm -f $HW/c.pid; carbon-cache --config=$C --pidfile=$HW/c.pid --logdir=/var/log/carbon/ --nodaemon start & echo \$! >\$PIDFILE; sleep 3; kill -0 \$!"; }
  # In a container ss cannot name the process once it is not root any more, so the port check reads the ports by number.
  see() {
    cat >"$FAKE/ss" <<E
#!/bin/bash
/usr/bin/ss -H -lnt | awk -v p="\$(cat $SD/pid/carbon-cache)" '\$4 ~ /:(2003|2004|7002|7222)\$/ { print "tcp", \$1, \$2, \$3, \$4, \$5, "users:((\"x\",pid=" p ",fd=3))" }'
E
    chmod 755 "$FAKE/ss"; }
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(carbon-cache)'; mkdir -p $W/old; touch $W/old/a.wsp
  sed -E -e 's/^USE_INSECURE_UNPICKLER.*/use_insecure_unpickler : 1/' -e '/^MAX_CREATES/d' -e 's/^USER *=.*/USER: root/' -e "s,^LOCAL_DATA_DIR.*,LOCAL_DATA_DIR: $W/," "$HW/carbon.conf" >$C
  svc carbon-cache; hook; see; "$FAKE/svc-do" restart carbon-cache; for i in {1..20}; do ss -ltn | grep -q :2003 && break; sleep 0.5; done
  eq "carbon runs as root with such a file" "root" "$(runs_as carbon-cache)"
  sed -i 's/^USE_FLOW_CONTROL.*/&\nenable_manhole: yes/;' $C; sed -i '/^\[relay\]/,$ { /^enable_manhole/d }' $C
  app_cycle $C
  eq "KEY: value, small letters, yes and 1" "1 1 1" "$(grep -ciE '^enable_manhole = (no|false)' $C) $(grep -ciE '^use_insecure_unpickler = (0|false)' $C) $(grep -c '^USER = _graphite' $C)"
  eq "without the line every name gets a file" 1 "$(sed '/^\[relay\]/,$d' $C | grep -c '^MAX_CREATES_PER_MINUTE *= *50')"
  eq "carbon left root, and the folder of the settings went with it" "_graphite _graphite" "$(runs_as carbon-cache) $(/usr/bin/stat -c %U $W/old/a.wsp)"
  eq "carbon still answers" 1 "$(ss -ltn | grep -c ':2003 ')"
  apps_stop; sleep 1

  # A folder it shares with the system is not given away, and carbon is not cut off from its data.
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(carbon-cache)'; mkdir -p /var/metrics; touch /var/metrics/a.wsp
  sed -E -e 's/^USER *=.*/USER = root/' -e 's,^LOCAL_DATA_DIR.*,LOCAL_DATA_DIR = /var/metrics,' -e 's/^MAX_CREATES.*/MAX_CREATES_PER_MINUTE = 0/' "$HW/carbon.conf" >$C
  svc carbon-cache; app_run --apply; eq "a shared folder: account kept and said" "1 root 1" "$(grep -c '^USER = root' $C) $(/usr/bin/stat -c %U /var/metrics/a.wsp) $(has 'stores in /var/metrics')"
  eq "0 new files a minute is no missing limit" "1 1" "$(grep -c '^MAX_CREATES_PER_MINUTE = 0' $C) $(has 'measurements with a new name are thrown away')"

  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(carbon-cache)'; { sed 's/^USE_INSECURE_UNPICKLER.*/USE_INSECURE_UNPICKLER = True/' "$HW/carbon.conf"; printf '[cache]\nUSER = x\n'; } >$C; b=$(md5sum <$C)
  svc carbon-cache; app_run --apply; eq "a carbon.conf that is broken already: untouched, the running program is not restarted into it" "$b 0" "$(md5sum <$C) $(calls carbon-cache)"
  cp $HW/carbon.conf $C

  # An address of the network for the senders: Graphite's web part asks at 127.0.0.1, and a relay here sends there
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(carbon-cache)' 'GRAPHITE_CARBON_LISTEN="192.0.2.5"'; svc carbon-cache; app_run --apply
  eq "the senders' ports move, the query port does not" "192.0.2.5 0.0.0.0" "$(sed -nE 's/^LINE_RECEIVER_INTERFACE *= *//p' $C | head -1) $(sed -nE 's/^CACHE_QUERY_INTERFACE *= *//p' $C | head -1)"; cp $HW/carbon.conf $C
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(carbon-cache)' 'GRAPHITE_CARBON_LISTEN="192.0.2.5"'; svc carbon-cache; svc carbon-relay@a; app_run --apply
  eq "behind a relay the relay's ports move" "0.0.0.0 192.0.2.5" "$(sed -nE 's/^LINE_RECEIVER_INTERFACE *= *//p' $C | sed -n 1p) $(sed -nE 's/^LINE_RECEIVER_INTERFACE *= *//p' $C | sed -n 2p)"; cp $HW/carbon.conf $C
fi

if real telegraf; then
  C=/etc/telegraf/telegraf.conf; D=/etc/telegraf/telegraf.d; S2=/etc/telegraf/second.conf; mkdir -p $D/below; cp $C $HW/telegraf.conf
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(telegraf)'
  printf '[agent]\n[outputs]\n[[outputs.file]]\n  files = ["/dev/null"]\n[[inputs.cpu]]\n' >$C
  printf '[inputs]\n  [[inputs.exec]]\n    commands = ["/usr/local/bin/m.sh"]\n    data_format = "influx"\n  [[inputs.mem]]\n' | tee $D/below/a.conf >$S2
  printf "TELEGRAF_OPTS='--config %s'\nTOKEN='abc'\n" $S2 >/etc/default/telegraf
  svc telegraf; app_cycle $C $D/below/a.conf $S2 /etc/default/telegraf
  eq "a folder below the folder, a second --config, plugins under [inputs]" "1 1 1 1" "$(off m.sh $D/below/a.conf) $(off m.sh $S2) $(grep -c '^  \[\[inputs.mem' $D/below/a.conf) $(grep -c '^\[inputs\]' $D/below/a.conf)"
  eq "settings with tokens are private there too" "640 640" "$(mode $D/below/a.conf | cut -d' ' -f1) $(mode $S2 | cut -d' ' -f1)"
  rm -rf $D/below $S2 /etc/default/telegraf; cp $HW/telegraf.conf $C

  # FreeBSD: telegraf_options in rc.conf takes the place of telegraf_flags
  apps_env freebsd $A; apps_conf 'REQUIRED_SERVICES=(telegraf)'; id telegraf >/dev/null 2>&1 || useradd -r telegraf; C=/usr/local/etc/telegraf.conf
  printf '[agent]\n[[outputs.file]]\n  files = ["/dev/null"]\n[[inputs.mem]]\n' >$C; printf 'telegraf_enable="YES"\ntelegraf_options="--config=%s --pprof-addr 0.0.0.0:6060"\n' $C >/etc/rc.conf
  svc telegraf 6060; svc_hook telegraf "grep -q pprof /etc/rc.conf || : >$SD/listen/telegraf"; app_cycle $C /etc/rc.conf
  eq "the profiler in telegraf_options" "telegraf_options=\"--config=$C\"" "$(grep telegraf_options /etc/rc.conf)"; : >/etc/rc.conf
fi

# ---------- Kibana: the files of its package, a stand-in for the service ----------
K=/usr/share/kibana; id kibana >/dev/null 2>&1 || useradd -r kibana; mkdir -p $K/bin /etc/kibana /srv/kibconf; printf '#!/bin/sh\n' >$K/bin/kibana; printf '{\n "version": "8.19.0"\n}\n' >$K/package.json
apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(kibana)'; C=/srv/kibconf/kibana.yml
printf 'server.host: "0.0.0.0"\nstatus.allowAnonymous: true\nlogging.dest: /dev/null\n' >$C; printf 'csp.strict: false\n' >/etc/kibana/kibana.yml
printf 'KBN_PATH_CONF="/srv/kibconf"\nNODE_OPTIONS="--inspect=0.0.0.0:9230 --max-old-space-size=900"\n' >/etc/default/kibana
svc kibana 5601 9230; svc_hook kibana "echo 5601 >$SD/listen/kibana"; app_cycle $C /etc/default/kibana /etc/kibana/kibana.yml
eq "the folder KBN_PATH_CONF names" "1 1 1" "$(grep -c 'allowAnonymous: false' $C) $(off /dev/null $C) $(grep -c 'csp.strict: false' /etc/kibana/kibana.yml)"
eq "the debugger in NODE_OPTIONS" 'NODE_OPTIONS="--max-old-space-size=900"' "$(grep NODE_OPTIONS /etc/default/kibana)"
# Kibana's own reader refuses a file: no restart into it. A stand-in for its Node.js; KIBANA_REAL in the web test has the real one.
mkdir -p $K/node/bin $K/node_modules/js-yaml; printf '#!/bin/sh\nfor f; do :; done\n! grep -q "^ *broken" "$f"\n' >$K/node/bin/node; chmod 755 $K/node/bin/node
rm -f /etc/default/kibana; C=/etc/kibana/kibana.yml; apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(kibana)'; printf 'status.allowAnonymous: true\nserver.port: 5601\n   broken: "x\n' >$C; b=$(md5sum <$C)
svc kibana 5601; app_run --apply; eq "a kibana.yml that is broken already: untouched, not restarted" "$b 0" "$(md5sum <$C) $(calls kibana)"; rm -rf $K
# FreeBSD: what root made must change hands, or www could not start it
apps_env freebsd $A; apps_conf 'REQUIRED_SERVICES=(kibana)'; id www >/dev/null 2>&1 || useradd -r www; userdel kibana 2>/dev/null; mkdir -p /usr/local/www/kibana8 /usr/local/etc/kibana /var/run/kibana; : >/var/log/kibana.log; printf 'server.port: 5601\n' >/usr/local/etc/kibana/kibana.yml
printf 'kibana_enable="YES"\nkibana_user="root"\n' >/etc/rc.conf; svc kibana 5601; app_run --apply
eq "kibana_user, its log and its run folder" 'kibana_user="www" www www' "$(grep kibana_user /etc/rc.conf) $(/usr/bin/stat -c %U /var/log/kibana.log) $(/usr/bin/stat -c %U /var/run/kibana)"; : >/etc/rc.conf; rm -rf /usr/local/www/kibana8

# ---------- Loki ----------
id loki >/dev/null 2>&1 || useradd -r loki; printf '#!/bin/sh\n' >/usr/bin/loki; chmod 755 /usr/bin/loki; U=/etc/systemd/system/loki.service.d; mkdir -p /etc/loki /srv/loki/chunks $U; C=/etc/loki/local-config.yaml
printf 'server:\n  http_listen_address: 127.0.0.1\n  http_listen_port: 3100\ncommon:\n  path_prefix: /srv/loki\n' >$C; touch /srv/loki/chunks/x
printf '[Service]\nUser=loki\nExecStart=/usr/bin/loki -config.file %s -log.level=debug\n' $C >/lib/systemd/system/loki.service; printf '[Service]\nUser=root\n' >$U/r.conf
apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(loki)'; svc loki 3100; app_cycle $C $U/r.conf
eq "the level on the command line" 1 "$(cat $U/*.conf | grep -c '^ExecStart=/usr/bin/loki .*log.level=info')"
eq "Loki leaves root and takes its data folder along" "0 loki" "$(grep -c '^User=root' $U/r.conf) $(/usr/bin/stat -c %U /srv/loki/chunks/x)"
printf 'server:\n  http_listen_port: 3100\ncommon:\n  path_prefix: /srv/loki\nmemberlist:\n  join_members: [192.0.2.7]\n' >$C; apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(loki)' 'LOKI_LISTEN="127.0.0.1"'; svc loki 3100; app_run --apply
eq "LOKI_LISTEN with other machines in the group" "1 0 1" "$(grep -c 'http_listen_address: 127.0.0.1' $C) $(grep -cE 'grpc_listen|instance_addr' $C) $(has 'works together with other machines')"
apps_end
