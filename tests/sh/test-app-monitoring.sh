#!/usr/bin/env bash
# lib/apps/monitoring.sh: Prometheus, node exporter and Alertmanager, the real programs. Options that let anyone delete the data or
# stop the server go, the log comes back, a root account goes back to its own; what the README gives stays. The other programs of that
# file have their own tests: test-app-monitoring-*.sh. On the stand-in FreeBSD the Linux programs run with FreeBSD's paths and rc.conf.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60   # a busy machine starts these programs slowly; a failed start is still noticed at once
apps_need prometheus-alertmanager prometheus prometheus-node-exporter prometheus-alertmanager openssl
apps_need openssl openssl
S=$HW/stock; mkdir -p "$S"; cp -p /etc/default/prometheus* /etc/prometheus/*.yml "$S"/
get() { local r; exec 7<>"/dev/tcp/127.0.0.1/$1" || return; printf '%s %s HTTP/1.0\r\n\r\n' "${3:-GET}" "$2" >&7; r=$(cat <&7 | tr -d '\0'); exec 7>&-; printf '%s\n' "$r"; }
listens() { ss -H -lnt 2>/dev/null | awk '{ print $4 }' | grep -cxE "$1"; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/prometheus/web.key -out /etc/prometheus/web.crt -days 30 -subj /CN=mon.example >/dev/null 2>&1
WEB=$(prometheus-node-exporter --help 2>&1 | grep -oE -- '--web\.config(\.file)?' | head -1)

# svc-do does not wait for the old process; Prometheus takes a moment to give back its port and its data folder.
FREE='gone() { local i; for i in $(seq 300); do ss -H -lnt | grep -q ":$1 " || return 0; sleep 0.2; done; };'
FREE+=' up() { local i; for i in $(seq 300); do ss -H -lnt | grep -q ":$1 " && return 0; kill -0 "$(cat "$PIDFILE")" || return 1; sleep 0.2; done; return 1; }; '

# ---------- Linux ----------
start_linux() { # the units, as systemd would start them
  svc prometheus; svc_hook prometheus "$FREE"'gone 9090; . /etc/default/prometheus; prometheus --storage.tsdb.path=/tmp/tsdb --config.file=/etc/prometheus/prometheus.yml $ARGS >/dev/null 2>&1 & echo $! >$PIDFILE; up 9090'
  svc prometheus-node-exporter; svc_hook prometheus-node-exporter "$FREE"'gone 9100; . /etc/default/prometheus-node-exporter; prometheus-node-exporter $ARGS >/dev/null 2>&1 & echo $! >$PIDFILE; up 9100'
  svc prometheus-alertmanager; svc_hook prometheus-alertmanager "$FREE"'gone 9094; . /etc/default/prometheus-alertmanager; prometheus-alertmanager --storage.path=/tmp/am $ARGS >/dev/null 2>&1 & echo $! >$PIDFILE; up '\''9[01]93'\'''
  local u; for u in prometheus prometheus-node-exporter prometheus-alertmanager; do "$FAKE/svc-do" restart $u; done; }
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(prometheus)'
D=/etc/default; Y=/etc/prometheus/prometheus.yml; A=/etc/prometheus/alertmanager.yml; DR=/etc/systemd/system/prometheus.service.d/local.conf
printf 'ARGS="--web.enable-admin-api --web.enable-lifecycle --log.level=error --storage.tsdb.retention.time=40d"\n' >$D/prometheus
printf 'ARGS="%s=/etc/prometheus/web.yml --collector.processes"\n' "$WEB" >$D/prometheus-node-exporter
printf 'ARGS="--log.level=error"\n' >$D/prometheus-alertmanager
printf 'tls_server_config:\n  cert_file: web.crt\n  key_file: web.key\n  min_version: TLS10\n' >/etc/prometheus/web.yml; chmod 644 /etc/prometheus/web.{yml,key}
printf 'remote_write:\n  - url: "http://push.example.net/api?key=Geheim99"\n    basic_auth:\n      username: m\n      password: Truhe-Wolke-88\n' >>$Y; chmod 666 $Y
mkdir -p ${DR%/*} /var/lib/prometheus/metrics2; printf '[Service]\nUser=root\n' >$DR; touch /var/lib/prometheus/metrics2/lock
start_linux
eq "the weak servers run" "1 1 1" "$(listens '.*:9090') $(listens '.*:9100') $(listens '.*:9093')"
eq "anyone could stop it (before)" 1 "$(get 9090 /api/v1/status/flags | grep -c '"web.enable-lifecycle":"true"')"
app_cycle $D/prometheus $D/prometheus-node-exporter $D/prometheus-alertmanager $Y $A /etc/prometheus/web.yml /etc/prometheus/web.key $DR
eq "admin and stop options gone, the others kept" 'ARGS="--log.level=info --storage.tsdb.retention.time=40d"' "$(cat $D/prometheus)"
eq "Alertmanager logs again" 'ARGS="--log.level=info"' "$(cat $D/prometheus-alertmanager)"
eq "nobody can stop it now" 1 "$(get 9090 /api/v1/status/flags | grep -c '"web.enable-lifecycle":"false"')"
eq "own account again" "0 prometheus" "$(grep -c '^User=' $DR) $(stat -c %U /var/lib/prometheus/metrics2/lock)"
eq "TLS 1.2" 1 "$(grep -c '^  min_version: TLS12$' /etc/prometheus/web.yml)"
eq "files with secrets private" "640 root:prometheus 640 root:prometheus 640 root:prometheus" "$(mode $Y) $(mode /etc/prometheus/web.key) $(mode /etc/prometheus/web.yml)"
eq "where the data goes is reported, without the key in the address" "1 0" "$(grep -c 'REPORT.*push.example.net/api (remote_write)' "$OUT") $(cat "$OUT" "$LOG" | grep -cE 'Geheim99|Truhe')"
eq "all three run and listen" "1 1 1" "$(listens '.*:9090') $(listens '.*:9100') $(listens '.*:9093')"
# the address from the README
apps_conf 'PROMETHEUS_LISTEN="127.0.0.1:9090"' 'ALERTMANAGER_LISTEN="127.0.0.1:9193"' 'NODE_EXPORTER_LISTEN="nonsense"'; app_run --apply
eq "README addresses" "1 0 1 0" "$(listens '127.0.0.1:9090') $(listens '[*]:9090') $(listens '127.0.0.1:9193') $(listens '.*:9093')"
eq "a wrong address is not used" "1 0" "$(has "'nonsense' in config.conf is no ADDRESS:PORT") $(grep -c nonsense $D/prometheus-node-exporter)"
app_run --apply; eq "and nothing the second time" "" "$(grep -E '\[(CHANGED|ERROR)\]' "$OUT")"
apps_conf 'PROMETHEUS_FIX="no"'; printf 'ARGS="--web.enable-lifecycle"\n' >$D/prometheus; app_run --apply; eq "PROMETHEUS_FIX=no only reports" 'ARGS="--web.enable-lifecycle"' "$(cat $D/prometheus)"

# the packages' own files
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(prometheus)'; rm -rf ${DR%/*}; cp -p "$S"/prometheus* $D/; mv $D/prometheus.yml $Y; cp -p "$S/alertmanager.yml" $A; chmod 644 $Y $A
start_linux; app_run --apply
eq "stock: options and settings untouched" "" "$(for f in prometheus prometheus-node-exporter prometheus-alertmanager; do diff "$S/$f" $D/$f; done; diff "$S/prometheus.yml" $Y; diff "$S/alertmanager.yml" $A)"
eq "stock: no error" "" "$(grep ERROR "$OUT")"; eq "stock: all three run" "1 1 1" "$(listens '.*:9090') $(listens '.*:9100') $(listens '.*:9093')"
# the unit of a download, with the options in it
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(prometheus)'; rm -f $D/prometheus*; svc prometheus
U=/etc/systemd/system/prometheus.service; printf '[Service]\nUser=root\nExecStart=/usr/bin/prometheus \\\n  --config.file=%s \\\n  --web.enable-lifecycle \\\n  --storage.tsdb.path=/tmp/tsdb\n' $Y >$U
app_cycle $U; eq "options in the unit" "0 1 1" "$(cat $U /etc/systemd/system/prometheus.service.d/* 2>/dev/null | grep -v '^#' | grep -c lifecycle) $(cat $U /etc/systemd/system/prometheus.service.d/* 2>/dev/null | grep -v '^#' | grep -c 'tsdb.path=/tmp/tsdb') $(cat $U /etc/systemd/system/prometheus.service.d/* 2>/dev/null | grep -c '^User=prometheus')"
rm -rf $U /etc/systemd/system/prometheus.service.d; cp -p "$S"/prometheus $D/; cp -p "$S"/prometheus-* $D/
# units somebody wrote by hand: one names no account (so it runs as root), one has an unprivileged account of its own
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(prometheus)'; id node_exporter >/dev/null 2>&1 || useradd -r node_exporter; id exporter2 >/dev/null 2>&1 || useradd -r exporter2
mkdir -p /srv/tsdb/wal; touch /srv/tsdb/wal/0; svc prometheus; svc prometheus-node-exporter; V=/etc/systemd/system/prometheus-node-exporter.service; Z=/etc/systemd/system/prometheus.service.d/zz-cp.conf
printf '[Service]\nGroup=root\nExecStart=/usr/bin/prometheus --config.file=%s --storage.tsdb.path=/srv/tsdb\n' $Y >$U; printf '[Service]\nUser=exporter2\nExecStart=/usr/bin/prometheus-node-exporter\n' >$V; cp $V "$HW/unit"
app_cycle $U $V $Z
eq "a unit without an account gets one, with its data" "1 1 prometheus" "$(grep -c '^User=prometheus$' $Z) $(cat $U $Z | grep -c '^Group=prometheus$') $(stat -c %U /srv/tsdb/wal/0)"
eq "an unprivileged account of its own stays" "" "$(diff "$HW/unit" $V; ls /etc/systemd/system/prometheus-node-exporter.service.d 2>/dev/null)"
apps_env linux monitoring; app_run --audit; eq "not required: not reviewed" 3 "$(grep -c 'is installed but not in REQUIRED_SERVICES' "$OUT")"

# ---------- FreeBSD ----------
apps_env freebsd monitoring; apps_conf 'REQUIRED_SERVICES=(prometheus)'
E=/usr/local/etc; mkdir -p $E/alertmanager /var/tmp/node_exporter; Y=$E/prometheus.yml; A=$E/alertmanager/alertmanager.yml; cp "$S/prometheus.yml" $Y; cp "$S/alertmanager.yml" $A; chmod 644 $Y $A
cat >/etc/rc.conf <<'E'
prometheus_enable="YES"
prometheus_user="root"
prometheus_loglevel="error"
prometheus_syslog_output_enable="NO"
prometheus_args="--web.enable-admin-api --web.enable-lifecycle --web.listen-address=:9090"
node_exporter_enable="YES"
node_exporter_listen_address=":9100"
alertmanager_enable="YES"
alertmanager_user="root"
E
id alertmanager >/dev/null 2>&1 || useradd -r alertmanager; touch /var/log/alertmanager.log; chown root: /var/log/alertmanager.log
svc prometheus; svc_hook prometheus "$FREE gone 9090; . /etc/rc.conf; prometheus --config.file=$Y --log.level=\$prometheus_loglevel --storage.tsdb.path=/tmp/tsdb \$prometheus_args >/dev/null 2>&1 & echo \$! >\$PIDFILE; up 9090"
svc node_exporter; svc_hook node_exporter "$FREE"'gone 9100; . /etc/rc.conf; prometheus-node-exporter --web.listen-address=$node_exporter_listen_address $node_exporter_args >/dev/null 2>&1 & echo $! >$PIDFILE; up 9100'
svc alertmanager; svc_hook alertmanager "$FREE gone 9094; . /etc/rc.conf; prometheus-alertmanager --config.file=$A --storage.path=/tmp/am \$alertmanager_args >/dev/null 2>&1 & echo \$! >\$PIDFILE; up 9093"
for u in prometheus node_exporter alertmanager; do "$FAKE/svc-do" restart $u; done
apps_conf 'NODE_EXPORTER_LISTEN="127.0.0.1:9100"'
app_cycle /etc/rc.conf $Y $A
eq "rc.conf" 'prometheus_user="prometheus" prometheus_loglevel="info" prometheus_syslog_output_enable="YES" prometheus_args="--web.listen-address=:9090" node_exporter_listen_address="127.0.0.1:9100" alertmanager_user="alertmanager"' "$(grep -E 'user|level|syslog|args|address' /etc/rc.conf | paste -sd' ' -)"
eq "Alertmanager can write its log again" alertmanager "$(stat -c %U /var/log/alertmanager.log)"
eq "all three run and listen" "1 1 1" "$(listens '.*:9090') $(listens '127.0.0.1:9100') $(listens '.*:9093')"
apps_end
