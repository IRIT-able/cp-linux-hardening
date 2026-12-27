#!/usr/bin/env bash
# lib/apps/monitoring.sh on the stand-in FreeBSD, the real Prometheus: its options set in rc.conf.d files, line by line on top of
# each other (prometheus_args="$prometheus_args --more"), count all together, as rc.subr reads them: the options that let anyone
# delete the data or stop the server go from there too, the listen address the README gives is set, and Prometheus starts with
# the result. A second run changes nothing.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60
apps_need prometheus prometheus
S=$HW/stock; mkdir -p "$S"; cp -p /etc/prometheus/prometheus.yml "$S"/
listens() { ss -H -lnt 2>/dev/null | awk '{ print $4 }' | grep -cxE "$1"; }
FREE='gone() { local i; for i in $(seq 300); do ss -H -lnt | grep -q ":$1 " || return 0; sleep 0.2; done; };'
FREE+=' up() { local i; for i in $(seq 300); do ss -H -lnt | grep -q ":$1 " && return 0; kill -0 "$(cat "$PIDFILE")" || return 1; sleep 0.2; done; return 1; }; '
trap 'apps_stop; rm -rf /etc/rc.conf.d/prometheus /usr/local/etc/rc.conf.d/prometheus "$HW"' EXIT
apps_env freebsd monitoring; apps_conf 'REQUIRED_SERVICES=(prometheus)' 'PROMETHEUS_LISTEN="127.0.0.1:9090"'
E=/usr/local/etc; Y=$E/prometheus.yml; cp "$S/prometheus.yml" $Y; chmod 644 $Y
mkdir -p /etc/rc.conf.d /usr/local/etc/rc.conf.d
printf 'prometheus_enable="YES"\nprometheus_user="prometheus"\nprometheus_syslog_output_enable="YES"\n' >/etc/rc.conf
printf 'prometheus_args="$prometheus_args --web.enable-admin-api"\nprometheus_args="$prometheus_args --web.enable-lifecycle"\n' >/etc/rc.conf.d/prometheus
printf 'prometheus_args="$prometheus_args --web.listen-address=0.0.0.0:9090"\n' >/usr/local/etc/rc.conf.d/prometheus
id prometheus >/dev/null 2>&1 || useradd -r prometheus; mkdir -p /var/db/prometheus; chown prometheus /var/db/prometheus
svc prometheus; svc_hook prometheus "$FREE gone 9090; . /etc/rc.conf; for f in /etc/rc.conf.d/prometheus /usr/local/etc/rc.conf.d/prometheus; do [ -f \$f ] && . \$f; done; prometheus --config.file=$Y --storage.tsdb.path=/tmp/tsdb \$prometheus_args >/dev/null 2>&1 & echo \$! >\$PIDFILE; up 9090"
"$FAKE/svc-do" restart prometheus
eq "it runs with everything open" 1 "$(listens '(0.0.0.0|\*|\[::\]):9090')"
eff() { ( prometheus_args=""; for f in /etc/rc.conf.d/prometheus /usr/local/etc/rc.conf.d/prometheus; do [ -f $f ] && . $f; done; echo "$prometheus_args" | xargs ); }
app_cycle /etc/rc.conf /etc/rc.conf.d/prometheus /usr/local/etc/rc.conf.d/prometheus
eq "the options as rc.subr reads them: no delete, no stop, the README's address" "--web.listen-address=127.0.0.1:9090" "$(eff)"
eq "it runs on the README's address" "1 0" "$(listens '127.0.0.1:9090') $(listens '(0.0.0.0|\*|\[::\]):9090')"
# $prometheus_args_extra is another variable: only the whole name builds on the value so far (the step _app_rc_get takes per line)
ref() { ( . "$REPO/lib/apps.sh" >/dev/null 2>&1; _app_rc_ref "$@"; echo "$? $_APP_RCV" ); }
eq "a longer name that starts like it is left alone" '1 $prometheus_args_extra --storage.tsdb.retention.time=30d' "$(ref prometheus_args '$prometheus_args_extra --storage.tsdb.retention.time=30d' '--web.listen-address=127.0.0.1:9090')"
eq "the whole name and \${name} count, the longer name stays" '0 X --a X $prometheus_args_extra' "$(ref prometheus_args '$prometheus_args --a ${prometheus_args} $prometheus_args_extra' X)"
apps_end
