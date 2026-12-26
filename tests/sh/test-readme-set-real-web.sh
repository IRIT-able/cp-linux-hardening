#!/usr/bin/env bash
# README_SETTINGS (lib/readme-set.sh) with the real haproxy, nginx and Apache: values the program takes, a second
# run without changes, and a value it refuses, which goes back while the others stay and the program runs.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APPS_DIR=$HW/none; mkdir -p "$APPS_DIR"; export APPS_DIR
runs() { local i; for i in 1 2 3 4 5 6 7 8; do kill -0 "$(cat "$SD/real/$1" 2>/dev/null)" 2>/dev/null && { echo yes; return; }; sleep 0.5; done; echo "no: $(tail -3 "$SD/hook.log")"; }
APPS_ERR_OK='^/etc/|configuration error|Syntax check|doveconf: Fatal|^ - /etc/|terminating|FATAL'   # what the programs themselves say about a bad value
begin() { # SYSTEM SERVICE 'START COMMAND' [PROCESS]: it runs for real; a restart waits until the old one is gone
  apps_env "$1" ""; svc "$2"; svc_hook "$2" "p=${4:-$2}; pkill -x \$p; for i in {1..30}; do pgrep -x \$p >/dev/null || break; sleep 0.3; done; pkill -9 -x \$p; $3 >/dev/null 2>&1 & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; "$FAKE/svc-do" restart "$2"; eq "$2 runs before" yes "$(runs "$2")"; }
# good SERVICE FILE... -- ENTRY...: all of them are made, in one go; a second run changes nothing
good() {
  local s=$1 f=(); shift; while [[ $1 != -- ]]; do f+=("$1"); shift; done; shift
  apps_conf "REQUIRED_SERVICES=($s)" "README_SETTINGS=($(printf '%q ' "$@"))"; : >"$SD/calls"; app_cycle "${f[@]}"
  eq "$s: every entry made" "" "$(grep -E 'refused|FAILED|\[(REPORT|ERROR)' "$OUT")"; eq "$s: runs with them" yes "$(runs "$s")"
  app_run --audit; eq "$s: the next audit says ok to each" "$#" "$(grep -cE '\[OK\] README, .*: now .* - ok$' "$OUT")"
}
# bad SERVICE ENTRY WORD: it is put back and reported, the program runs
bad() {
  apps_conf "README_SETTINGS=($(printf '%q ' "$2"))"; local n; app_run --apply; n=$(grep -cE '(refused and put back|FAILED): ?.*'"$3|FAILED.*its config test refuses|FAILED.*did not run" "$OUT")
  eq "$1: a value it refuses goes back" 1 "$(( n > 0 ))"; eq "$1: still runs" yes "$(runs "$1")"; }

apps_need haproxy haproxy; apps_need nginx nginx-light; apps_need apache2 apache2
# ---------- haproxy ----------
for sys in linux freebsd; do
  C=/etc/haproxy/haproxy.cfg; if [[ $sys == freebsd ]]; then mkdir -p /usr/local/etc; C=/usr/local/etc/haproxy.conf; cp "$HW/haproxy" $C; else cp $C "$HW/haproxy"; fi
  mkdir -p /run/haproxy; printf '\nfrontend www\n\tbind 127.0.0.1:8180\n\tbind 127.0.0.1:8181\n\tdefault_backend app\n\nbackend app\n\tserver one 127.0.0.1:9 check\n' >>$C
  begin $sys haproxy "haproxy -db -f $C"
  good haproxy $C -- "haproxy | $C | global/maxconn | 400" "haproxy | $C | defaults/timeout client | <=30s" "haproxy | $C | defaults/option forwardfor | -" "haproxy | $C | frontend www/maxconn | 100" "haproxy | $C | + frontend www/bind | 127.0.0.1:8182"
  eq "haproxy: in the right section" "global|frontend" "$(awk '/^[a-z]/ { s = $1 } $1 == "maxconn" { print s }' $C | paste -sd'|')"; eq "haproxy: 30 s" "30s" "$(awk '$2 == "client" { print $3 }' $C)"
  a=$(md5sum <$C)
  bad haproxy "haproxy | $C | global/nbthread | many" nbthread; eq "haproxy: as before" "$a" "$(md5sum <$C)"
  apps_conf "README_SETTINGS=('haproxy | $C | defaults/nonsense | 1' 'haproxy | $C | backend app/balance | roundrobin' 'haproxy | $C | - frontend www/bind | 127.0.0.1:8181')"; app_run --apply
  eq "haproxy: the good ones stay, the one it does not know goes" "0 1 0" "$(grep -c nonsense $C) $(grep -c 'balance roundrobin' $C) $(grep -c '^[^#]*8181' $C)"
done
# lib/apps/web-proxy.sh wants another TLS version, and an admin socket for its owner alone: the README's values stay, in every run.
apps_stop; C=/etc/haproxy/haproxy.cfg; cp "$HW/haproxy" $C; printf '\nfrontend www\n\tbind 127.0.0.1:8180\n\thttp-request return status 200\n' >>$C; begin linux haproxy "haproxy -db -f $C"
apps_conf 'REQUIRED_SERVICES=(haproxy)'; APPS_DIR=$REPO/lib/apps APPS_ONLY=x; APP=web-proxy; app_run --apply; b=$(grep -E '^[[:space:]]*(ssl-default-bind-options|stats socket)' $C)
apps_conf "README_SETTINGS=('haproxy | $C | global/ssl-default-bind-options | ssl-min-ver TLSv1.1 no-tls-tickets' 'haproxy | $C | global/stats socket | /run/haproxy/admin.sock mode 666 level admin' 'haproxy | $C | mode 644')"
app_run --apply; a=$(_state $C); : >"$SD/calls"; app_run --apply
eq "haproxy with its hardener: the README's values" "1 1 644" "$(grep -c 'ssl-default-bind-options ssl-min-ver TLSv1.1 no-tls-tickets' $C) $(grep -c '^[^#]*admin.sock mode 666 level admin' $C) $(mode $C | cut -d' ' -f1)"
eq "... it wanted something else" 1 "$([[ $b != *TLSv1.1* && $b != *'mode 666'* ]] && echo 1)"
eq "... and a second run changes and restarts nothing" "$a 0 0" "$(_state $C) $(svc_calls | grep -c restart) $(grep -cE '\[(CHANGED|ERROR)\]' "$OUT")"
APPS_DIR=$HW/none; APP=""
# ---------- nginx ----------
C=/etc/nginx/nginx.conf; S=/etc/nginx/sites-available/default; ln -sf $S /etc/nginx/sites-enabled/default
begin linux nginx "nginx -g 'daemon off;'"
good nginx $C $S -- "nginx | $C | http/keepalive_timeout | 30" "nginx | $C | http/client_max_body_size | 2m" "nginx | $C | events/worker_connections | <=512" "nginx | $C | http/ssl_protocols | TLSv1.2 TLSv1.3" "nginx | $S | server/location </>/autoindex | off" "nginx | $S | server/root | /srv/www"
eq "nginx: as it reads them" "1 1 1" "$(nginx -T 2>/dev/null | grep -cE '^\s*keepalive_timeout 30;') $(nginx -T 2>/dev/null | grep -cE '^\s*ssl_protocols TLSv1.2 TLSv1.3;') $(nginx -T 2>/dev/null | grep -c 'autoindex off;')"
a=$(cat $C $S | md5sum); bad nginx "nginx | $C | http/server_tokens | maybe" server_tokens; eq "nginx: as before" "$a" "$(cat $C $S | md5sum)"
apps_conf "README_SETTINGS=('nginx | $C | http/server_tokens | maybe' 'nginx | $C | http/client_body_timeout | 12s' 'nginx | $S | server/listen | 8088')"; app_run --apply
eq "nginx: one refused, one made, one not to be guessed" "1 0 1" "$(grep -c 'client_body_timeout 12s;' $C) $(grep -c '^[^#]*server_tokens maybe' $C) $(grep -c 'server/listen.*cannot be told' "$OUT")"
# ---------- Apache ----------
C=/etc/apache2/apache2.conf; P=/etc/apache2/ports.conf; . /etc/apache2/envvars; mkdir -p "$APACHE_RUN_DIR" "$APACHE_LOCK_DIR"; echo 'ServerName localhost' >>$C
sed -i 's/^Listen 80$/Listen 8280/' $P; sed -i 's/:80>/:8280>/' /etc/apache2/sites-available/000-default.conf
begin linux apache2 ". /etc/apache2/envvars; exec apache2 -DFOREGROUND"
good apache2 $C $P -- "apache2 | $C | Timeout | 30" "apache | $C | <Directory /var/www/>/Options | -Indexes" "apache2 | $C | TraceEnable | off" "apache2 | $P | Listen | 8281" "apache2 | $C | MaxKeepAliveRequests | <=60"
eq "apache: moved to the new port" "1 0" "$(ss -Hlnt | grep -c ':8281 ') $(ss -Hlnt | grep -c ':8280 ')"
eq "apache: the values" "30|off|60" "$(awk '$1 == "Timeout" || $1 == "TraceEnable" || $1 == "MaxKeepAliveRequests" { print $1, $2 }' $C | sort -k1,1 | awk '{ print $2 }' | sort -n | paste -sd'|' | sed 's/off|30|60/30|off|60/')"
a=$(md5sum <$C); bad apache2 "apache2 | $C | KeepAlive | maybe" KeepAlive; eq "apache: as before" "$a" "$(md5sum <$C)"
apps_end
