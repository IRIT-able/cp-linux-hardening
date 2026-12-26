#!/usr/bin/env bash
# lib/apps/monitoring.sh: Grafana. Neither Debian nor Ubuntu has it, so the real program comes from its makers' own package source
# (GRAFANA_VERSION, about 110 MB); without a network only the edits are tested, on a file written like the packaged one, with a stand-in.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60   # a busy machine starts these programs slowly; a failed start is still noticed at once
REAL=1; ( apps_need curl curl; apps_need gpg gpg; apps_need /etc/ssl/certs/ca-certificates.crt ca-certificates ) >/dev/null
if ! command -v grafana-server >/dev/null; then
  mkdir -p /etc/apt/keyrings; curl -fsS -m 30 https://apt.grafana.com/gpg.key 2>/dev/null | gpg --dearmor >/etc/apt/keyrings/grafana.gpg 2>/dev/null
  echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" >/etc/apt/sources.list.d/grafana.list
  ( apps_need grafana-server "grafana=${GRAFANA_VERSION:-10.4.19}" ) >"$HW/need"
fi
command -v grafana-server >/dev/null || { REAL=0; cat "$HW/need"; echo "grafana: testing the edits only, with a stand-in for the program"; printf '#!/bin/sh\nexec sleep 600\n' >/usr/local/bin/grafana-server; chmod 755 /usr/local/bin/grafana-server; id grafana >/dev/null 2>&1 || useradd -r -U grafana
  mkdir -p /etc/grafana/provisioning/datasources; printf ';app_mode = production\n[server]\n;protocol = http\n;http_port = 3000\n[security]\n;admin_user = admin\n;admin_password = admin\n;disable_brute_force_login_protection = false\n[snapshots]\n;public_mode = false\n[users]\n;allow_sign_up = false\n;auto_assign_org_role = Viewer\n[auth.anonymous]\n;enabled = false\n;org_role = Viewer\n[auth.proxy]\n;enabled = false\n[log]\n;mode = console file\n;level = info\n[panels]\n;disable_sanitize_html = false\n' >/etc/grafana/grafana.ini
  printf 'CONF_FILE=/etc/grafana/grafana.ini\n' >/etc/default/grafana-server; chgrp -R grafana /etc/grafana; chmod 640 /etc/grafana/grafana.ini; }
C=/etc/grafana/grafana.ini; D=/etc/default/grafana-server; cp -p $C "$HW/ini"; cp -p $D "$HW/env"; mkdir -p /var/lib/grafana /var/log/grafana; chown grafana: /var/lib/grafana /var/log/grafana
code() { curl -sS -m 10 -o /dev/null -w '%{http_code}' "http://${1}127.0.0.1:3000$2" 2>/dev/null; }
put() { # section key value : into its section, as an administrator would
  awk -v s="[$1]" -v l="$2 = $3" '{ print } $0 == s && !d { print l; d = 1 } END { if (!d) print s "\n" l }' "$F" >"$HW/x"; cat "$HW/x" >"$F"; }
weak() { F=$1; cat "$HW/ini" >"$F"; put auth.anonymous enabled true; put auth.anonymous org_role Admin; put users allow_sign_up true; put users auto_assign_org_role Admin; put snapshots public_mode true
  put security disable_brute_force_login_protection true; put security cookie_samesite none; put panels disable_sanitize_html true; put log level critical; put auth.proxy enabled true; put security admin_password admin; }
hook() { # SERVICE 'COMMAND': the real program; it waits until the old one gave back the port, and until the new one listens
  svc_hook "$1" 'for i in $(seq 300); do ss -H -lnt | grep -q ":3000 " || break; sleep 0.2; done
'"$2"' >/dev/null 2>&1 &
echo $! >$PIDFILE; for i in $(seq 90); do ss -H -lnt | grep -q ":3000 " && break; kill -0 $(cat $PIDFILE) || exit 1; sleep 1; done'; "$FAKE/svc-do" restart "$1"; }
# as the package's unit does; the command grafana-server is a script that would not hand on the signal to stop
as='cd /usr/share/grafana; exec setpriv --reuid=grafana --regid=grafana --clear-groups /usr/share/grafana/bin/grafana server --homepath=/usr/share/grafana'
rundir='cfg:default.paths.data=/var/lib/grafana cfg:default.paths.logs=/var/log/grafana cfg:default.paths.plugins=/var/lib/grafana/plugins'

apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(grafana-server)'
weak $C; chmod 644 $C; printf 'GF_USERS_ALLOW_ORG_CREATE=true\nGF_LOG_LEVEL=error\n' >>$D
printf 'apiVersion: 1\ndatasources:\n  - name: P\n    type: prometheus\n    url: http://127.0.0.1:9090\n    basicAuthPassword: Truhe-Wolke-88\n' >/etc/grafana/provisioning/datasources/p.yaml; chmod 644 /etc/grafana/provisioning/datasources/p.yaml
svc grafana-server
if (( REAL )); then
  hook grafana-server "( set -a; . $D; $as --config=$C $rundir )"
  eq "before: a visitor may administer" 200 "$(code '' /api/org/users)"
fi
app_cycle $C $D /etc/grafana/provisioning/datasources/p.yaml
v() { awk -v s="[$1]" -v k="$2" '/^\[/ { on = ($0 == s) } on && $1 == k { x = $3 } END { print x }' "$C"; }
eq "a visitor only views, and that is told" "true Viewer 1" "$(v auth.anonymous enabled) $(v auth.anonymous org_role) $(has 'set GRAFANA_ANONYMOUS="no"')"
eq "accounts" "false Viewer false" "$(v users allow_sign_up) $(v users auto_assign_org_role) $(v snapshots public_mode)"
eq "login and browser" "false lax false" "$(v security disable_brute_force_login_protection) $(v security cookie_samesite) $(v panels disable_sanitize_html)"
eq "log on, in the environment too" "info info false" "$(v log level) $(sed -n 's/^GF_LOG_LEVEL=//p' $D) $(sed -n 's/^GF_USERS_ALLOW_ORG_CREATE=//p' $D)"
eq "modes" "640 root:grafana 640 root:grafana" "$(mode $C) $(mode /etc/grafana/provisioning/datasources/p.yaml)"
eq "header login and weak first password told" "1 1" "$(has '[auth.proxy] is on without a whitelist') $(has 'a weak administrator password is written')"
eq "no password shown" 0 "$(cat "$OUT" "$LOG" | grep -c Truhe)"
if (( REAL )); then
  eq "a visitor may not administer now" 1 "$(( $(code '' /api/org/users) >= 401 ))"; eq "default password told" 1 "$(has 'still has the default password (admin/admin)')"
  eq "the password is changed (as the administrator would)" 0 "$(/usr/share/grafana/bin/grafana cli --homepath /usr/share/grafana --config $C --configOverrides "$rundir" admin reset-admin-password Truhe-Wolke-88 >/dev/null 2>&1; echo $?)"; chown -R grafana: /var/lib/grafana
fi
apps_conf 'GRAFANA_ANONYMOUS="no"'; app_run --apply; eq "GRAFANA_ANONYMOUS=no" false "$(v auth.anonymous enabled)"
if (( REAL )); then eq "nobody without a login" 401 "$(code '' /api/org)"; eq "the login page answers" 200 "$(code '' /login)"; eq "a changed password: no word" 0 "$(has 'still has the default password')"; fi
weak $C; apps_conf 'GRAFANA_ANONYMOUS="yes"' 'GRAFANA_SIGNUP="yes"'; app_run --apply
eq "what the README wants stays, without rights to change" "true Viewer true 0" "$(v auth.anonymous enabled) $(v auth.anonymous org_role) $(v users allow_sign_up) $(has 'everybody sees the dashboards')"
# the package's own files
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(grafana)'; cat "$HW/ini" >$C; cat "$HW/env" >$D; svc grafana-server; app_run --apply
eq "stock: settings untouched" "" "$(diff "$HW/ini" $C; diff "$HW/env" $D)"; eq "stock: no error" "" "$(grep ERROR "$OUT")"
apps_env linux monitoring; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Grafana is installed but not in REQUIRED_SERVICES')"

# FreeBSD: another folder, and the environment in rc.conf. The program there is /usr/local/bin/grafana.
apps_env freebsd monitoring; apps_conf 'REQUIRED_SERVICES=(grafana)' 'GRAFANA_ANONYMOUS="no"'; C=/usr/local/etc/grafana/grafana.ini; mkdir -p ${C%/*}; weak $C; chmod 644 $C
printf 'grafana_enable="YES"\ngrafana_user="root"\ngrafana_env="GF_AUTH_ANONYMOUS_ENABLED=true GF_SERVER_HTTP_PORT=3000"\n' >/etc/rc.conf
[[ -e /usr/local/bin/grafana ]] || { printf '#!/bin/sh\n' >/usr/local/bin/grafana; chmod 755 /usr/local/bin/grafana; }
svc grafana
(( REAL )) && hook grafana "( . /etc/rc.conf; export \$grafana_env; $as --config=$C $rundir )"
app_cycle $C /etc/rc.conf
eq "rc.conf and file" 'false false grafana_user="grafana" grafana_env="GF_AUTH_ANONYMOUS_ENABLED=false GF_SERVER_HTTP_PORT=3000"' "$(v auth.anonymous enabled) $(v users allow_sign_up) $(grep -E 'user|env' /etc/rc.conf | paste -sd' ' -)"
(( REAL )) && eq "nobody without a login" 401 "$(code '' /api/org)"
apps_end
