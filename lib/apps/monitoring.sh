#!/usr/bin/env bash
# lib/apps/monitoring.sh - monitoring servers: Grafana, Prometheus with its node exporter and Alertmanager, Nagios Core 4,
# Zabbix (server, proxy, agents, web pages), Icinga 2 and ntopng. Each is reviewed on its own, only when it is installed and
# required. Who may reach a port, passwords of people and what is watched stay as they are: those are reported.
#   GRAFANA_ANONYMOUS  "": viewing without a login is reported (editing without one is always taken away), "no": off, "yes": wanted
#   GRAFANA_SIGNUP     "yes" when the README lets visitors make their own Grafana account
#   PROMETHEUS_LISTEN, NODE_EXPORTER_LISTEN, ALERTMANAGER_LISTEN   ADDRESS:PORT from the README, "" leaves it
#   ZABBIX_SERVER      the server(s) the README lets ask the Zabbix agent, "10.0.0.5" or "10.0.0.5,mon.lan"; "" leaves the list
#   ZABBIX_REMOTE_COMMANDS   "yes" when the README has Zabbix run commands on this machine

app_opt GRAFANA_ANONYMOUS ""
app_opt GRAFANA_SIGNUP "no"
app_opt PROMETHEUS_LISTEN ""
app_opt NODE_EXPORTER_LISTEN ""
app_opt ALERTMANAGER_LISTEN ""
app_opt ZABBIX_SERVER ""
app_opt ZABBIX_REMOTE_COMMANDS "no"

app_register grafana "Grafana" have="grafana-server /usr/share/grafana/bin/grafana /usr/local/bin/grafana" unit="grafana-server grafana" rc="grafana" names="grafana-enterprise grafana-oss"
app_register prometheus "Prometheus" have="prometheus" unit="prometheus" rc="prometheus" names="prometheus2 prometheus3 prometheus-server"
app_register prometheus-node-exporter "Prometheus node exporter" have="prometheus-node-exporter node_exporter" unit="prometheus-node-exporter node_exporter node-exporter" rc="node_exporter" names="prometheus" switch=PROMETHEUS_FIX
app_register prometheus-alertmanager "Alertmanager" have="prometheus-alertmanager alertmanager" unit="prometheus-alertmanager alertmanager" rc="alertmanager" names="prometheus" switch=PROMETHEUS_FIX
app_register nagios4 "Nagios Core" have="nagios4 nagios" unit="nagios4 nagios" rc="nagios" names="nagios nagios4-core nagios-core"
app_register zabbix-server "Zabbix server" have="zabbix_server" unit="zabbix-server" rc="zabbix_server" names="zabbix zabbix-server-* zabbix*-server" switch=ZABBIX_FIX run=zabbix_daemon_harden
app_register zabbix-proxy "Zabbix proxy" have="zabbix_proxy" unit="zabbix-proxy" rc="zabbix_proxy" names="zabbix zabbix-proxy-* zabbix*-proxy" switch=ZABBIX_FIX run=zabbix_daemon_harden
app_register zabbix-agent "Zabbix agent" have="zabbix_agentd" unit="zabbix-agent" rc="zabbix_agentd" names="zabbix zabbix-agentd zabbix*-agent" switch=ZABBIX_FIX run=zabbix_agent_harden
app_register zabbix-agent2 "Zabbix agent 2" have="zabbix_agent2" unit="zabbix-agent2" rc="zabbix_agent2" names="zabbix zabbix*-agent zabbix*-agent2" switch=ZABBIX_FIX run=zabbix_agent_harden
app_register zabbix-frontend "Zabbix web pages" have="/etc/zabbix/web/zabbix.conf.php /etc/zabbix/zabbix.conf.php /usr/share/zabbix/conf/zabbix.conf.php /usr/local/www/zabbix*/conf/zabbix.conf.php" names="zabbix zabbix-server-* zabbix*-server zabbix*-frontend*" switch=ZABBIX_FIX web=yes
app_register icinga2 "Icinga 2" have="icinga2" unit="icinga2" rc="icinga2" names="icinga"
app_register ntopng "ntopng" have="ntopng" unit="ntopng" rc="ntopng"

# ---------- shared by several ----------
monitoring_on() { [[ ${1,,} =~ ^(1|t|true|y|yes|on)$ ]]; }
monitoring_local() { [[ $1 =~ ^(127\.|localhost|\[?::1\]?) ]]; }            # a listen address only this machine reaches
monitoring_rc() { [[ $APP_OS == freebsd ]] && _app_rc_get "$1"; }            # variable of rc.conf; 1 when nobody sets it
monitoring_give() { # ACCOUNT DIR|FILE... : what the service wrote while it ran as root goes back to its account
  local a=$1 d; shift; for d; do [[ -e $d ]] && find "$d" -user root -exec chown -h "$a" {} +; done; return 0; }
monitoring_runs_as() { # the account the service manager starts it with, empty when none is named
  [[ -n $APP_UNIT ]] || return 0
  if [[ $APP_OS == freebsd ]]; then _app_rc_get "${APP_UNIT//-/_}_user"; else _app_prop_get "$APP_UNIT" "[Service]User"; fi; return 0; }
# monitoring_account ACCOUNT... -> the first that exists. An unprivileged account somebody chose for the service comes before all: it stays.
monitoring_account() {
  local a; for a in "$(monitoring_runs_as)" "$@"; do [[ -n $a && $a != root && $a != 0 ]] && id "$a" >/dev/null 2>&1 && { echo "$a"; return 0; }; done; echo "${@: -1}"; }
# monitoring_foreign COMMAND-LINE -> REPLY: the first program in it that came with no package, or that lies where every user
# can put one; 1 when there is none. Not for $(...): is_pkg_file keeps its list in this shell.
monitoring_foreign() {
  local w words; REPLY=""; read -ra words <<<"$(tr '"'"'"';|&()<>=,[]' ' ' <<<"$1")"
  for w in "${words[@]}"; do
    [[ $w == /* && -f $w ]] || continue
    readme_kept_say "$w" && continue
    case $w in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/usr/home/*) REPLY=$w; return 0 ;; esac
    [[ -x $w ]] && ! is_pkg_file "$w" && { REPLY=$w; return 0; }
  done
  return 1
}

# ---------- Grafana (grafana.ini; GF_SECTION_KEY in the environment wins over the file) ----------
grafana_var() { local k="GF_${1}_${2}"; k=${k^^}; k=${k//./_}; echo "${k//-/_}"; }
grafana_get() { # section key -> the value in effect
  local v; v=$(grafana_var "$1" "$2")
  if [[ $APP_OS == freebsd ]]; then app_arg_get rc:grafana_env "$v" 2>/dev/null && return 0
  else app_get sh "$G_ENV" "$v" && return 0; fi
  app_get ini "$G_CONF" "[$1]$2"
}
grafana_set() { # section key value why rules... : in the file, and in the environment when it is set there too
  local s=$1 k=$2 v; shift 2; v=$(grafana_var "$s" "$k")
  app_together
  app_set ini "$G_CONF" "[$s]$k" "$@"
  if [[ $APP_OS == freebsd ]]; then app_arg rc:grafana_env "$v" "$@" unset=ok
  elif [[ -f $G_ENV ]]; then app_set sh "$G_ENV" "$v" "$@" unset=ok; fi
  app_apart
}
grafana_harden() {
  local G_CONF G_ENV=/etc/default/grafana-server acct f v s dir proto port host probe=() closes=() reset="grafana-cli admin reset-admin-password"
  if [[ $APP_OS == freebsd ]]; then G_CONF=$(monitoring_rc grafana_config) || G_CONF=$(app_file "$APP_ETC/grafana/grafana.ini" "$APP_ETC/grafana.ini")
  else G_CONF=$(app_get sh "$G_ENV" CONF_FILE) || G_CONF=/etc/grafana/grafana.ini; fi
  [[ -f $G_CONF ]] || { report "$APP_TITLE: no settings file found"; return; }
  dir=${G_CONF%/*}; acct=$(monitoring_account grafana)
  [[ $APP_OS == freebsd ]] && reset="grafana cli --homepath /usr/local/share/grafana --config $G_CONF admin reset-admin-password"
  app_user "$acct" "the web server needs no root rights" own="/var/lib/grafana /var/log/grafana /var/db/grafana /var/run/grafana"

  # Without a login
  if monitoring_on "$(grafana_get auth.anonymous enabled)"; then
    if [[ $GRAFANA_ANONYMOUS == [Nn][Oo] ]]; then grafana_set auth.anonymous enabled false "GRAFANA_ANONYMOUS=no: everybody signs in" unset=ok
    else
      grafana_set auth.anonymous org_role Viewer "visitors without a login may not change anything" ok='~^(viewer|none)$' unset=ok
      [[ $GRAFANA_ANONYMOUS == [Yy]* ]] || end_warn "$APP_TITLE: everybody sees the dashboards without a login ([auth.anonymous] enabled) - when the README does not ask for that, set GRAFANA_ANONYMOUS=\"no\" and run this again"
    fi
  fi
  [[ $GRAFANA_SIGNUP == [Yy]* ]] || grafana_set users allow_sign_up false "strangers cannot make themselves an account" unset=ok
  grafana_set users allow_org_create false "users cannot open organisations of their own" unset=ok
  grafana_set users auto_assign_org_role Viewer "a new account is no administrator" ok='!~^(grafana )?admin$' unset=ok
  grafana_set users viewers_can_edit false "viewers only view" unset=ok
  grafana_set snapshots public_mode false "snapshots need a login to be made or deleted" unset=ok
  # Attacks on the login and on the browsers of the users
  grafana_set security disable_brute_force_login_protection false "guessing passwords is slowed down" unset=ok
  grafana_set security disable_username_login_protection false "guessing passwords is slowed down" unset=ok
  grafana_set security x_content_type_options true "browsers do not guess file types" unset=ok
  grafana_set security x_xss_protection true "the browser's own filter stays on" unset=ok
  grafana_set panels disable_sanitize_html false "scripts inside a panel do not run" unset=ok
  grafana_set storage allow_unsanitized_svg_upload false "no scripts inside uploaded pictures" unset=ok
  if monitoring_on "$(grafana_get security allow_embedding)"; then report "$APP_TITLE: other web sites may show it in a frame ([security] allow_embedding) - turn that off when the README has no page that does"
  else grafana_set security cookie_samesite lax "other sites cannot use a signed-in browser" ok='~^(lax|strict)$' unset=ok; fi
  proto=$(grafana_get server protocol) || proto=http
  [[ $proto == https || $proto == h2 ]] && grafana_set security cookie_secure true "the session is never sent without encryption"
  # Logging
  grafana_set log mode "console file" "events are written down" ok='~(console|file|syslog)' unset=ok
  grafana_set log level info "logins and errors are written down" ok='~^(trace|debug|info|warn|warning)$' unset=ok
  # Go's profiling pages give away memory contents
  v=$(grafana_get diagnostics profiling_enabled)
  if monitoring_on "$v"; then
    s=$(grafana_get diagnostics profiling_port) || s=6060; closes=(closes="$s")
    if [[ $APP_OS == freebsd ]]; then app_arg_drop rc:grafana_env GF_DIAGNOSTICS_PROFILING_ENABLED "no debug pages"; else app_set sh "$G_ENV" GF_DIAGNOSTICS_PROFILING_ENABLED false "no debug pages" unset=ok; fi
  fi

  # What only the README or an administrator can decide
  if monitoring_on "$(grafana_get auth.proxy enabled)" && [[ -z $(grafana_get auth.proxy whitelist) ]]; then
    end_warn "$APP_TITLE: [auth.proxy] is on without a whitelist: whoever reaches the port can sign in as any user by sending a header - set whitelist to the address of the web server in front, or enabled = false"; fi
  monitoring_on "$(grafana_get auth oauth_allow_insecure_email_lookup)" && report "$APP_TITLE: [auth] oauth_allow_insecure_email_lookup lets an outside login take over an account with the same mail address"
  v=$(grafana_get plugins allow_loading_unsigned_plugins); [[ -n ${v//[\"\' ]/} ]] && report "$APP_TITLE: plugins without a signature are loaded: $v - remove those the README does not name"
  v=$(grafana_get live allowed_origins); [[ $v == *'*'* ]] && report "$APP_TITLE: [live] allowed_origins = $v lets every web site open live connections with the user's login"
  while IFS= read -r s; do monitoring_on "$(grafana_get "$s" tls_skip_verify_insecure)" && report "$APP_TITLE: [$s] tls_skip_verify_insecure: the login server's certificate is not checked"
  done < <(sed -n -E 's/^[[:space:]]*\[(auth\.[a-z_.]+)\].*/\1/p' "$G_CONF" | sort -u)
  monitoring_on "$(grafana_get smtp skip_verify)" && report "$APP_TITLE: [smtp] skip_verify: the mail server's certificate is not checked"
  v=$(grafana_get security admin_password) && app_weak_password "$v" admin && report "$APP_TITLE: a weak administrator password is written in the settings - it is only used at the very first start; change the real one ($reset)"
  if [[ $APP_OS == linux ]]; then
    for f in /etc/systemd/system/{grafana-server,grafana}.service.d/*.conf; do
      [[ -f $f ]] && v=$(grep -E '^[[:space:]]*Environment=' "$f" | grep -oE 'GF_[A-Z0-9_]+' | sort -u | paste -sd' ' -) && [[ -n $v ]] && report "$APP_TITLE: $f sets $v, which wins over grafana.ini - check these by hand"
    done
  fi
  f=$(grafana_get auth.ldap config_file) || f=$dir/ldap.toml
  if monitoring_on "$(grafana_get auth.ldap enabled)" && [[ -f $f ]]; then
    monitoring_on "$(app_get ini "$f" '[[servers]]ssl_skip_verify')" && report "$APP_TITLE: $f: ssl_skip_verify: the LDAP server's certificate is not checked"
    grafana_ldap_all "$f" && report "$APP_TITLE: $f gives everybody in the directory the role Admin (group_dn = \"*\")"
  fi

  # Passwords in files
  for f in "$G_CONF" "$dir/ldap.toml" "$dir"/provisioning/{datasources,notifiers,alerting,plugins}/*.y*ml /var/lib/grafana/grafana.db /var/db/grafana/grafana.db; do
    [[ -f $f ]] && app_secret "$f" "$acct" "passwords and keys are in it"; done
  [[ -f $G_ENV ]] && grep -qE '^[[:space:]]*(export[[:space:]]+)?GF_[A-Z0-9_]*(PASSWORD|SECRET|TOKEN|KEY)' "$G_ENV" && app_secret "$G_ENV" root "passwords are in it"

  port=$(grafana_get server http_port) || port=3000; host=$(grafana_get server http_addr); [[ -z $host || $host == 0.0.0.0 || $host == :: ]] && host=127.0.0.1
  [[ $host == *:* && $host != \[* ]] && host="[$host]"
  [[ $proto == h2 ]] && proto=https
  [[ $proto == http* && $port =~ ^[0-9]+$ ]] && probe=(probe="app_http_ok $proto://$host:$port/login")
  app_commit wait=90 "${probe[@]}" "${closes[@]}" done="nobody changes anything without a login, login protection and log on, settings private"
  # One try a run: more would lock the account for a while.
  if (( ${#probe[@]} )) && [[ $(app_http "$proto://admin:admin@$host:$port/api/user") == 200 ]]; then
    end_warn "$APP_TITLE: the administrator still has the default password (admin/admin) - change it now in the web page (tell the administrators) or with: $reset"; fi
}
grafana_ldap_all() { awk '{ t = tolower($0); sub(/^[ \t]+/, "", t) } t ~ /^#/ { next } t ~ /^\[/ { d = "" }
  t ~ /^group_dn[ \t]*=[ \t]*["\047][*]["\047]/ { d = "*" } t ~ /^org_role[ \t]*=[ \t]*["\047]admin/ && d == "*" { f = 1 } END { exit !f }' "$1"; }

# ---------- Prometheus, node exporter, Alertmanager (options on the command line) ----------
prometheus_places() { # what-is-it -> P_ARGS: where options can stand; P_ADD: where a new one goes
  P_ARGS=(); P_ADD=""
  if [[ $APP_OS == freebsd ]]; then P_ARGS=("rc:${APP_UNIT:-$1}_args"); P_ADD=${P_ARGS[0]}; return; fi
  local f; for f in "/etc/default/$APP_UNIT" "/etc/default/$1"; do [[ -f $f ]] && { P_ARGS+=("$f:ARGS"); P_ADD=$f:ARGS; break; }; done
  P_ARGS+=(unit); [[ -n $P_ADD && $(_app_prop_get "$APP_UNIT" "[Service]ExecStart") == *'$ARGS'* ]] || P_ADD=unit
}
prometheus_opt() { local w v rc=1; for w in "${P_ARGS[@]}"; do v=$(app_arg_get "$w" "$1" 2>/dev/null) && rc=0 && break; done; printf '%s\n' "$v"; return $rc; }
prometheus_drop() { local w; for w in "${P_ARGS[@]}"; do app_arg_drop "$w" "$@"; done; }          # option why [value]
prometheus_fix() { local w; for w in "${P_ARGS[@]}"; do app_arg "$w" "$@" unset=ok; done; }           # option value why [ok=]
# prometheus_user DIR|FILE... : not root. None of the three gives root up by itself, so a unit that names no account runs as root.
prometheus_user() {
  local v; v=$(monitoring_runs_as)
  if [[ $APP_OS == freebsd ]]; then
    app_together
    [[ $v == root || $v == 0 ]] && app_do "files written as root go to $P_USER" monitoring_give - "$P_USER" "$@"
    app_user "$P_USER" "it needs no root rights"
    app_apart
  elif [[ -n $v ]]; then app_user "$P_USER" "it needs no root rights" own="$*"
  elif [[ -n $APP_UNIT && -n $(_app_unit_main "$APP_UNIT") ]] && ! monitoring_on "$(_app_prop_get "$APP_UNIT" "[Service]DynamicUser")"; then
    if ! id "$P_USER" >/dev/null 2>&1; then report "$APP_TITLE: it runs as root (its unit names no User=) and there is no account for it - make one (useradd -r $P_USER), give it the data folder and set User= in the unit"; return; fi
    app_together
    app_do "files written as root go to $P_USER" monitoring_give - "$P_USER" "$@"
    app_dropin User "$P_USER" "it needs no root rights"
    # Without Group= systemd takes the account's own group.
    [[ $(_app_prop_get "$APP_UNIT" "[Service]Group") =~ ^(root|0)$ ]] && app_dropin Group "$(id -gn "$P_USER")" "it needs no root rights"
    app_apart
  fi
}
prometheus_data() { # option -> the folder it names, when the program's data is really in it: its files change their owner
  local d; d=$(prometheus_opt "$1") || return 0; case ${d%/} in /*/*) ;; *) return 0 ;; esac
  case ${d%/} in /var/lib|/var/db|/var/log|/usr/local|/usr/local/etc) return 0 ;; esac
  [[ -e $d/wal || -e $d/chunks_head || -e $d/nflog || -e $d/silences ]] && printf '%s\n' "$d"; return 0; }
prometheus_listen() { # wanted default-port variable-of-FreeBSD : the address from config.conf, and who can reach it now
  local want=$1 cur w new old
  cur=$(prometheus_opt --web.listen-address) || cur=$(monitoring_rc "$3") || cur=:$2
  if [[ -n $want ]]; then
    if [[ ! $want =~ ^[][A-Za-z0-9.:_-]*:[0-9]+$ ]]; then report "$APP_TITLE: '$want' in config.conf is no ADDRESS:PORT - not used"
    elif [[ $want != "$cur" ]]; then
      # only this machine, while the config opens that port: the config says both (listen_stays, in red)
      monitoring_local "$want" && listen_stays "$APP_TITLE" "${want##*:}" "" "" "the config's address $want"
      old=${cur##*:}; new=${want##*:}; [[ $old == "$new" ]] || P_CLOSES=(closes="$old")
      if [[ -n $3 && $APP_OS == freebsd ]] && ! prometheus_opt --web.listen-address >/dev/null; then app_rc "$3" "$want" "the address from the README"
      else w=$P_ADD; for new in "${P_ARGS[@]}"; do app_arg_get "$new" --web.listen-address >/dev/null 2>&1 && { w=$new; break; }; done; app_arg "$w" --web.listen-address "$want" "the address from the README"; fi
      cur=$want
    fi
  fi
  P_OPEN=1; monitoring_local "$cur" && P_OPEN=0
  return 0
}
prometheus_logins() { awk '/^[ \t]*#/ { next } /^[^ \t]/ { on = ($1 == "basic_auth_users:"); next } on && /^[ \t]+[^ \t:]+:/ { n = $1; sub(/:$/, "", n); o = o (o == "" ? "" : " ") n } END { print o }' "$1"; }
prometheus_web() { # the file with the web server's TLS and logins; P_LOGIN=1 when it asks for one
  local f d; P_LOGIN=0; f=$(prometheus_opt '--web.config|--web.config.file') || return 0
  [[ $f == /* ]] || f=$1/$f; [[ -f $f ]] || return 0; d=${f%/*}
  grep -qE '^[[:space:]]*(basic_auth_users|client_auth_type):' "$f" && P_LOGIN=1
  # every name that may sign in, so a name the README does not give stands out
  d=$(prometheus_logins "$f"); [[ -n $d ]] && report "$APP_TITLE: $f: these may sign in: $d - remove a name the README does not give"; d=${f%/*}
  app_set yaml "$f" tls_server_config/min_version TLS12 "no outdated encryption" ok='~^tls1[23]$' unset=ok
  app_secret "$f" "$P_USER" "the logins are in it"
  f=$(app_get yaml "$f" tls_server_config/key_file) && { [[ $f == /* ]] || f=$d/$f; [[ -f $f ]] && app_secret "$f" "$P_USER" "the private key"; }
  return 0
}
prometheus_common() { # default-port listen-from-config rc-variable-for-it config-folder
  prometheus_listen "$2" "$1" "$3"
  prometheus_web "$4"
  prometheus_fix --log.level info "errors and warnings are written down" ok='~^(debug|info|warn)$'
}
prometheus_secret() { if grep -qE '^[^#]*(password|credentials|bearer_token|secret|api_key|api_url|auth_token|routing_key|service_key|token)[a-z_]*:[[:space:]]*[^[:space:]]' "$1"; then app_secret "$1" "$P_USER" "passwords are in it"; else app_nowrite "$1" "it names what is watched"; fi; }
prometheus_urls() { # file top-level-key -> the hosts of the url: lines below it that are not this machine
  awk -v k="$2:" '/^[ \t]*#/ { next } /^[^ \t-]/ { on = (index($0, k) == 1) } on && /url:/ { u = $0; sub(/^.*url:[ \t]*/, "", u); gsub(/["\047 \t\r]/, "", u); sub(/[?].*$/, "", u); sub(/\/\/[^\/@]*@/, "//", u); if (u !~ /\/\/(127\.|localhost|\[::1\])/) print u }' "$1"; }

# prometheus_notes FILE: what prometheus.yml (and the rule files it names) does that only the README can judge, one line
# each: alerts sent to an Alertmanager elsewhere, measured values dropped (metric_relabel_configs action drop), a target that
# may set its own labels (honor_labels: true), a job asked less often than every 5 minutes, targets read from a file outside
# the settings folder (file_sd_configs), an alert that waits an hour or more (for:) before it fires.
prometheus_dur() { awk -v d="$1" 'BEGIN { s = 0; while (match(d, /^[0-9]+(ms|[smhdwy])/)) { n = substr(d, RSTART, RLENGTH); u = n; sub(/^[0-9]+/, "", u); v = n + 0
  s += v * (u == "ms" ? 0.001 : u == "s" ? 1 : u == "m" ? 60 : u == "h" ? 3600 : u == "d" ? 86400 : u == "w" ? 604800 : 31536000); d = substr(d, RLENGTH + 1) } print int(s) }'; }
prometheus_notes() {
  local f=$1 d=${1%/*} x t r
  awk '/^[ \t]*#/ { next } /^[^ \t-]/ { top = $1 } top == "alerting:" && /targets:/ { on = 1 } top == "alerting:" && on && /["\047]?[A-Za-z0-9.:\[\]-]+:[0-9]+/ {
      l = $0; while (match(l, /[A-Za-z0-9.\[\]:-]+:[0-9]+/)) { h = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH); if (h !~ /^(127\.|localhost:|\[::1\]:)/) print h } }' "$f" |
    sort -u | paste -sd' ' - | while read -r x; do [[ -n $x ]] && echo "alerts go to $x (alerting) - keep only the Alertmanager the README names"; done
  awk '/^[ \t]*#/ { next } /job_name:/ { j = $0; sub(/.*job_name:[ \t]*/, "", j); gsub(/["\047]/, "", j); mr = 0 }
    /metric_relabel_configs:/ { mr = 1 } mr && /action:[ \t]*["\047]?(drop|labeldrop)/ { print "job " j ": measured values are thrown away (metric_relabel_configs, action drop) - keep only what the README wants" }
    /honor_labels:[ \t]*true/ { print "job " j ": its targets may set their own labels (honor_labels: true) - they can pass for another job or machine" }
    j != "" && /^[ \t]+scrape_interval:/ { v = $0; sub(/.*scrape_interval:[ \t]*/, "", v); gsub(/["\047 ]/, "", v); print "I\t" j "\t" v }' "$f" |
    while IFS=$'\t' read -r x t r; do
      if [[ $x == I ]]; then (( $(prometheus_dur "$r") > 300 )) && echo "job $t is asked only every $r (scrape_interval) - compare with the README"; else echo "$x"; fi
    done
  while read -r x; do
    [[ $x == /* ]] || x=$d/$x; [[ $x == "$d"/* ]] || echo "targets come from $x, outside ${d} (file_sd_configs) - whoever writes there chooses what is watched"
  done < <(awk '/^[ \t]*#/ { next } /file_sd_configs:/ { on = 1; next } on && /files:/ { next } on && /^[ \t]*-[ \t]*["\047]?[^ \t:]+["\047]?[ \t]*$/ { v = $0; sub(/^[ \t]*-[ \t]*/, "", v); gsub(/["\047 ]/, "", v); print v; next } on && !/^[ \t]*-/ { on = 0 }' "$f")
  while read -r x; do
    [[ $x == /* ]] || x=$d/$x
    for r in $x; do [[ -f $r ]] || continue
      while read -r t; do (( $(prometheus_dur "$t") >= 3600 )) && echo "$r: an alert waits $t before it fires (for:) - compare with the README"; done < <(sed -nE 's/^[[:space:]]*for:[[:space:]]*["'\'']?([0-9a-z]+).*/\1/p' "$r")
    done
  done < <(awk '/^[ \t]*#/ { next } /^[^ \t-]/ { on = ($1 == "rule_files:") ; next } on && /^[ \t]*-/ { v = $0; sub(/^[ \t]*-[ \t]*/, "", v); gsub(/["\047 ]/, "", v); print v }' "$f")
  return 0
}
prometheus_harden() {
  local P_ARGS P_ADD P_CLOSES=() P_OPEN P_LOGIN P_USER conf v tool=()
  prometheus_places prometheus; P_USER=$(monitoring_account prometheus)
  conf=$(prometheus_opt --config.file) || conf=$(monitoring_rc prometheus_config) || conf=$(app_file "$APP_ETC/prometheus/prometheus.yml" "$APP_ETC/prometheus.yml")
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file found"; return; }
  # shellcheck disable=SC2046
  prometheus_user /var/lib/prometheus /var/db/prometheus $(prometheus_data --storage.tsdb.path)
  # Both are off unless somebody asked for them, and neither asks for a login.
  prometheus_drop --web.enable-admin-api "anyone could delete the stored data"
  prometheus_drop --web.enable-lifecycle "anyone could stop the server"
  prometheus_common 9090 "$PROMETHEUS_LISTEN" "" "${conf%/*}"
  app_rc prometheus_loglevel info "errors and warnings are written down" ok='~^(debug|info|warn)$' unset=ok
  app_rc prometheus_syslog_output_enable YES "its messages are kept" unset=ok
  { prometheus_opt --web.enable-remote-write-receiver >/dev/null || [[ $(prometheus_opt --enable-feature) == *remote-write-receiver* ]]; } &&
    report "$APP_TITLE: other machines may send it data (remote write receiver), without a login - turn it off when the README names none"
  prometheus_secret "$conf"
  v=$(grep -cE '^[^#]*insecure_skip_verify:[[:space:]]*["'\'']?true' "$conf"); (( v )) && report "$APP_TITLE: $conf: certificates are not checked in $v place(s) (insecure_skip_verify: true)"
  v=$(prometheus_urls "$conf" remote_write | sort -u | paste -sd' ' -); [[ -n $v ]] && report "$APP_TITLE: it sends everything it stores to $v (remote_write) - remove what the README does not name"
  while IFS= read -r v; do report "$APP_TITLE: $conf: $v"; done < <(prometheus_notes "$conf")
  (( P_OPEN && ! P_LOGIN )) && report "$APP_TITLE: everyone who reaches its port can read all it stores, without a login - PROMETHEUS_LISTEN=\"127.0.0.1:9090\" when only this machine (Grafana here) needs it, else let the firewall admit only the README's machines"
  command -v promtool >/dev/null && tool=(check="promtool check config $conf")
  app_commit "${tool[@]}" "${P_CLOSES[@]}" done="no delete or stop over the web, own account, log on"
}
prometheus_node_exporter_harden() {
  local P_ARGS P_ADD P_CLOSES=() P_OPEN P_LOGIN P_USER d
  prometheus_places prometheus-node-exporter
  if [[ $APP_OS == freebsd ]]; then P_USER=$(monitoring_account nobody); else P_USER=$(monitoring_account node_exporter prometheus); fi
  prometheus_user
  prometheus_common 9100 "$NODE_EXPORTER_LISTEN" node_exporter_listen_address "$APP_ETC/prometheus"
  d=$(prometheus_opt --collector.textfile.directory) || d=$(monitoring_rc node_exporter_textfile_dir)
  [[ -n $d && -d $d && $(_app_fmode "$d") == *[2367] ]] && report "$APP_TITLE: everybody can write in $d, and what lies there is served as measured values"
  (( P_OPEN && ! P_LOGIN )) && info "$APP_TITLE: everyone who reaches its port can read figures about this machine; NODE_EXPORTER_LISTEN=\"127.0.0.1:9100\" when Prometheus runs here, else let the firewall admit only the Prometheus server"
  app_commit "${P_CLOSES[@]}" done="own account, log on"
}
prometheus_alertmanager_harden() {
  local P_ARGS P_ADD P_CLOSES=() P_OPEN P_LOGIN P_USER conf v tool=()
  prometheus_places prometheus-alertmanager; P_USER=$(monitoring_account alertmanager prometheus)
  conf=$(prometheus_opt --config.file) || conf=$(monitoring_rc alertmanager_config) || conf=$(app_file "$APP_ETC/prometheus/alertmanager.yml" "$APP_ETC/alertmanager/alertmanager.yml" "$APP_ETC/alertmanager.yml")
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file found"; return; }
  v=$(monitoring_rc alertmanager_log_file) || v=/var/log/alertmanager.log
  # shellcheck disable=SC2046
  prometheus_user /var/lib/prometheus/alertmanager /var/lib/alertmanager /var/db/alertmanager "$v" $(prometheus_data --storage.path)
  prometheus_common 9093 "$ALERTMANAGER_LISTEN" "" "${conf%/*}"
  prometheus_secret "$conf"
  [[ $(app_get yaml "$conf" global/smtp_require_tls) == false ]] && report "$APP_TITLE: $conf: mail, its password included, may leave without encryption (smtp_require_tls: false) - fine only for a mail server on this machine"
  v=$(grep -cE '^[^#]*insecure_skip_verify:[[:space:]]*["'\'']?true' "$conf"); (( v )) && report "$APP_TITLE: $conf: certificates are not checked in $v place(s) (insecure_skip_verify: true)"
  v=$(prometheus_urls "$conf" receivers | sort -u | paste -sd' ' -); [[ -n $v ]] && info "$APP_TITLE: alerts are sent to $v - remove what the README does not name"
  prometheus_opt --cluster.peer >/dev/null || prometheus_opt --cluster.listen-address >/dev/null ||
    info "$APP_TITLE: it also listens on port 9094 for other Alertmanagers; --cluster.listen-address= (empty) closes that when the README has only this one"
  (( P_OPEN && ! P_LOGIN )) && report "$APP_TITLE: everyone who reaches its port can silence alerts, without a login - ALERTMANAGER_LISTEN=\"127.0.0.1:9093\" when only this machine needs it, else let the firewall admit only the README's machines"
  command -v amtool >/dev/null && tool=(check="amtool check-config $conf")
  app_commit "${tool[@]}" "${P_CLOSES[@]}" done="own account, log on"
}

# ---------- Nagios Core 4 (nagios.cfg, cgi.cfg, resource.cfg, objects) ----------
nagios4_objects() { # nagios.cfg -> every file it reads
  local f; printf '%s\n' "$1"
  while IFS= read -r f; do if [[ -d $f ]]; then find -L "$f" -name '*.cfg' -type f 2>/dev/null; elif [[ -f $f ]]; then printf '%s\n' "$f"; fi
  done < <(sed -n -E 's/^[[:space:]]*(cfg_dir|cfg_file|resource_file)[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\2/p' "$1")
}
nagios4_web() { # -> N_WEB: login (every page asks for one), open, none (no web server settings found); N_USERS: the file with the logins
  local f r; N_WEB=none; N_USERS=""
  for f in /etc/apache2/{conf-enabled,sites-enabled}/* /usr/local/etc/apache24/httpd.conf /usr/local/etc/apache24/{Includes,extra}/*.conf /etc/nginx/{conf.d,sites-enabled}/* /usr/local/etc/nginx/*.conf; do
    [[ -f $f ]] && grep -qi nagios "$f" || continue
    # A block for the CGI programs counts, not a <Files> inside it: that covers one page. "Require ip" beside
    # "Require valid-user" lets in either, unless RequireAll is around them. A block without any Require says nothing.
    r=$(awk '{ t = tolower($0); sub(/^[ \t]+/, "", t) } t ~ /^#/ { next }
      t ~ /^<(directory|location)/ { inb = (t ~ /nagios/); if (inb) { b++; l = o = a = 0 } next }
      t ~ /^<\/(directory|location)/ { if (inb) { if (l && (!o || a)) L++; else if (o) O++ } inb = 0; next }
      t ~ /^<files/ { sub_ = 1 } t ~ /^<\/files/ { sub_ = 0 } t ~ /^<requireall/ { a = 1 }
      inb && !sub_ && t ~ /^require[ \t]+(valid-user|user|group|ldap)/ { l = 1 } inb && !sub_ && (t ~ /^require[ \t]+(all[ \t]+granted|ip|host|local)/ || t ~ /^allow[ \t]+from/) { o = 1 }
      t ~ /^auth_basic[ \t]/ && t !~ /off;/ { L++ } t ~ /^auth(userfile|_basic_user_file)[ \t]/ { u = $0; sub(/^[ \t]*[^ \t]+[ \t]+/, "", u); gsub(/[";\r]/, "", u); U = u }
      END { print (L && !O ? "login" : "open") "\t" U }' "$f")
    [[ ${r%%$'\t'*} == login && $N_WEB != open ]] && N_WEB=login; [[ ${r%%$'\t'*} == open ]] && N_WEB=open
    [[ -n ${r#*$'\t'} ]] && N_USERS=${r#*$'\t'}
  done
}
nagios4_weak_logins() { # file of htdigest or htpasswd -> the names whose password is a well-known one
  local n a b w; [[ -f $1 ]] && command -v openssl >/dev/null || return 0
  while IFS=: read -r n a b; do
    [[ -n $n && $n != \#* ]] || continue
    for w in nagios nagiosadmin admin password changeme "$n" "${n}123"; do
      if [[ -n $b ]]; then [[ $(printf '%s:%s:%s' "$n" "$a" "$w" | openssl dgst -md5 | sed 's/^.*[= ]//') == "$b" ]] || continue
      elif [[ $a == '$apr1$'* ]]; then [[ $(openssl passwd -apr1 -salt "$(cut -d'$' -f3 <<<"$a")" "$w" 2>/dev/null) == "$a" ]] || continue
      elif [[ $a == '{SHA}'* ]]; then [[ $(printf %s "$w" | openssl dgst -sha1 -binary | openssl base64) == "${a#'{SHA}'}" ]] || continue
      else continue; fi
      printf '%s\n' "$n"; break
    done
  done <"$1"
}
nagios4_nostar() { # list -> without "*", nagiosadmin when nobody is left
  local l; l=$(tr ',' '\n' <<<"$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -vxF '*' | grep . | paste -sd, -); echo "${l:-nagiosadmin}"; }
nagios4_harden() {
  local conf cgi web=www-data acct bin f k v u N_WEB N_USERS dirs
  [[ $APP_OS == freebsd ]] && { web=www; conf=$(monitoring_rc nagios_configfile) || conf=""; }
  [[ -f ${conf:-} ]] || conf=$(app_file "$APP_ETC/nagios4/nagios.cfg" "$APP_ETC/nagios/nagios.cfg" /usr/local/nagios/etc/nagios.cfg) || { report "$APP_TITLE: no settings file found"; return; }
  cgi=${conf%/*}/cgi.cfg; bin=nagios4; command -v nagios4 >/dev/null || bin=nagios
  dirs="/var/lib/nagios4 /var/log/nagios4 /var/spool/nagios"

  v=$(app_get eq "$conf" nagios_user); acct=$(monitoring_account "$v" nagios)
  app_together
  app_set eq "$conf" nagios_user "$acct" "the checks need no root rights" ok='!~^(root|0)$' unset=ok
  app_set eq "$conf" nagios_group "$(id -gn "$acct" 2>/dev/null || echo "$acct")" "the checks need no root rights" ok='!~^(root|wheel|0)$' unset=ok
  [[ $v == root || $v == 0 ]] && app_do "files written as root go back to $acct" monitoring_give - "$acct" $dirs
  app_apart
  app_user "$acct" "the checks need no root rights" own="$dirs"
  # Output of a check goes into shell commands (notifications); these characters would run commands there.
  app_set eq "$conf" illegal_macro_output_chars '`~$&|'\''"<>' "the output of a check cannot run commands" ok='~[`].*[$].*[&].*[|]'
  app_set eq "$conf" daemon_dumps_core 0 "no memory contents on the disk" unset=ok
  app_set eq "$conf" debug_level 0 "no debug file: passwords in commands end up in it" unset=ok
  for k in log_notifications log_external_commands log_event_handlers log_passive_checks; do app_set eq "$conf" $k 1 "events are written down" unset=ok; done
  app_set eq "$conf" log_file "$([[ $APP_OS == freebsd ]] && echo /var/spool/nagios/nagios.log || echo "/var/log/$bin/nagios.log")" "a log is kept" ok='!~^/dev/null$' unset=ok
  f=$(app_get eq "$conf" resource_file) || f=${conf%/*}/resource.cfg
  app_secret "$f" "$acct" "passwords for the checks are in it"

  k='$''USER1$'; u=$(app_get eq "$f" "$k") || u=/usr/lib/nagios/plugins   # the folder of the checks
  while IFS= read -r f; do
    app_nowrite "$f" "its commands run with the rights of $acct"
    while IFS= read -r v; do monitoring_foreign "${v//"$k"/$u}" && report "$APP_TITLE: $f runs $REPLY, which came with no package - look at it, and remove the command when the README does not need it"
    done < <(sed -n -E 's/^[[:space:]]*(command_line|broker_module)[[:space:]=]+(.*)/\2/p' "$f")
  done < <(nagios4_objects "$conf" | sort -u)

  if [[ -f $cgi ]]; then
    nagios4_web
    app_nowrite "$cgi" "it says who may give commands"
    app_set eq "$cgi" escape_html_tags 1 "the output of a check cannot run scripts in the browser"
    app_set eq "$cgi" lock_author_names 1 "nobody writes comments in another name" unset=ok
    for k in system_information configuration_information system_commands all_service_commands all_host_commands; do
      v=$(app_get eq "$cgi" authorized_for_$k) && [[ ,${v// /}, == *,\*,* ]] && app_set eq "$cgi" authorized_for_$k "$(nagios4_nostar "$v")" "not every login is an administrator"; done
    v=$(app_get eq "$cgi" default_user_name); u=$(app_get eq "$cgi" use_authentication) || u=1
    if [[ $N_WEB == login && -s ${N_USERS:-/nonexistent} ]]; then
      app_set eq "$cgi" use_authentication 1 "the web pages look at who signed in"
      app_drop eq "$cgi" default_user_name "nobody is let in without a login"
    else
      [[ $u == 0 ]] && end_warn "$APP_TITLE: $cgi: use_authentication=0, every visitor of the web pages sees everything. To change it: let the web server ask for a login on all Nagios pages (AuthUserFile, Require valid-user in place of Require ip or all granted), then run this again: it sets use_authentication=1 by itself"
      [[ -n $v ]] && end_warn "$APP_TITLE: $cgi: default_user_name=$v: every visitor counts as '$v' without a login - put a # before it once the web server asks for one"
    fi
    for f in "$N_USERS" "${conf%/*}"/htdigest.users "${conf%/*}"/htpasswd.users; do
      [[ -f $f ]] || continue; app_secret "$f" "$web" "the logins are in it"
      v=$(nagios4_weak_logins "$f" | sort -u | paste -sd' ' -); [[ -n $v ]] && end_warn "$APP_TITLE: a well-known password in $f for: $v - set a long one (htdigest or htpasswd; tell the users)"
      [[ $f == "$N_USERS" ]] && break
    done
  fi
  app_commit check="$bin -v $conf" done="own account, safe macros, log on, settings private"
}

# ---------- Zabbix ----------
zabbix_conf() { # program -> its settings file, "$APP_ETC/zabbix7/..." on FreeBSD
  local f; f=$(monitoring_rc "$1_config") && [[ -f $f ]] && { echo "$f"; return 0; }
  app_file "$APP_ETC/zabbix/$1.conf" "$APP_ETC"/zabbix[0-9]*/"$1.conf" "/usr/local/etc/$1.conf"; }
zabbix_layers() { # file: it and what its Include lines name (a file, a folder or a pattern)
  local l f more=()
  while IFS= read -r l; do
    [[ $l == /* ]] || l=${1%/*}/${l#./}; [[ -d $l ]] && l=${l%/}/*
    for f in $l; do [[ -f $f ]] && more+=("$f"); done
  done < <(sed -n -E 's/^Include[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$/\1/p' "$1")
  app_layers "$1" "${more[@]}"
}
zabbix_check() { # program file: 7.0 can test its settings; an older agent answers one question, which reads them too
  if "$1" --help 2>&1 | grep -q -- '--test-config'; then "$1" -T -c "$2"; elif [[ $1 == zabbix_agent* ]]; then "$1" -c "$2" -t agent.ping; else return 0; fi; }
zabbix_common() { # what the server, the proxy and the agents share
  local v f k acct logs="/var/log/zabbix /var/log/zabbix-server /var/log/zabbix-agent /var/log/zabbix-proxy"
  v=$(app_get eq @ User); acct=$(monitoring_account "$v" zabbix); k=$(app_get eq @ AllowRoot)
  app_together
  app_set eq @ AllowRoot 0 "it needs no root rights" unset=ok
  app_set eq @ User "$acct" "it needs no root rights" ok='!~^(root|0)$' unset=ok
  [[ $k == 1 || $v == root ]] && app_do "files written as root go back to $acct" monitoring_give - "$acct" $logs /run/zabbix /var/run/zabbix
  app_apart
  app_user "$acct" "it needs no root rights" own="$logs /run/zabbix"
  app_set eq @ DebugLevel 3 "errors and warnings are written down, no debug output" ok='~^[23]$' unset=ok
  k=/var/log/$APP_KEY; [[ $APP_OS == linux && -d $k ]] || k=/var/log/zabbix
  app_set eq @ LogFile "$k/${bin:-$APP_KEY}.log" "a log is kept" ok='!~^/dev/null$' unset=ok
  app_drop eq @ TLSCipherAll "allows weak ciphers" if='(^|:)[+]?(all|null|enull|anull|export|low|rc4|des|3des|md5)'
  app_drop eq @ TLSCipherCert "allows weak ciphers" if='(^|:)[+]?(all|null|enull|anull|export|low|rc4|des|3des|md5)'
  app_drop eq @ TLSCipherPSK "allows weak ciphers" if='(^|:)[+]?(all|null|enull|anull|export|low|rc4|des|3des|md5)'
  for f in "${_APP_LAYERS[@]}"; do app_secret "$f" "$acct" "passwords and keys are named in it"; done
  for k in TLSPSKFile TLSKeyFile DBTLSKeyFile; do f=$(app_get eq @ $k) && [[ -f $f ]] && app_secret "$f" "$acct" "a secret key"; done
  while IFS= read -r v; do k=$(app_get eq @ LoadModulePath); [[ $v == /* ]] || v=${k:-/usr/lib/zabbix/modules}/$v
    [[ -f $v ]] && ! is_pkg_file "$v" && report "$APP_TITLE: it loads the module $v, which came with no package"
  done < <(sed -n -E 's/^LoadModule[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "${_APP_LAYERS[@]}")
}
zabbix_daemon_harden() {
  local bin=${APP_KEY//-/_} conf f d v
  conf=$(zabbix_conf "$bin") || { report "$APP_TITLE: no settings file found"; return; }
  zabbix_layers "$conf"
  zabbix_common
  app_set eq @ StatsAllowedIP 127.0.0.1 "its inner figures are not for everybody" ok='!~(^|[, ])(0[.]0[.]0[.]0(/0)?|::/0)' unset=ok
  [[ $ZABBIX_REMOTE_COMMANDS == [Yy]* ]] || app_set eq @ EnableGlobalScripts 0 "the web pages run no commands on this server" unset=ok
  [[ $ZABBIX_REMOTE_COMMANDS == [Yy]* ]] || app_set eq @ EnableRemoteCommands 0 "no commands from outside" unset=ok
  [[ $(app_get eq @ EnableRemoteCommands) == 1 ]] && app_set eq @ LogRemoteCommands 1 "commands that are run are written down"
  # Scripts in these folders run with the server's rights; others must not change them.
  for d in "$(app_get eq @ AlertScriptsPath)" "$(app_get eq @ ExternalScripts)"; do [[ -d $d ]] && for f in "$d"/*; do [[ -f $f ]] && app_nowrite "$f" "the server runs it"; done; done
  v=$(app_get eq @ DBPassword) || v=""
  if [[ -z $v ]]; then info "$APP_TITLE: no database password (DBPassword) - fine only when the database lets the account zabbix in by its name"
  elif app_weak_password "$v" zabbix "$(app_get eq @ DBUser)"; then report "$APP_TITLE: weak database password (DBPassword in $conf) - change it in the database, here and in the web pages' zabbix.conf.php together"; fi
  [[ $(app_get eq @ DBUser) == root ]] && report "$APP_TITLE: it uses the database's administrator account (DBUser=root) - give it one of its own"
  app_commit check="zabbix_check $bin $conf" wait=40 done="own account, log on, settings private"
  [[ $APP_KEY == zabbix-server ]] && zabbix_logins
}
zabbix_sql() { # statement -> its answer, from the server's database when that is on this machine and root may read it
  local n h; n=$(app_get eq @ DBName) || n=zabbix; h=$(app_get eq @ DBHost) || h=localhost
  [[ $n =~ ^[A-Za-z0-9_]+$ && ( -z $h || $h == localhost || $h == 127.0.0.1 ) ]] || return 1
  { command -v mysql >/dev/null && timeout 10 mysql -N -B "$n" -e "$1" </dev/null 2>/dev/null; } ||
    { id postgres >/dev/null 2>&1 && command -v psql >/dev/null && ( cd / && timeout 10 su -m postgres -c "psql -At -d $n -c \"$1\"" </dev/null 2>/dev/null ); }
}
zabbix_logins() { # the shipped password of the web administrator, and visitors without a login
  local n
  n=$(zabbix_sql "select count(*) from users where passwd in ('\$2y\$10\$92nDno4n0Zm7Ej7Jfsz8WukBfgSS/U0QkIuu8WkJPihXBb2A1UrEK','5fce1b3e34b520afeffb37ce08c7cd66')") || { info "$APP_TITLE: its database could not be read here; check by hand that the web user Admin no longer has the password 'zabbix'"; return 0; }
  [[ $n =~ ^[1-9] ]] && end_warn "$APP_TITLE: a web user still has the shipped password ('zabbix', user Admin) - change it in the web pages (Users) and tell the administrators"
  # guest is shipped in the group of disabled accounts (users_status 1).
  n=$(zabbix_sql "select count(*) from users_groups a join users_groups b on a.userid = b.userid join usrgrp g on g.usrgrpid = b.usrgrpid join usrgrp h on h.usrgrpid = a.usrgrpid where h.name = 'Guests' and g.users_status = 1") || return 0
  [[ $n == 0 && $(zabbix_sql "select count(*) from users_groups a join usrgrp h on h.usrgrpid = a.usrgrpid where h.name = 'Guests'") =~ ^[1-9] ]] && report "$APP_TITLE: visitors without a login are let in as 'guest' - put guest into the group Disabled when the README does not ask for that"
  return 0
}
zabbix_agent_harden() {
  local bin=${APP_KEY//-/_} conf v l f closes=()
  [[ $bin == zabbix_agent ]] && bin=zabbix_agentd
  conf=$(zabbix_conf "$bin") || { report "$APP_TITLE: no settings file found"; return; }
  zabbix_layers "$conf"
  zabbix_common
  if [[ $ZABBIX_REMOTE_COMMANDS == [Yy]* ]]; then
    if [[ $bin == zabbix_agent2 ]]; then app_set eq @ Plugins.SystemRun.LogRemoteCommands 1 "commands that are run are written down" ok='~^1$'
    else app_set eq @ LogRemoteCommands 1 "commands that are run are written down"; fi
  else
    app_set eq @ EnableRemoteCommands 0 "the server runs no commands of its choice here" unset=ok
    app_drop eq @ AllowKey "the server runs no commands of its choice here" if='^([*]|system[.](run|[*])(\[["]?[*].*)?)$'
  fi
  app_set eq @ UnsafeUserParameters 0 "a question cannot carry shell commands" unset=ok
  # A parameter that starts with what the caller sent is a remote shell under another name.
  for f in "${_APP_LAYERS[@]}"; do app_off "$f" '^[ \t]*userparameter[ \t]*=[^,]*,[ \t]*(eval[ \t]+|([^ ]*/)?(ba|da|k|z)?sh[ \t]+-c[ \t]+)?["'\'']?[$][1-9*@]' "runs whatever the caller sends"; done
  while IFS= read -r l; do monitoring_foreign "$l" && report "$APP_TITLE: a UserParameter runs $REPLY, which came with no package - look at it, and remove the line when the README does not need it"
  done < <(sed -n -E 's/^UserParameter[[:space:]]*=[^,]*,(.*)/\1/p' "${_APP_LAYERS[@]}")
  if v=$(app_get eq @ StatusPort) && [[ -n $v ]]; then app_drop eq @ StatusPort "a status page for everybody"; closes=(closes="$v"); fi
  if [[ -n $ZABBIX_SERVER ]]; then v=$ZABBIX_SERVER; [[ ,${v// /}, == *,127.0.0.1,* ]] || v=127.0.0.1,$v; app_set eq @ Server "$v" "only the README's server may ask" ok="~^${ZABBIX_SERVER//./[.]}\$"
  elif [[ $(app_get eq @ Server) =~ (^|[, ])(0\.0\.0\.0(/0)?|::/0)($|[, ]) ]]; then
    end_warn "$APP_TITLE: every machine may ask it (Server=$(app_get eq @ Server)) - set ZABBIX_SERVER to the address of the README's Zabbix server and run this again"; fi
  app_commit check="zabbix_check $bin $conf" "${closes[@]}" done="no commands from outside, own account, settings private"
}
zabbix_frontend_harden() {
  local f acct=www-data v x pools='/etc/php/*/fpm/pool.d/*.conf'; [[ $APP_OS == freebsd ]] && { acct=www; pools='/usr/local/etc/php-fpm.d/*.conf'; }
  for f in /etc/zabbix/web/zabbix.conf.php /etc/zabbix/zabbix.conf.php /usr/share/zabbix/conf/zabbix.conf.php /usr/local/www/zabbix*/conf/zabbix.conf.php; do
    [[ -f $f ]] || continue
    # PHP-FPM may run the pages under another account, which would lose the file.
    x=$(sed -n -E 's/^[[:space:]]*user[[:space:]]*=[[:space:]]*([^[:space:];]+).*/\1/p' $pools 2>/dev/null | sort -u | grep -vxF "$acct" | paste -sd' ' -)
    if [[ -n $x && $(_app_fmode "$f") == *[4-7] ]]; then report "$APP_TITLE: everybody can read $f, the database password is in it; PHP also runs as $x, so give it by hand to the account of the Zabbix pages (mode 640)"
    else app_secret "$f" "$acct" "the database password is in it"; fi
    v=$(app_get php "$f" "\$DB['PASSWORD']") && [[ -n $v ]] && app_weak_password "$v" zabbix && report "$APP_TITLE: weak database password in $f - change it in the database, here and in zabbix_server.conf together"
    [[ $(app_get php "$f" "\$DB['USER']") == root ]] && report "$APP_TITLE: $f uses the database's administrator account (root) - give the pages one of their own"
    break
  done
  app_commit how=none done="its settings are private"
}

# ---------- Icinga 2 (its own language: object TYPE "name" { key = value }) ----------
# icinga2_dsl FILE list TYPE: the names of these objects.
# icinga2_dsl FILE get|set|drop TYPE KEY [VALUE] [REGEX]: get prints "object name<TAB>value"; set and drop print the whole file,
# with KEY of every object of TYPE changed unless its value (lower case, no quotes) matches REGEX, or with "!REGEX" only when it does. A missing key stays missing.
icinga2_dsl() {
  _IO=$2 _IT=$3 _IK=${4:-} _IV=${5:-} _IR=${6:-} LC_ALL=C awk '
    function str(p,   c) { for (p++; p <= n; p++) { c = substr(S, p, 1); if (c == "\\") p++; else if (c == "\"") return p } return n }
    function valend(p,   c, b) { for (b = 0; p <= n; p++) { c = substr(S, p, 1)
        if (c == "\"") { p = str(p); continue } if (c ~ /[\[{(]/) { b++; continue }
        if (c ~ /[\]})]/) { if (!b) return p; b--; continue }
        if (!b && (c == "\n" || c == ";" || c == "#" || substr(S, p, 2) == "//" || substr(S, p, 2) == "/*")) return p } return n }
    function bare(v) { gsub(/^"|"$/, "", v); return v }
    { S = S $0 "\n" }
    END { n = length(S); T = ENVIRON["_IT"]; K = ENVIRON["_IK"]; O = ENVIRON["_IO"]; R = ENVIRON["_IR"]; NOT = sub(/^!/, "", R); st = 1; last = 1
      for (i = 1; i <= n; i++) { c = substr(S, i, 1); c2 = substr(S, i, 2)
        if (substr(S, i, 3) == "{{{") { j = index(substr(S, i), "}}}"); if (!j) { bad = 1; break } i += j + 1; st = 0; continue }
        if (c2 == "//" || c == "#") { i += index(substr(S, i), "\n") - 2; continue }
        if (c2 == "/*") { j = index(substr(S, i + 2), "*/"); if (!j) { bad = 1; break } i += j + 2; continue }
        if (c == "\"") { i = str(i); st = 0; continue }
        if (c == "{") { d++; if (hdr) { obj = d; hdr = 0 } st = 1; continue }
        if (c == "}") { if (d == obj) obj = 0; d--; st = 1; continue }
        if (c == "[" || c == "(") b++; if (c == "]" || c == ")") b--
        if (c == "\n" || c == ";") { st = 1; continue }
        if (c ~ /[ \t\r]/) continue
        if (st && !b && c ~ /[A-Za-z_]/) { r = substr(S, i, 400); match(r, /^[A-Za-z_][A-Za-z0-9_]*/); w = substr(r, 1, RLENGTH); wl = RLENGTH
          if (!d && w == "object") { split(r, h, /[ \t{]+/); if (h[2] == T) { hdr = 1; name = bare(h[3]); if (O == "list") print name } }
          else if (obj && d == obj && w == K && match(substr(r, wl + 1), /^[ \t]*=[ \t]*/)) {
            v0 = i + wl + RLENGTH; v1 = valend(v0); while (v1 > v0 && substr(S, v1 - 1, 1) ~ /[ \t\r]/) v1--
            v = bare(substr(S, v0, v1 - v0))
            if (O == "get") print name "\t" v
            else if (NOT ? (tolower(v) ~ R) : (tolower(v) !~ R)) {
              if (O == "set") { out = out substr(S, last, v0 - last) ENVIRON["_IV"]; last = v1 }
              else { out = out substr(S, last, i - last) "/* disabled by cp scripts: " substr(S, i, v1 - i) " */"; last = v1 } }
            i = v1 - 1; st = 0; continue }
          i += wl - 1 }
        st = 0 }
      if (O == "get" || O == "list") exit; if (bad || d) exit 3; printf "%s", out substr(S, last) }' "$1"
}
icinga2_const() { sed -n -E 's/^[[:space:]]*const[[:space:]]+'"$2"'[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' "$1" | tail -1; }
icinga2_feature_off() { rm -f -- "$1/features-enabled/$2.conf"; }
icinga2_feature_on()  { ln -s "../features-available/$2.conf" "$1/features-enabled/$2.conf"; }
icinga2_harden() {
  local conf dir acct f v n u files=() loggers="" ends=0
  conf=$(monitoring_rc icinga2_configfile) || conf=$APP_ETC/icinga2/icinga2.conf
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file found"; return; }
  dir=${conf%/*}; acct=nagios; [[ $APP_OS == freebsd ]] && acct=icinga; id "$acct" >/dev/null 2>&1 || acct=$(id icinga >/dev/null 2>&1 && echo icinga || echo nagios)
  v=$(app_get sh /etc/default/icinga2 ICINGA2_USER) || v=""; acct=$(monitoring_account "$v" "$acct")
  files=("$conf"); for f in "$dir"/{constants,zones,init}.conf "$dir"/features-enabled/*.conf; do [[ -f $f ]] && files+=("$f"); done
  while IFS= read -r f; do files+=("$f"); done < <(find "$dir/conf.d" "$dir/zones.d" -name '*.conf' -type f 2>/dev/null | sort)

  if [[ $APP_OS == linux && $v == root ]]; then
    app_together
    app_set sh /etc/default/icinga2 ICINGA2_USER "$acct" "the checks need no root rights"
    app_set sh /etc/default/icinga2 ICINGA2_GROUP "$(id -gn "$acct" 2>/dev/null || echo "$acct")" "the checks need no root rights" ok='!~^root$' unset=ok
    app_do "files written as root go back to $acct" monitoring_give - "$acct" /var/lib/icinga2 /var/log/icinga2 /var/cache/icinga2 /var/spool/icinga2 /run/icinga2
    app_apart
  fi
  app_user "$acct" "the checks need no root rights" own="/var/lib/icinga2 /var/log/icinga2 /var/cache/icinga2 /var/spool/icinga2"

  for f in "${files[@]}"; do ends=$((ends + $(icinga2_dsl "$f" list Endpoint | wc -l))); done
  for f in "${files[@]}"; do
    app_edit "$f" "no outdated encryption" icinga2_dsl set ApiListener tls_protocolmin '"TLSv1.2"' '^tlsv1[.][23]$'
    app_edit "$f" "the list allows weak ciphers, the built-in one does not" icinga2_dsl drop ApiListener cipher_list "" '!(^|:)[+]?(all|null|enull|anull|export|low|rc4|des|3des|md5|default)'
    app_edit "$f" "pages of every web site could use the API with a user's login" icinga2_dsl drop ApiListener access_control_allow_origin "" '![*]'
    # Orders from another Icinga server; without a second endpoint there is nobody who may give them.
    for n in accept_commands accept_config; do
      if (( ends <= 1 )); then app_edit "$f" "there is no other Icinga server it could take orders from" icinga2_dsl set ApiListener $n false '^false$'
      elif [[ $(icinga2_dsl "$f" get ApiListener $n | cut -f2) == true ]]; then info "$APP_TITLE: $f: $n = true: the other Icinga servers in zones.conf may give orders here - right for an agent or satellite, remove it on a master"; fi
    done
    app_edit "$f" "events are written down" icinga2_dsl set FileLogger severity '"information"' '^(debug|notice|information)$'
    [[ $f == */features-enabled/debuglog.conf ]] || loggers+=$(for n in FileLogger SyslogLogger JournaldLogger; do icinga2_dsl "$f" list $n; done)
    while IFS=$'\t' read -r u v; do app_weak_password "$v" "$u" icinga icingaweb2 && end_warn "$APP_TITLE: the API user '$u' has a weak password in $f - choose a long one, here and in what uses it (Icinga Web)"
    done < <(icinga2_dsl "$f" get ApiUser password)
    for n in IdoMysqlConnection IdoPgsqlConnection; do while IFS=$'\t' read -r u v; do app_weak_password "$v" icinga icinga2 && report "$APP_TITLE: weak database password in $f - change it in the database, here and in Icinga Web together"; done < <(icinga2_dsl "$f" get $n password); done
    while IFS=$'\t' read -r u v; do [[ -n $v ]] && ! monitoring_local "$v" && [[ $(icinga2_dsl "$f" get LivestatusListener socket_type | cut -f2) == tcp ]] && end_warn "$APP_TITLE: $f: Livestatus answers and takes commands on $v without a login - bind it to 127.0.0.1 or use its unix socket when the README allows"
    done < <(icinga2_dsl "$f" get LivestatusListener bind_host)
    grep -qE '^[^/#]*(ssl_insecure_noverify|insecure_noverify)[[:space:]]*=[[:space:]]*true' "$f" && report "$APP_TITLE: $f: a server's certificate is not checked (insecure_noverify)"
    if grep -qiE '^[^/#]*(password|token|salt|secret|community)[a-z_]*[[:space:]]*=' "$f"; then app_secret "$f" "$acct" "passwords are in it"; else app_nowrite "$f" "its commands run with the rights of $acct"; fi
    while IFS= read -r v; do monitoring_foreign "$v" && report "$APP_TITLE: $f runs $REPLY, which came with no package - look at it, and remove the command when the README does not need it"
    done < <(sed -n -E 's/^[[:space:]]*command[[:space:]]*=(.*)/\1/p' "$f")
  done
  v=$(icinga2_const "$dir/constants.conf" TicketSalt); [[ -n $v ]] && app_weak_password "$v" && report "$APP_TITLE: TicketSalt in $dir/constants.conf is short or well known: anyone who guesses it can sign up a machine - choose a long one (tickets handed out before stop working)"
  for f in /var/lib/icinga2/{certs,ca}/*.key "$dir"/pki/*.key; do [[ -f $f ]] && app_secret "$f" "$acct" "a private key"; done
  if [[ -L $dir/features-enabled/debuglog.conf ]]; then app_do "feature debuglog off (every setting and password ends up in debug.log)" icinga2_feature_off icinga2_feature_on "$dir" debuglog; fi
  if [[ -z $loggers && -f $dir/features-available/mainlog.conf && ! -e $dir/features-enabled/mainlog.conf ]]; then app_do "feature mainlog on (no log was kept)" icinga2_feature_on icinga2_feature_off "$dir" mainlog; fi
  app_commit check="icinga2 daemon -C -c $conf" wait=40 done="own account, TLS 1.2, log on, settings private"
}

# ---------- ntopng (ntopng.conf: "-w=3000", "--disable-login=1"; the same options in ntopng_flags) ----------
ntopng_harden() {
  local conf="" acct=ntopng v a r=()
  a=$(monitoring_rc ntopng_flags) || a=""
  if [[ $APP_OS == freebsd ]]; then for v in $a; do [[ $v == /* && -f $v ]] && { conf=$v; break; }; done; [[ -n $conf ]] || conf=$(app_file "$APP_ETC/ntopng/ntopng.conf" "$APP_ETC/ntopng.conf") || conf=""
  else conf=$(app_file /etc/ntopng/ntopng.conf /etc/ntopng.conf) || conf=""; fi
  [[ -n $conf ]] || [[ $APP_OS == freebsd ]] || { report "$APP_TITLE: no settings file found"; return; }
  # Lines are compared in lower case: "-S=local" is another option than "-s=", which takes no value. For the login, both values make every visitor (1) or every program on this machine, a web server in front included (0), administrator.
  if [[ -n $conf ]]; then
    app_off "$conf" '^[ \t]*(-l|--disable-login)[ \t=]+[01]' "whoever opens the page would be its administrator"
    app_off "$conf" '^[ \t]*(-q|--disable-autologout)[ \t=]*$' "a forgotten browser is signed out"
    app_together
    v=$(grep -E '^[[:space:]]*(-s|--dont-change-user|(-U|--user)[[:space:]=]+root)[[:space:]=]*$' "$conf")
    app_off "$conf" '^[ \t]*(-s|--dont-change-user)[ \t=]*$' "it needs no root rights after the start"
    app_off "$conf" '^[ \t]*(-u|--user)[ \t=]+root[ \t\r]*$' "it needs no root rights after the start"
    [[ -n $v ]] && app_do "files written as root go back to $acct" monitoring_give - "$acct" /var/lib/ntopng /var/db/ntopng /var/log/ntopng
    app_apart
    if grep -qE '^[[:space:]]*(-F|--dump-flows|-r|--redis|--zmq-encrypt[a-z-]*)[[:space:]=]+.*[:;@]' "$conf"; then app_secret "$conf" "$acct" "a password can be in it"; else app_nowrite "$conf" "it says who may sign in"; fi
    grep -qE '^[[:space:]]*(-W|--https-port)[[:space:]=]+[^0]' "$conf" || info "$APP_TITLE: passwords cross the network readable: there is no HTTPS port (-W=3001 needs a certificate in its httpdocs/ssl folder)"
  fi
  app_arg_drop rc:ntopng_flags "-l|--disable-login" "whoever opens the page would be its administrator" value
  app_arg_drop rc:ntopng_flags "-s|--dont-change-user" "it needs no root rights after the start"
  app_arg_drop rc:ntopng_flags "-q|--disable-autologout" "a forgotten browser is signed out"
  app_commit wait=40 done="everybody signs in, own account"

  # Users are kept in Redis; the first administrator is admin with the password admin (stored as its MD5).
  command -v redis-cli >/dev/null || return 0
  v=""; [[ -n $conf ]] && v=$(sed -n -E 's/^[[:space:]]*(-r|--redis)[[:space:]=]+([^[:space:]]+).*/\2/p' "$conf" | tail -1)
  [[ $v =~ @([0-9]+)$ ]] && r=(-n "${BASH_REMATCH[1]}")
  [[ $(timeout 5 redis-cli "${r[@]}" get ntopng.user.admin.password </dev/null 2>/dev/null) == 21232f297a57a5a743894a0e4a801fc3 ]] &&
    end_warn "$APP_TITLE: the administrator still has the default password (admin/admin) - change it in the web page and tell the administrators"
  return 0
}
