#!/usr/bin/env bash
# lib/apps/databases.sh - MongoDB, Elasticsearch, OpenSearch, CouchDB, PgBouncer, ActiveMQ and NATS.
# All of them are weak in the same way: somebody switched the login off, or never on. Switching it on cuts off a program
# that connects without one, so that is done by itself only when accounts exist and no such program is found on this
# machine; else it is reported. NAME_AUTH="yes" (the README wants a login) or "no" (it wants none) decides instead.
# Open addresses are reported; DATABASES_LOCAL_ONLY names the programs only this machine uses. Passwords people or
# programs use are reported when they are weak, never changed.

app_opt MONGOD_AUTH ""
app_opt ELASTICSEARCH_AUTH ""
app_opt OPENSEARCH_AUTH ""
app_opt PGBOUNCER_AUTH ""
app_opt COUCHDB_REQUIRE_LOGIN ""
app_opt_list DATABASES_LOCAL_ONLY
app_opt_list UFW_ALLOW
app_opt_list FW_ALLOW
app_opt APPS_DIR ""

app_register mongod "MongoDB" have="mongod" unit="mongod mongodb" rc="mongod" names="mongo mongodb mongodb[0-9]* mongodb-org*"
app_register elasticsearch "Elasticsearch" have="/usr/share/elasticsearch/bin/elasticsearch /usr/local/lib/elasticsearch/bin/elasticsearch" unit="elasticsearch" rc="elasticsearch" names="elastic elasticsearch[0-9]*"
app_register opensearch "OpenSearch" have="/usr/share/opensearch/bin/opensearch /usr/local/lib/opensearch/bin/opensearch" unit="opensearch" rc="opensearch" names="opensearch[0-9]*"
app_register couchdb "CouchDB" have="/opt/couchdb/bin/couchdb /usr/local/libexec/couchdb3/bin/couchdb" unit="couchdb" rc="couchdb3 couchdb" names="couch couchdb3"
app_register pgbouncer "PgBouncer" have="pgbouncer" unit="pgbouncer" rc="pgbouncer" names="pg-bouncer"
app_register activemq "ActiveMQ" have="activemq /usr/local/share/activemq/bin/activemq /opt/activemq/bin/activemq /opt/apache-activemq*/bin/activemq" unit="activemq" rc="activemq" names="apache-activemq activemq-classic"
app_register nats-server "NATS" have="nats-server" unit="nats-server nats" rc="nats" names="nats"

# ---------- shared ----------
databases_local_only() { local x; for x in "${DATABASES_LOCAL_ONLY[@]}"; do [[ ${x,,} == "$APP_KEY" ]] && return 0; done; return 1; }
# databases_local PORT KEYS FILE: DATABASES_LOCAL_ONLY names this program, so it is narrowed to this machine; when the config
# opens its port as well, listen_stays says in red that the config says both. databases_kept PORT KEYS FILE: the address
# stays because the config opens the port or the README names the setting (listen_stays, with its line).
databases_local() { databases_local_only || return 1; listen_stays "$APP_TITLE" "$1" "$2" "${3:-}" "DATABASES_LOCAL_ONLY=($APP_KEY)"; return 0; }
databases_kept() { listen_stays "$APP_TITLE" "$1" "$2" "${3:-}"; }
databases_loopback() { # address list (blanks, commas, brackets) -> 0 when every one is this machine
  local a n=0; for a in $(tr ',[]"\047' '     ' <<<"$1"); do n=1; case ${a,,} in 127.*|localhost|::1|_local*_|/*) ;; *) return 1 ;; esac; done; (( n )); }
databases_opened() { listen_port_allowed "$1"; }   # port -> 0 when the config opens it in the firewall, so the README wants it reachable
databases_private() { # file account why: only when others can read or change it (a package's group-writable file is fine)
  local f m; f=$(readlink -f "$1" 2>/dev/null); [[ -f ${f:=$1} ]] || return 0
  m=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f"); (( 8#$m & 7 )) && app_secret "$f" "$2" "$3"; return 0; }

# databases_clients PORT REGEX [SETTINGS-REGEX] -> one line for each sign that a program here connects without a login (nothing: none
# found). SETTINGS-REGEX counts in settings files only: a script that asks for MONGO_HOST may well ask for a password too.
databases_clients() {
  local f n seen=0 d dirs=() self=${APPS_DIR%/lib/apps} re script list skip='^[[:space:]]*(#|//|;|\*|<!--)'
  for d in /etc /usr/local/etc /opt /srv /var/www /usr/local/www /home /root; do [[ -d $d ]] && dirs+=("$d"); done
  list=$(timeout 30 grep -rIlE --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=doc --include='*.conf' --include='*.cfg' --include='*.cnf' --include='*.ini' --include='*.env' --include='.env*' \
    --include='*.yml' --include='*.yaml' --include='*.json' --include='*.toml' --include='*.xml' --include='*.properties' --include='*.js' --include='*.ts' --include='*.py' --include='*.rb' --include='*.php' --include='*.sh' --include='*.service' \
    "$2${3:+|$3}" "${dirs[@]}" 2>/dev/null); (( $? == 124 )) && echo "the search for programs that use it took too long"
  while IFS= read -r f; do
    [[ -z $f || $f == "$self"/* || $f == "$CP_STATE_DIR"/* ]] && continue
    [[ $f == /etc/"$APP_KEY"[./]* || $f == /usr/local/etc/"$APP_KEY"[./]* ]] && continue   # its own settings
    in_list "$f" "${_APP_LAYERS[@]}" && continue
    script=0; [[ $f =~ \.(js|ts|py|rb|php|sh)$ ]] && script=1
    re=$2; (( script )) || re+=${3:+|$3}
    # A line that hands over a password as well is no such program.
    grep -vE "$skip" "$f" 2>/dev/null | { if (( script )); then grep -viE 'pass(w(or)?d)?["'\'']?[[:space:]]*(=>|[:=])|(basic_|http_)?auth["'\'']?[[:space:]]*[:=]'; else cat; fi; } | grep -qE "$re" || continue
    # In a settings file the password may stand in a key of its own (Kibana and others); a name alone is no login. In a script such a word says little.
    if (( script )); then echo "$f connects without a login"; continue; fi
    if grep -vE "$skip" "$f" | grep -qiE '(pass(w(or)?d)?|pwd|api_?key|token)["'\'']?[]"'\'']*[[:space:]]*(=>|[:=])[[:space:]]*["'\'']?[^"'\''[:space:],]'; then seen=1; continue; fi
    echo "$f connects without a login"
  done <<<"$list"
  if [[ $APP_OS == freebsd ]]; then n=$(netstat -an -p tcp 2>/dev/null | awk -v p=".$1" '$6 == "ESTABLISHED" && substr($4, length($4) - length(p) + 1) == p' | wc -l)
  else n=$(ss -Htn state established "( sport = :$1 )" 2>/dev/null | wc -l); fi
  (( n > 0 && ! seen )) && echo "$((n)) connection(s) to port $1 right now, and no file here says whether they log in"
  return 0
}

databases_far() { # port addresses -> why, when the config opens the port and other machines reach it: their settings cannot be seen from here
  databases_opened "$1" && ! databases_loopback "$2" && echo "the config opens port $1 for other machines, and the script cannot see whether they log in"; return 0; }

# YAML files of these programs may write a/b/c as "a.b.c:", nested, or half and half.
databases_spellings() { # file a/b/c -> the spellings the file uses; 1 when none
  local IFS=/ p i m s any=1; read -ra p <<<"$2"
  for (( m = 0; m < 1 << (${#p[@]} - 1); m++ )); do
    s=${p[0]}; for (( i = 1; i < ${#p[@]}; i++ )); do (( m >> (i - 1) & 1 )) && s+=/ || s+=.; s+=${p[i]}; done
    app_get yaml "$1" "$s" >/dev/null && { echo "$s"; any=0; }
  done; return $any
}
databases_yget() { local s; s=$(databases_spellings "$1" "$2") || return 1; app_get yaml "$1" "$(tail -1 <<<"$s")"; }
databases_yset() { # file a/b/c value why options...: changes every spelling that is there; a new one is written nested for MongoDB, dotted for the others
  local f=$1 k=$2 s tog=$_APP_TOG; shift 2
  if s=$(databases_spellings "$f" "$k"); then
    (( tog )) || app_together; for s in $s; do app_set yaml "$f" "$s" "$@"; done; (( tog )) || app_apart
  else [[ $APP_KEY == mongod ]] || k=${k//\//.}; app_set yaml "$f" "$k" "$@"; fi
}
databases_ydrop() { local f=$1 k=$2 s; shift 2; for s in $(databases_spellings "$f" "$k"); do app_drop yaml "$f" "$s" "$@"; done; return 0; }

# Java: a debugger port, or remote management (JMX) without a password, lets anybody who reaches it run commands.
DATABASES_JVM='-agentlib:jdwp=[^ "'\'']*|-Xrunjdwp:[^ "'\'']*|-Xdebug'
databases_jvm_open() { grep -vE '^[[:space:]]*#' "$1" | grep -qE 'jmxremote\.port=' && grep -vE '^[[:space:]]*#' "$1" | grep -qE 'jmxremote\.authenticate=false'; }
databases_jvm_stream() { # file: whole option lines commented out, words of a shell variable taken out
  local re=$DATABASES_JVM; databases_jvm_open "$1" && re+='|-Dcom[.]sun[.]management[.]jmxremote[^ "'\'']*'
  _RE=$re awk '/^[ \t]*#/ { print; next }
    { l = $0; if (l ~ /^[ \t]*([0-9]+(-[0-9]*)?:)?-/) { if (l ~ ENVIRON["_RE"]) l = "# disabled by cp scripts: " l; print l; next }
      if (gsub("[ \t]*(" ENVIRON["_RE"] ")", "", l)) { sub(/="[ \t]+/, "=\"", l); sub(/=\047[ \t]+/, "=\047", l) } print l }' "$1"
}
databases_jvm() { # files -> DATABASES_CLOSES: the ports that go away
  local f; for f; do [[ -f $f ]] || continue
    DATABASES_CLOSES+=" $(grep -vE '^[[:space:]]*#' "$f" | grep -oE 'jdwp[=:][^ "]*address=[^ ,"]*|jmxremote(\.rmi)?\.port=[0-9]+' | sed 's/.*[=:]//' | tr '\n' ' ')"
    app_edit "$f" "no Java debugger, no remote management without a password" databases_jvm_stream
  done; return 0
}
databases_http() { local a; for a in "http://$1/" "https://$1/"; do [[ $(app_http "$a") == [234]* ]] && return 0; done; return 1; }   # host:port, with or without TLS
databases_as_root() { # the program itself runs as root although nothing in its settings says so
  local p; for p in $(_app_pids "$APP_UNIT"); do [[ $(ps -o user= -p "$p" 2>/dev/null) == root* ]] || return 1; done; [[ -n ${p:-} ]]; }

# ---------- MongoDB ----------
mongod_users() { # host port -> number of accounts, when the server tells it without a login. One plain "count" message, because the mongo shell is often missing
  local py; py=$(command -v python3) || return 0
  timeout 20 "$py" -I - "$1" "$2" 2>/dev/null <<'PY'
import socket, struct, sys
def text(k, v): v = v.encode() + b"\0"; return b"\x02" + k.encode() + b"\0" + struct.pack("<i", len(v)) + v
doc = text("count", "system.users") + text("$db", "admin")
doc = struct.pack("<i", len(doc) + 5) + doc + b"\0"
body = struct.pack("<iiii", 0, 1, 0, 2013)[4:] + b"\0\0\0\0\0" + doc
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5); s.settimeout(5)
s.sendall(struct.pack("<i", len(body) + 4) + body)
data = b""
while len(data) < 4 or len(data) < struct.unpack("<i", data[:4])[0]:
    more = s.recv(65536)
    if not more: break
    data += more
i = data.find(b"\x10n\0"); j = data.find(b"\x01n\0")
if i >= 0: print(struct.unpack("<i", data[i + 3:i + 7])[0])
elif j >= 0: print(int(struct.unpack("<d", data[j + 3:j + 11])[0]))
PY
}
mongod_harden() {
  local conf where flags="" acct=mongodb log db port ip host n why="" c on=0 v h ini=0
  where=unit; [[ $APP_OS == freebsd ]] && where=rc:mongod_flags
  conf=$(app_arg_get unit '-f|--config' 2>/dev/null); [[ $APP_OS == freebsd ]] && conf=$(app_get sh /etc/rc.conf mongod_config)
  [[ -f $conf ]] || conf=$(app_file "$APP_ETC/mongod.conf" "$APP_ETC/mongodb.conf") || { report "$APP_TITLE: no settings file found"; return; }
  id mongodb >/dev/null 2>&1 || acct=mongod
  # The format of version 2.4, "key = value", still works.
  grep -qE '^[[:space:]]*[A-Za-z_]+[[:space:]]*=' "$conf" && ! grep -qE '^[A-Za-z_.]+:' "$conf" && ini=1
  mongod_get() { if (( ini )); then app_get eq "$conf" "$2"; else databases_yget "$conf" "$1"; fi; }
  mongod_set() { local y=$1 o=$2; shift 2; if (( ini )); then app_set eq "$conf" "$o" "$@"; else databases_yset "$conf" "$y" "$@"; fi; }

  db=$(mongod_get storage/dbPath dbpath) || db=/var/lib/mongodb; [[ $APP_OS == freebsd ]] && db=$(app_get sh /etc/rc.conf mongod_dbpath || echo /var/db/mongodb)
  log=$(mongod_get systemLog/path logpath) || log=""
  port=$(mongod_get net/port port) || port=27017; ip=$(mongod_get net/bindIp bind_ip) || ip=127.0.0.1
  [[ $(mongod_get net/bindIpAll bind_ip_all) == true ]] && ip=0.0.0.0
  host=127.0.0.1; [[ ,$ip, =~ (127\.|localhost|0\.0\.0\.0|\*) ]] || host=${ip%%,*}

  app_user "$acct" "the database needs no root rights" own="$db ${log:+$log ${log%/*}}"

  # Is a login needed now? A key file switches it on too; "transitionToAuth" lets everybody in all the same.
  v=$(mongod_get security/authorization auth); [[ $v == enabled || $v == true ]] && on=1; [[ -n $v ]] || { mongod_get security/keyFile keyFile >/dev/null && on=1; }
  [[ $(mongod_get security/transitionToAuth transitionToAuth) == true ]] && on=0
  app_arg_get $where --auth >/dev/null 2>&1 && on=1; app_arg_get $where --noauth >/dev/null 2>&1 && on=0
  if (( on )); then :
  elif [[ ${MONGOD_AUTH,,} == no ]]; then info "$APP_TITLE: nobody has to log in (MONGOD_AUTH=no)"
  else
    n=$(mongod_users "$host" "$port")
    c=$(databases_clients "$port" 'mongodb(\+srv)?://[^@"'\''[:space:]/]+(["'\''[:space:]/]|$)|MongoClient\([[:space:]]*(\)|(host[[:space:]]*=[[:space:]]*)?["'\''][^"'\''@/]+["'\''])' '(mongo|Mongo|MONGO)[A-Za-z_.-]*(host|Host|HOST|server|Server|SERVER)[a-zA-Z]*["'\'']?[[:space:]]*(=>|[:=])')
    c+=${c:+$'\n'}$(databases_far "$port" "$ip"); c=${c%$'\n'}
    if mongod_get replication/replSetName replSet >/dev/null && ! mongod_get security/keyFile keyFile >/dev/null; then
      why="it belongs to a replica set: its members need a common security.keyFile first"
    elif [[ ${MONGOD_AUTH,,} != yes ]]; then
      if [[ -z $n ]]; then why="the script could not see whether there are accounts"
      elif (( n == 0 )); then why="it has no accounts yet: create an administrator in the mongosh shell (use admin; db.createUser({user:\"NAME\",pwd:passwordPrompt(),roles:[\"root\"]}))"
      elif [[ -n $c ]]; then why="$(paste -sd';' - <<<"$c")"; fi
    fi
    if [[ -n $why ]]; then end_warn "$APP_TITLE: whoever reaches port $port can read and change every database without a login. Not switched on: $why. Then set MONGOD_AUTH=\"yes\""
    else
      app_together
      app_arg_drop $where --noauth "everybody logs in"
      if (( ini )); then app_drop eq "$conf" noauth "everybody logs in"; app_set eq "$conf" auth true "everybody logs in"
      else databases_yset "$conf" security/authorization enabled "everybody logs in"; databases_yset "$conf" security/transitionToAuth false "nobody gets in without a login" unset=ok; fi
      app_apart; on=1
      [[ ${n:-0} == 0 ]] && end_warn "$APP_TITLE: a login is needed now and there may be no account yet: create the administrator at once, on this machine, in the mongosh shell"
    fi
  fi

  if databases_local "$port" "net/bindIp|bind_ip|net/bindIpAll|bind_ip_all" "$conf"; then
    mongod_set net/bindIp bind_ip 127.0.0.1 "only this machine uses it (DATABASES_LOCAL_ONLY)" ok='~^(127[.][0-9.]*|localhost|::1)$'
    mongod_set net/bindIpAll bind_ip_all false "only this machine uses it" unset=ok; app_arg_drop $where --bind_ip_all "only this machine uses it"; app_arg_drop $where --bind_ip "only this machine uses it" value if='^[^1l]'
  elif { ! databases_loopback "$ip" || app_arg_get $where --bind_ip_all >/dev/null 2>&1; } && ! databases_kept "$port" "net/bindIp|bind_ip|net/bindIpAll|bind_ip_all" "$conf"; then
    report "$APP_TITLE listens on $ip port $port, beyond this machine$( (( on )) || echo ", without a login"). When the README has nobody else use it: DATABASES_LOCAL_ONLY=(mongod)"
  fi

  mongod_set systemLog/quiet quiet false "connections and logins are in the log" unset=ok; app_arg_drop $where --quiet "connections and logins are in the log"
  if [[ $log == /dev/null ]]; then
    v=/var/log/mongodb/mongod.log; [[ -d /var/log/mongodb ]] || v=$db/mongod.log
    mongod_set systemLog/path logpath "$v" "a log is kept"
  fi
  mongod_set systemLog/logAppend logappend true "a restart does not start the log again from nothing" unset=ok
  if (( ! ini )); then
    databases_yset "$conf" setParameter/enableTestCommands false "test commands can stop or damage the server" unset=ok ok='~^0$'
    v=$(databases_yget "$conf" net/tls/disabledProtocols) && { [[ $v == *1_0* && $v == *1_1* ]] || databases_yset "$conf" net/tls/disabledProtocols TLS1_0,TLS1_1 "old TLS versions are broken"; }
    for h in allowInvalidCertificates allowInvalidHostnames; do [[ $(databases_yget "$conf" net/tls/$h) == true ]] && report "$APP_TITLE: net.tls.$h is on in $conf: certificates are not really checked. Switch it off when every client's and member's certificate is good"; done
    [[ $(databases_yget "$conf" security/javascriptEnabled) == true ]] && info "$APP_TITLE: JavaScript inside queries is on; set security.javascriptEnabled: false when no program needs \$where or mapReduce"
    for h in net/tls/certificateKeyFile net/tls/clusterFile net/ssl/PEMKeyFile; do v=$(databases_yget "$conf" $h) && databases_private "$v" "$acct" "it holds the private key"; done
  fi
  if grep -qiE '^[^#]*(password|bindUser)' "$conf"; then databases_private "$conf" "$acct" "it holds a password"; else app_nowrite "$conf" "nobody else changes the settings"; fi

  app_commit check="mongod --config $conf --outputConfig" wait=60 done="$( (( on )) && echo "a login is needed, ")own account, connections logged"
  unset -f mongod_get mongod_set
}

# ---------- Elasticsearch and OpenSearch ----------
databases_search() { # folder-of-the-settings account
  local d=$1 a=$2 c=$1/$APP_KEY.yml v k f host
  app_user "$a" "the search server needs no root rights" own="$(databases_yget "$c" path/data) $(databases_yget "$c" path/logs)"
  # Any web page a user of this server opens could send it commands.
  v=$(databases_yget "$c" http/cors/allow-origin)
  [[ $v == '*' || $v == '/.*/' || $v == '/.+/' ]] && databases_yset "$c" http/cors/enabled false "web pages from anywhere may not send it commands" unset=ok
  databases_yset "$c" action/destructive_requires_name true "one wrong * does not delete every index" unset=ok
  for k in reindex/remote/whitelist reindex/remote/allowlist; do v=$(databases_yget "$c" $k); [[ $v =~ ^\[?[\"\ \']*\*(:[*0-9]+)?[\"\ \']*\]?$ ]] && databases_ydrop "$c" $k "it does not fetch data from any address it is told to"; done
  databases_ydrop "$c" bootstrap/system_call_filter "the program may not start other programs" if='^false$'
  databases_yset "$c" logger/level INFO "a log is kept" unset=ok ok='!~^(off|fatal|error)$'
  app_set eq "$d/log4j2.properties" rootLogger.level info "a log is kept" unset=ok ok='!~^(off|fatal|error)$'
  DATABASES_CLOSES=""; databases_jvm "$d/jvm.options" "$d"/jvm.options.d/*.options "/etc/default/$APP_KEY"
  host=$(databases_yget "$c" http/host || databases_yget "$c" network/host) || host=127.0.0.1
  v=$(databases_yget "$c" http/port) || v=9200; v=${v%%-*}
  if databases_local "$v" "network/host|http/host|network/bind_host|http/bind_host" "$c"; then
    if ! databases_loopback "$host"; then databases_yset "$c" network/host 127.0.0.1 "only this machine uses it (DATABASES_LOCAL_ONLY)"; for k in http/host network/bind_host http/bind_host; do databases_yset "$c" $k 127.0.0.1 "only this machine uses it" unset=ok; done; fi
  elif ! databases_loopback "$host" && ! databases_kept "$v" "network/host|http/host|network/bind_host|http/bind_host" "$c"; then report "$APP_TITLE listens on $host, beyond this machine. When the README has nobody else use it: DATABASES_LOCAL_ONLY=($APP_KEY)"; fi
  databases_private "$c" "$a" "the settings can hold passwords"
  for f in "$d"/*.keystore "$d"/users "$d"/users_roles "$d"/*.p12 "$d"/*key*.pem "$d"/*.key "$d"/certs/*.p12 "$d"/certs/*.key "$d"/certs/*key*.pem; do databases_private "$f" "$a" "passwords or private keys are in it"; done
}
databases_search_probe() { # host:port to ask whether it answers
  local h p; p=$(databases_yget "$1" http/port) || p=9200; h=$(databases_yget "$1" http/host || databases_yget "$1" network/host) || h=127.0.0.1
  databases_loopback "$h" || [[ $h == 0.0.0.0 || $h == *,* || $h == \[* || $h == _* ]] && h=127.0.0.1; echo "${h%% *}:${p%%-*}"
}
databases_search_default() { # host:port name:password... : does a well-known password let somebody in?
  local a=$1 p s; shift; command -v curl >/dev/null || return 0
  for s in http https; do
    [[ $(app_http "$s://$a/") == 401 ]] || continue
    for p; do [[ $(curl -ks -m 10 -o /dev/null -w '%{http_code}' -u "$p" "$s://$a/") == 200 ]] || continue
      end_warn "$APP_TITLE: the administrator '${p%%:*}' has a well-known password: give him a long one and tell the programs that use it"; return 0; done
  done; return 0
}
databases_search_clients() { # port settings-file: "http://host:9200" and, as in Filebeat and Logstash, "host:9200" alone
  databases_clients "$1" 'https?://[^@"'\''[:space:]/]+:'"$1"'([^0-9]|$)|["'\''][A-Za-z0-9._-]+:'"$1"'["'\'']'
  databases_far "$1" "$(databases_yget "$2" http/host || databases_yget "$2" network/host || echo 127.0.0.1)"
}
databases_tls_set() { # file key: old protocol versions out of a list
  local v; v=$(databases_yget "$1" "$2") || return 0
  [[ ${v,,} =~ (sslv|tlsv1([^.]|$)|tlsv1\.1) ]] && databases_yset "$1" "$2" '["TLSv1.3", "TLSv1.2"]' "old TLS versions are broken"; return 0
}

elasticsearch_harden() {
  local d base c v on=0 major=0 port why="" x k f
  d=$(app_get sh /etc/default/elasticsearch ES_PATH_CONF); [[ $APP_OS == freebsd ]] && d=$(app_get sh /etc/rc.conf elasticsearch_config); [[ -f $d/elasticsearch.yml ]] || d=$APP_ETC/elasticsearch
  c=$d/elasticsearch.yml; [[ -f $c ]] || { report "$APP_TITLE: no settings file $c"; return; }
  base=/usr/share/elasticsearch; [[ -d $base ]] || base=/usr/local/lib/elasticsearch
  for f in "$base"/lib/elasticsearch-[0-9]*.jar; do [[ $f =~ elasticsearch-([0-9]+)\. ]] && major=${BASH_REMATCH[1]}; done
  databases_search "$d" elasticsearch
  port=$(databases_yget "$c" http/port) || port=9200

  # Version 8 and later ask for a login unless somebody writes "false"; version 7 only when it is switched on.
  v=$(databases_yget "$c" xpack/security/enabled); { [[ $v == true ]] || [[ -z $v && $major -ge 8 ]]; } && on=1
  if (( on )); then :
  elif [[ ${ELASTICSEARCH_AUTH,,} == no ]]; then info "$APP_TITLE: nobody has to log in (ELASTICSEARCH_AUTH=no)"
  else
    if [[ ${ELASTICSEARCH_AUTH,,} != yes ]]; then
      x=$(databases_search_clients "$port" "$c")
      if [[ -n $x ]]; then why=$(paste -sd';' - <<<"$x"); elif (( major < 8 )); then why="version $major comes without a login, so its clients may not have one"; fi
    fi
    if [[ -z $why ]]; then
      databases_yset "$c" xpack/security/enabled true "everybody logs in"; on=1
      end_warn "$APP_TITLE: a login is needed now. Set the administrator's password with: $base/bin/$( (( major >= 8 )) && echo 'elasticsearch-reset-password -i -u elastic' || echo 'elasticsearch-setup-passwords interactive')"
    else end_warn "$APP_TITLE: whoever reaches port $port can read and change every index without a login. Not switched on: $why. When the README wants one: ELASTICSEARCH_AUTH=\"yes\""; fi
  fi
  # Rights of people who do not log in. Reading alone may be meant, so that is reported.
  if v=$(databases_yget "$c" xpack/security/authc/anonymous/roles); then
    if [[ ${v,,} =~ (superuser|admin|editor|manage|all|write) ]]; then databases_ydrop "$c" xpack/security/authc/anonymous/roles "people who do not log in get no rights to change things"
    else report "$APP_TITLE: people who do not log in have the role(s) $v (xpack.security.authc.anonymous in $c)"; fi
  fi
  for k in http transport; do
    databases_tls_set "$c" xpack/security/$k/ssl/supported_protocols
    [[ $(databases_yget "$c" xpack/security/$k/ssl/enabled) == false ]] && report "$APP_TITLE: encryption is switched off for the $k side (xpack.security.$k.ssl.enabled in $c); its clients must change with it"
  done
  [[ $(databases_yget "$c" xpack/security/transport/ssl/verification_mode) == none ]] && report "$APP_TITLE: any machine may join the cluster (xpack.security.transport.ssl.verification_mode: none in $c)"
  x=$(awk -F: '/^superuser:/ && $2 != "" { print $2 }' "$d/users_roles" 2>/dev/null); [[ -n $x ]] && report "$APP_TITLE: accounts with every right in $d/users_roles: $x - check them against the README"
  v=$(databases_search_probe "$c"); databases_search_default "$v" elastic:changeme elastic:elastic elastic:password
  app_commit wait=150 closes="$DATABASES_CLOSES" probe="databases_http $v" done="$( (( on )) && echo "a login is needed, ")own account, no open Java ports"
}

opensearch_harden() {
  local d base c v on=0 port why="" x n i s
  d=$APP_ETC/opensearch; [[ $APP_OS == freebsd ]] && { v=$(app_get sh /etc/rc.conf opensearch_config); [[ -f $v/opensearch.yml ]] && d=$v; }
  c=$d/opensearch.yml; [[ -f $c ]] || { report "$APP_TITLE: no settings file $c"; return; }
  base=/usr/share/opensearch; [[ -d $base ]] || base=/usr/local/lib/opensearch; s=$d/opensearch-security
  databases_search "$d" opensearch
  port=$(databases_yget "$c" http/port) || port=9200
  if [[ ! -d $base/plugins/opensearch-security ]]; then
    report "$APP_TITLE: this package has no security plug-in: whoever reaches port $port can read and change everything. Keep it on this machine (DATABASES_LOCAL_ONLY) or behind the firewall"
  elif [[ $(databases_yget "$c" plugins/security/disabled) != true && $(databases_yget "$c" opendistro_security/disabled) != true ]]; then on=1
  elif [[ ${OPENSEARCH_AUTH,,} == no ]]; then info "$APP_TITLE: nobody has to log in (OPENSEARCH_AUTH=no)"
  else
    if ! databases_yget "$c" plugins/security/ssl/transport/pemcert_filepath >/dev/null && ! databases_yget "$c" plugins/security/ssl/transport/keystore_filepath >/dev/null; then why="the security plug-in has no certificates yet (plugins.security.ssl.transport...)"
    elif [[ ${OPENSEARCH_AUTH,,} != yes ]]; then why=$(databases_search_clients "$port" "$c" | paste -sd';' -); fi
    if [[ -z $why ]]; then databases_yset "$c" plugins/security/disabled false "everybody logs in" unset=ok; databases_yset "$c" opendistro_security/disabled false "everybody logs in" unset=ok; on=1
    else end_warn "$APP_TITLE: whoever reaches port $port can read and change every index without a login (plugins.security.disabled). Not switched on: $why. When the README wants one: OPENSEARCH_AUTH=\"yes\""; fi
  fi
  databases_yset "$c" plugins/security/audit/type internal_opensearch "logins and changes are recorded" unset=ok ok='!~^noop$'
  databases_yset "$c" plugins/security/unsupported/restapi/allow_securityconfig_modification false "the login rules are not changed over the network" unset=ok
  databases_tls_set "$c" plugins/security/ssl/http/enabled_protocols; databases_tls_set "$c" plugins/security/ssl/transport/enabled_protocols
  if (( on )); then
    [[ $(databases_yget "$c" plugins/security/ssl/http/enabled) != true ]] && report "$APP_TITLE: passwords cross the network in plain text (plugins.security.ssl.http.enabled in $c is not true); its clients must change with it"
    # The certificates of the demo set-up are the same everywhere, private keys included; so is its "kirk", who may do anything.
    [[ $(databases_yget "$c" plugins/security/authcz/admin_dn) =~ kirk ]] && report "$APP_TITLE: it uses the public demo certificates; with them anybody is administrator. Make your own and change plugins.security.authcz.admin_dn, ...ssl... and allow_unsafe_democertificates in $c"
    if [[ $(app_get yaml "$s/config.yml" config/dynamic/http/anonymous_auth_enabled) == true ]]; then
      app_set yaml "$s/config.yml" config/dynamic/http/anonymous_auth_enabled false "everybody logs in"
      report "$APP_TITLE: people who do not log in are let in. The file is corrected, but the running server keeps its own copy: load it with $base/plugins/opensearch-security/tools/securityadmin.sh -t config -f $s/config.yml"
    fi
    # The hashes of the well-known passwords (admin/admin and so on), as every version up to 2.11 ships them.
    n=""; for i in 'VcCDgh2NDk07JGN0rjGbM.Ad41qVR/YFJcgHp0UGns5JDymv..TOG' '4AcgAt3xwOWadA5s5blL6ev39OXDNhmOesEoo33eZtrq2N0YrU3H.' 'JJSXNfTowz7Uu5ttXfeYpeYE0arACvcwlPBStB1F.MI7f0U9Z4DGC' 'u1ShR4l4uBS3Uv59Pa2y5.1uQuZBrZtmNfqB3iM/.jL0XoV9sghS2' 'ae4ycwzwvLtZxwZ82RmiEunBbIPiAmGZduBAjKN0TXdwQFtCwARz2' 'DpwmetHKwgYnorbgdvORCenv4NAK8cPUg8AI6pxLCuWf/ALc0.v7W'; do
      x=$(awk -v h="$i" '/^[^ #].*:/ { u = $1; sub(/:.*/, "", u) } index($0, h) && !/^[ \t]*#/ { print u }' "$s/internal_users.yml" 2>/dev/null); [[ -n $x ]] && n+=" $x"; done
    [[ -n $n ]] && report "$APP_TITLE: these accounts have the well-known demo password in $s/internal_users.yml:$n - give them new ones (tell the programs that use them) or remove them"
  fi
  v=$(databases_search_probe "$c"); databases_search_default "$v" admin:admin
  app_commit wait=150 closes="$DATABASES_CLOSES" probe="databases_http $v" done="$( (( on )) && echo "a login is needed, ")own account, no open Java ports"
}

# ---------- CouchDB ----------
couchdb_cookie_stream() { # file new-cookie: the secret between nodes, and nodes only on this machine
  _C=$2 awk '/^[ \t]*-setcookie([ \t]|$)/ { if (!d++) print "-setcookie " ENVIRON["_C"]; next } { print }' "$1"; }
couchdb_dist_stream() { sed -E 's/^([[:space:]]*-kernel[[:space:]]+inet_dist_use_interface[[:space:]]+).*/\1{127,0,0,1}/' "$1"; }
couchdb_harden() {
  local e def f v k port ip x n args local_=0
  if [[ -f /opt/couchdb/etc/local.ini || -f /opt/couchdb/etc/default.ini ]]; then e=/opt/couchdb/etc; def=$e/default.ini
  else e=/usr/local/etc/couchdb3; [[ -d $e ]] || e=/usr/local/etc/couchdb; def=/usr/local/libexec/couchdb3/etc/default.ini; fi
  [[ -f $def ]] || { report "$APP_TITLE: no settings file found"; return; }
  # The last file wins; the settings below are corrected wherever they stand.
  app_layers "$def" "$e"/default.d/*.ini "$e/local.ini" "$e"/local.d/*.ini
  app_user couchdb "the database needs no root rights" own="/var/lib/couchdb /var/db/couchdb3 /var/log/couchdb $e"

  app_set ini @ '[couchdb]default_security' admin_only "a new database is not open to everybody" unset=ok ok='~^admin_'
  app_set ini @ '[couchdb]users_db_security_editable' false "the rights on the accounts stay as they are" unset=ok
  for k in chttpd_auth couch_httpd_auth; do
    app_set ini @ "[$k]users_db_public" false "accounts are not shown to everybody" unset=ok
    app_set ini @ "[$k]password_scheme" pbkdf2 "stored passwords are hard to guess" unset=ok ok='!~^simple$'
  done
  app_set ini @ '[chttpd_auth_lockout]mode' enforce "somebody who tries passwords is shut out" unset=ok ok='~^(warn|enforce)$'
  app_set ini @ '[csp]utils_enable' true "scripts from elsewhere do not run in the web page" unset=ok
  app_set ini @ '[log]level' info "a log is kept" unset=ok ok='!~^(none|emerg|emergency|alert|crit|critical)$'
  v=$(app_get ini @ '[ssl]tls_versions') && [[ $v =~ (sslv3|tlsv1([^.]|$)|tlsv1\.1) ]] && app_set ini @ '[ssl]tls_versions' "['tlsv1.2', 'tlsv1.3']" "old TLS versions are broken" ok="!~(sslv3|tlsv1([^.]|\$)|tlsv1[.]1)"

  if [[ ${COUCHDB_REQUIRE_LOGIN,,} == yes ]]; then app_set ini "$([[ -f $e/local.ini ]] && echo "$e/local.ini" || echo "$def")" '[chttpd]require_valid_user' true "everybody logs in (COUCHDB_REQUIRE_LOGIN)"; app_set ini @ '[chttpd]require_valid_user' true "everybody logs in" unset=ok
  elif [[ $(app_get ini @ '[chttpd]require_valid_user') != true && $(app_get ini @ '[chttpd_auth]require_valid_user') != true ]]; then info "$APP_TITLE: databases without rights of their own can be read without a login; when the README wants a login for everything: COUCHDB_REQUIRE_LOGIN=\"yes\""; fi

  # What a web site or another program may rely on is reported.
  [[ $(app_get ini @ '[chttpd]enable_cors' || app_get ini @ '[httpd]enable_cors') == true && $(app_get ini @ '[cors]origins') == *'*'* ]] && report "$APP_TITLE: web pages from anywhere may use it ([cors] origins = *): name the README's sites instead"
  [[ $(app_get ini @ '[chttpd]authentication_handlers') == *proxy* && $(app_get ini @ '[chttpd_auth]proxy_use_secret') != true ]] && report "$APP_TITLE: it believes any caller's X-Auth-CouchDB-UserName header, administrator included: set [chttpd_auth] proxy_use_secret = true with a secret the proxy knows, or take the proxy handler out of [chttpd] authentication_handlers"
  { [[ $(app_get ini @ '[native_query_servers]enable_erlang_query_server') == true ]] || app_get ini @ '[native_query_servers]erlang' >/dev/null; } && report "$APP_TITLE: Erlang views are on ([native_query_servers]): whoever may write one can run commands as couchdb. Take the setting out unless the README names Erlang views"
  [[ $(app_get ini @ '[prometheus]additional_port') == true ]] && ! databases_loopback "$(app_get ini @ '[prometheus]bind_address' || echo 127.0.0.1)" && report "$APP_TITLE: its statistics are open to the network without a login ([prometheus] bind_address)"

  port=$(app_get ini @ '[chttpd]port') || port=5984; ip=$(app_get ini @ '[chttpd]bind_address') || ip=127.0.0.1
  if databases_local "$port" "bind_address"; then app_set ini @ '[chttpd]bind_address' 127.0.0.1 "only this machine uses it (DATABASES_LOCAL_ONLY)" unset=ok ok='~^(127[.]|::1|localhost)'
  elif ! databases_loopback "$ip" && ! databases_kept "$port" "bind_address"; then report "$APP_TITLE listens on $ip port $port, beyond this machine. When the README has nobody else use it: DATABASES_LOCAL_ONLY=(couchdb)"; fi

  # Administrators. A password still in plain text is turned into a hash when CouchDB starts.
  while IFS=$'\t' read -r n v; do [[ -n $n ]] && app_weak_password "$v" "$n" couch couchdb && report "$APP_TITLE: administrator '$n' has a weak password - choose a long one (tell whoever uses it)"
  done < <(awk 'FNR == 1 { s = 0 } /^[ \t]*[;#]/ { next } /^[ \t]*\[/ { s = ($0 ~ /^[ \t]*\[admins\]/); next } s && index($0, "=") { k = v = $0; sub(/[ \t]*=.*/, "", k); sub(/^[ \t]+/, "", k); sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v); if (v !~ /^-(pbkdf2|hashed)/) print k "\t" v }' "${_APP_LAYERS[@]}")

  # Who knows the cookie runs any command as couchdb. Only a server on its own can change it alone.
  args=$e/vm.args
  if [[ -f $args ]]; then
    grep -qE '^[[:space:]]*-s?name[[:space:]]+[^@[:space:]]+@(127\.0\.0\.1|localhost)[[:space:]]*$' "$args" && local_=1
    v=$(awk '$1 == "-setcookie" { v = $2 } END { gsub(/\047|"/, "", v); print v }' "$args")
    if [[ -n $v ]] && { app_weak_password "$v" monster couchdb couchdb_cookie cookie erlang || [[ $v == monster* ]]; }; then
      # "secret_" in front: the log then shows no more of it.
      if (( local_ )); then app_edit "$args" "a new secret between its nodes, the old one is easy to guess" couchdb_cookie_stream "secret_$(app_password couchdb-cookie)"
      else report "$APP_TITLE: the secret between the nodes of the cluster is easy to guess (-setcookie in $args): give every node the same new one"; fi
    fi
    (( local_ )) && app_edit "$args" "other machines cannot reach its node port" couchdb_dist_stream
    databases_private "$args" couchdb "it holds the secret between the nodes"
  fi
  if v=$(app_get ini @ '[chttpd_auth]secret') && app_weak_password "$v" secret couchdb; then
    if (( local_ )); then app_set ini @ '[chttpd_auth]secret' "$(app_password couchdb-session-secret)" "with the old one anybody could make a login of his own" secret unset=ok ok='~^................'
    else report "$APP_TITLE: [chttpd_auth] secret is easy to guess: give every node of the cluster the same new one"; fi
  fi
  for f in "$e/local.ini" "$e"/local.d/*.ini; do databases_private "$f" couchdb "administrators and their passwords are in it"; done
  app_commit wait=40 probe="databases_http 127.0.0.1:$port" done="new databases closed, a log, settings private"
}

# ---------- PgBouncer ----------
pgbouncer_users() { # userlist -> "name<TAB>password"
  sed -n -E 's/^[[:space:]]*"([^"]*)"[[:space:]]+"([^"]*)".*/\1\t\2/p' "$1" 2>/dev/null; }
pgbouncer_harden() {
  local conf acct=postgres t f inc x n v all=0 good=0 weak="" why="" port k
  if [[ $APP_OS == freebsd ]]; then acct=pgbouncer; conf=$(app_get sh /etc/rc.conf pgbouncer_conf); [[ -f $conf ]] || conf=/usr/local/etc/pgbouncer.ini; else conf=/etc/pgbouncer/pgbouncer.ini; fi
  [[ -f $conf ]] || { report "$APP_TITLE: no settings file $conf"; return; }
  # a %include of a file from no package: out when the README says it reads no other settings file, else named (include_lines)
  include_lines "$APP_TITLE" "pgbouncer|pg-bouncer|pg_bouncer" "$conf" pgbouncer "" '^(auth_type[ \t]*=[ \t]*(any|trust|plain)|listen_addr[ \t]*=[ \t]*(\*|0\.0\.0\.0|::)|user[ \t]*=[ \t]*(root|0)[ \t]*$|log_(connections|disconnections|pooler_errors)[ \t]*=[ \t]*0|(client|server)_tls_(protocols|ciphers)[ \t]*=.*(all|legacy|insecure|tlsv1[.]?[01]?([^.0-9]|$)|null|rc4)|auth_file[ \t]*=|admin_users[ \t]*=)'
  mapfile -t inc < <(sed -n -E 's/^[[:space:]]*%include[[:space:]]+([^[:space:]]+).*/\1/p' "$(_app_now "$conf")")
  app_layers "$conf" "${inc[@]}"
  app_user "$acct" "the pooler needs no root rights" own="/var/log/pgbouncer /var/run/pgbouncer /run/pgbouncer"
  app_set ini @ '[pgbouncer]user' "$acct" "gives up root after the start" unset=ok ok='!~^(root|0)$'
  port=$(app_get ini @ '[pgbouncer]listen_port') || port=6432

  f=$(app_get ini @ '[pgbouncer]auth_file') || f=""
  while IFS=$'\t' read -r n v; do
    all=$((all+1)); [[ -n $v ]] && good=$((good+1)); [[ $v == md5* && ${#v} == 35 || $v == SCRAM-SHA-256* ]] || { app_weak_password "$v" "$n" && weak+=" $n"; }
  done < <(pgbouncer_users "$f")
  [[ -n $weak ]] && report "$APP_TITLE: empty or weak passwords in $f:$weak - change them here and in PostgreSQL (tell whoever uses them)"
  t=$(app_get ini @ '[pgbouncer]auth_type') || t=md5
  case ${t,,} in
    plain) app_set ini @ '[pgbouncer]auth_type' md5 "passwords do not cross the network in plain text" unset=ok ok='!~^plain$' ;;
    any|trust)
      if [[ ${PGBOUNCER_AUTH,,} == no ]]; then info "$APP_TITLE: nobody needs a password (PGBOUNCER_AUTH=no)"
      else
        app_get ini @ '[pgbouncer]auth_user' >/dev/null && good=$((good+1)) all=$((all+1))
        # A name must be in the list even with "trust": with an empty list nobody gets in, so nobody is cut off.
        if [[ $t == trust ]] && (( all == 0 )); then :
        elif (( good == 0 || good < all )); then why="not every name in ${f:-auth_file} has a password"
        elif [[ ${PGBOUNCER_AUTH,,} != yes ]]; then
          why=$({ databases_clients "$port" 'postgres(ql)?://([^:@/"'\''[:space:]]+@)?[^@:/"'\''[:space:]]+:'"$port"'([^0-9]|$)' '(port|Port|PORT)["'\'']?[[:space:]]*(=>|[:=])[[:space:]]*["'\'']?'"$port"'([^0-9]|$)'
            databases_far "$port" "$(app_get ini @ '[pgbouncer]listen_addr' || echo 127.0.0.1)"; } | paste -sd';' -); fi
        if [[ -z $why ]]; then app_set ini @ '[pgbouncer]auth_type' md5 "everybody needs a password, also for the admin console" unset=ok ok='!~^(any|trust)$'
        else end_warn "$APP_TITLE: nobody needs a password (auth_type = $t)$([[ $t == any ]] && echo ", every name is administrator"). Not switched on: $why. When the README wants one: PGBOUNCER_AUTH=\"yes\""; fi
      fi ;;
    hba) x=$(app_get ini @ '[pgbouncer]auth_hba_file') && grep -qE '^[[:space:]]*host.*[[:space:]]trust([[:space:]]|$)' "$x" 2>/dev/null && report "$APP_TITLE: some addresses need no password ('trust' in $x): use scram-sha-256 or md5 there" ;;
  esac
  x=$(app_get ini @ '[pgbouncer]admin_users') && [[ -n $x ]] && info "$APP_TITLE: may stop it and change its settings: $x (admin_users)"
  for k in client server; do
    app_set ini @ "[pgbouncer]${k}_tls_protocols" secure "old TLS versions are broken" unset=ok ok='!~(all|legacy|tlsv1[.][01]|tlsv1([^.]|$)|sslv)'
    app_set ini @ "[pgbouncer]${k}_tls_ciphers" secure "weak ciphers can be read by others" unset=ok ok='!~(^(all|insecure|legacy|compat)$|(^|:)[+]?(anull|enull|null|export|exp|rc4|low)(:|$))'
  done
  for k in log_connections log_disconnections log_pooler_errors; do app_set ini @ "[pgbouncer]$k" 1 "who connects is in the log" unset=ok; done
  x=$(app_get ini @ '[pgbouncer]listen_addr') || x=127.0.0.1
  if databases_local "$port" "listen_addr"; then app_set ini @ '[pgbouncer]listen_addr' 127.0.0.1 "only this machine uses it (DATABASES_LOCAL_ONLY)" unset=ok ok='~^(127[.][0-9.]*|localhost|::1)$'
  elif [[ -n $x ]] && ! databases_loopback "$x" && ! databases_kept "$port" "listen_addr"; then report "$APP_TITLE listens on $x port $port, beyond this machine. When the README has nobody else use it: DATABASES_LOCAL_ONLY=(pgbouncer)"; fi
  for x in "${_APP_LAYERS[@]}" "$f"; do databases_private "$x" "$acct" "database passwords are in it"; done
  x=$(app_get ini @ '[pgbouncer]client_tls_key_file') && databases_private "$x" "$acct" "it is a private key"
  app_commit done="passwords needed, connections logged, settings private"
}

# ---------- ActiveMQ ----------
activemq_plain() { awk '{ s = s $0 "\n" } END { while ((i = index(s, "<!--")) > 0) { j = index(substr(s, i), "-->"); if (!j) break; s = substr(s, 1, i - 1) substr(s, i + j + 2) } printf "%s", s }' "$1"; }   # without comments
activemq_tags() { activemq_plain "$1" | tr '\n' ' ' | grep -oE "<$2[ >/][^>]*>?"; }
activemq_attr() { sed -n -E "s/.*[[:space:]]$1[[:space:]]*=[[:space:]]*[\"']([^\"']*)[\"'].*/\\1/p"; }
activemq_auth_stream() { sed -E '/<property[^>]*name="authenticate"/s/value="false"/value="true"/' "$1"; }
activemq_local_stream() { sed -E '/<transportConnector|name="host"|^jetty\.(http|ssl)\.host/s/0\.0\.0\.0/127.0.0.1/g; s/^(jetty\.(http|ssl)\.host=)$/\1127.0.0.1/' "$1"; }
activemq_xml_ok() { # files: they can still be read as XML
  local py; py=$(command -v python3) || return 0
  "$py" -I -c 'import sys, xml.dom.minidom as m
for f in sys.argv[1:]: m.parse(f)' "$@"
}
activemq_conf() { # one folder of settings
  local d=$1 x=$1/activemq.xml f v u p n ips
  [[ -f $x ]] || return 0
  XML+=" $x"
  # The broker itself
  n=$(activemq_tags "$x" authenticationUser | wc -l)
  if ! activemq_plain "$x" | grep -qE '<(jaas|simple)[A-Za-z]*Plugin|AuthenticationPlugin|shiroPlugin'; then
    ips=$(activemq_tags "$x" transportConnector | activemq_attr uri | grep -vE '//(127\.|localhost|\[::1\])' | paste -sd' ' -)
    [[ -n $ips ]] && end_warn "$APP_TITLE: whoever reaches it can read and send every message without a login ($x has no authentication plug-in; it listens on ${ips//&amp;/&}). Give the README's programs accounts (simpleAuthenticationPlugin) and change them at the same time"
  elif [[ $(activemq_tags "$x" simpleAuthenticationPlugin | activemq_attr anonymousAccessAllowed) == true ]]; then
    if (( n )); then app_set xml "$x" beans/broker/plugins/simpleAuthenticationPlugin@anonymousAccessAllowed false "everybody logs in" unset=ok
    else report "$APP_TITLE: $x lets everybody in without a login and has no accounts: add authenticationUser entries, then take anonymousAccessAllowed out"; fi
  fi
  while IFS= read -r v; do u=$(activemq_attr username <<<"$v"); p=$(activemq_attr password <<<"$v")
    [[ $p == \$\{* ]] && continue; app_weak_password "$p" "$u" system manager && report "$APP_TITLE: account '$u' in $x has a weak password (tell the programs that use it)"
  done < <(activemq_tags "$x" authenticationUser)
  activemq_plain "$x" | grep -qE 'ProcessBuilder|java\.lang\.Runtime|ScriptEngine' && end_warn "$APP_TITLE: $x starts a program of its own when the broker starts (ProcessBuilder): look at it and take it out"
  v=$(activemq_tags "$x" managementContext | grep createConnector)
  if [[ $(activemq_attr createConnector <<<"$v") == true ]]; then
    p=$(activemq_attr connectorPort <<<"$v"); DATABASES_CLOSES+=" ${p:-1099}"; app_set xml "$x" beans/broker/managementContext/managementContext@createConnector false "remote management (JMX) has no password" unset=ok
  fi
  v=""   # the web console: jetty.xml up to 6.1, the folder jetty and jetty-spring.properties later
  f=$d/jetty.xml
  if [[ -f $f ]]; then XML+=" $f"; app_edit "$f" "the web console asks for a login" activemq_auth_stream
    v=$(activemq_plain "$f" | grep -A3 'id="jettyPort"' | grep 'name="host"' | activemq_attr value); fi
  f=$d/jetty-spring.properties
  if [[ -f $f ]]; then v=$(app_get eq "$f" jetty.http.host) || v=0.0.0.0
    [[ $(app_get eq "$f" jettyXmlFiles) == *jetty-security.xml* ]] || end_warn "$APP_TITLE: the web console asks for no login: put jetty-security.xml back into jettyXmlFiles in $f"; fi
  if databases_local "61616 8161" "host|jetty.http.host" "$x"; then for f in "$x" "$d/jetty.xml" "$d/jetty-spring.properties"; do app_edit "$f" "only this machine uses it (DATABASES_LOCAL_ONLY)" activemq_local_stream; done
  elif [[ -n $v ]] && grep -qE '^[[:space:]]*<import[^>]*jetty' "$x" && ! databases_loopback "$v" && ! databases_kept 8161 "jetty.http.host" "$d/jetty-spring.properties"; then report "$APP_TITLE: the web console is open to the network (host $v in $d): 127.0.0.1 is the package's own value"; fi
  # Accounts of the console: "name: password, role" and "name=password"
  while IFS= read -r v; do u=${v%%[:=]*}; p=${v#*[:=]}; p=${p# }; p=${p%%,*}; [[ $p == OBF:* || $p == MD5:* || $p == CRYPT:* ]] && continue
    app_weak_password "$p" "$u" activemq && report "$APP_TITLE: account '${u// /}' of the web console or the broker has a weak or the default password in $d (jetty-realm.properties, users.properties): choose a long one, tell whoever uses it"
  done < <(sort -u <(grep -hsE '^[^#[:space:]]+[[:space:]]*[:=]' "$d/jetty-realm.properties") <(grep -hsE '^[^#[:space:]]+[[:space:]]*[:=]' "$d/users.properties"))
  grep -qE '^[^/*]*GuestLoginModule' "$d/login.config" 2>/dev/null && report "$APP_TITLE: people without an account are let in as guest (GuestLoginModule in $d/login.config)"
  app_set eq "$d/log4j2.properties" rootLogger.level INFO "a log is kept" unset=ok ok='!~^(off|fatal|error)$'
  app_edit "$d/log4j.properties" "a log is kept" activemq_log_stream
  for f in "$x" "$d"/{credentials,credentials-enc,users,groups,jetty-realm}.properties "$d/jmx.password" "$d"/*.ks; do databases_private "$f" activemq "passwords or keys are in it"; done
}
activemq_log_stream() { sed -E 's/^(log4j\.rootLogger[[:space:]]*=[[:space:]]*)(OFF|FATAL|ERROR|off|fatal|error)/\1INFO/' "$1"; }
activemq_words() { local t; t=$(mktemp "$_APP_T/w.XXXXXX") || return 1; printf 'X="%s"\n' "$1" >"$t"; databases_jvm_stream "$t" | sed -E 's/^X="(.*)"$/\1/'; }
activemq_harden() {
  local d dirs=() v w XML="" DATABASES_CLOSES="" envs=()
  if [[ $APP_OS == freebsd ]]; then dirs=(/usr/local/etc/activemq)
  else for d in /etc/activemq/instances-enabled/* /opt/activemq/conf /opt/apache-activemq*/conf; do [[ -d $d ]] && dirs+=("$d"); done; fi
  (( ${#dirs[@]} )) || { report "$APP_TITLE: no settings found (Debian and Ubuntu: link a folder of /etc/activemq/instances-available into instances-enabled)"; return; }
  app_user activemq "the broker needs no root rights" own="/var/db/activemq /var/log/activemq /var/lib/activemq"
  for d in "${dirs[@]}"; do activemq_conf "$d"; [[ -f $d/options ]] && envs+=("$d/options"); [[ -f ${d%/conf}/bin/env ]] && envs+=("${d%/conf}/bin/env"); done
  [[ $APP_OS == linux ]] && envs+=(/etc/default/activemq)
  databases_jvm "${envs[@]}"
  if [[ $APP_OS == freebsd ]]; then
    app_rc activemq_audit_log YES "who does what is in the audit log" unset=ok
    v=$(app_get sh /etc/rc.conf activemq_javargs) && { w=$(activemq_words "$v"); [[ $w == "$v" ]] || { DATABASES_CLOSES+=" $(grep -oE 'address=[^ ,"]*|jmxremote(\.rmi)?\.port=[0-9]+' <<<"$v" | sed 's/.*[=:]//' | tr '\n' ' ')"; app_rc activemq_javargs "$w" "no Java debugger, no remote management without a password"; }; }
  fi
  for v in "${envs[@]}"; do
    [[ -f $v ]] && [[ $(app_get sh "$v" ACTIVEMQ_USER) == root ]] && id activemq >/dev/null 2>&1 || continue
    app_together; app_set sh "$v" ACTIVEMQ_USER activemq "the broker needs no root rights"
    w=/var/lib/activemq; [[ $v == */bin/env ]] && w=${v%/bin/env}; app_do "what it wrote as root goes to its own account" _app_chown - activemq "$w/data" "$w/tmp" "$w/main" /var/lib/activemq; app_apart
  done
  [[ ${#_APP_OP[@]} == 0 ]] && databases_as_root && report "$APP_TITLE runs as root: give its service an account of its own (activemq) that owns its data"
  grep -qsE '^[^#]*SERIALIZABLE_PACKAGES=["'\'']?\*' "${envs[@]}" /etc/rc.conf && report "$APP_TITLE: messages may hold any Java object (SERIALIZABLE_PACKAGES=*): name the packages the programs need"
  app_commit check="activemq_xml_ok$XML" wait=90 closes="$DATABASES_CLOSES" probe="app_http_ok http://127.0.0.1:8161/admin/" done="own account, console with a login, no remote management, settings private"
}

# ---------- NATS ----------
# Its settings are JSON, YAML and "key = value" at the same time. nats_server_top works on simple settings outside of any block.
nats_server_top() { # get|set|off|block FILE "KEY|OTHER-SPELLING" [VALUE]; block: 0 when the key is there, also with a { block }
  _OP=$1 _KS="|$3|" _V=${4:-} awk '
    function blank(s,   i, c, q, o) { o = ""; q = ""   # the line without the text in quotes and without a comment
      for (i = 1; i <= length(s); i++) { c = substr(s, i, 1)
        if (q != "") { if (c == q) q = ""; o = o "_"; continue }
        if (c == "\"" || c == "\047") { q = c; o = o "_"; continue }
        if (c == "#" || (substr(s, i, 2) == "//" && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/))) break
        o = o c } return o }
    BEGIN { op = ENVIRON["_OP"] }
    !begun && !/^[ \t]*((#|\/\/).*)?\r?$/ { begun = 1; if ($0 ~ /^[ \t]*\{[ \t\r]*$/) { depth = -1 } }   # all of it in one { }, as JSON
    { b = blank($0); d0 = depth; t = b; o = gsub(/[{(\[]/, "", t); c = gsub(/[})\]]/, "", t); depth += o - c
      if (op == "block") { if (d0 == 0 && match(b, /^[ \t]*["\047_]?[A-Za-z_]+["\047_]?[ \t]*[:={ \t]/)) { k = substr($0, 1, RLENGTH); gsub(/["\047:={ \t]/, "", k); if (index(ENVIRON["_KS"], "|" tolower(k) "|")) found = 1 } next }
      if (d0 == 0 && o == 0 && match(b, /^[ \t]*["\047_]?[A-Za-z_]+["\047_]?[ \t]*[:= \t][ \t]*/)) {
        pre = substr($0, 1, RLENGTH); k = pre; gsub(/["\047:= \t]/, "", k)
        v = substr($0, RLENGTH + 1, length(b) - RLENGTH); rest = substr($0, length(b) + 1); if (match(v, /[ \t;,\r]+$/)) { rest = substr(v, RSTART) rest; v = substr(v, 1, RSTART - 1) }
        if (index(ENVIRON["_KS"], "|" tolower(k) "|")) {
          if (op == "get") { gsub(/["\047]/, "", v); val = v; found = 1 }
          else if (op == "off") { print "# disabled by cp scripts: " $0; next }
          else { print pre ENVIRON["_V"] rest; next } } }
      if (op != "get") print }
    END { if ((op == "get" || op == "block") && !found) exit 1; if (op == "get") print val }' "$2"
}
nats_server_get() { local f v rc=1; for f in "${_APP_LAYERS[@]}"; do v=$(nats_server_top get "$(_app_now "$f")" "$1") && { rc=0; printf '%s\n' "$v"; break; }; done; return $rc; }
nats_server_put() { nats_server_top set "$1" "$2" "$3"; }
nats_server_away() { nats_server_top off "$1" "$2"; }
nats_server_web() { # file key-spellings host:port: "http_port: 8222" cannot hold an address, "http" can
  nats_server_top set "$1" "$2" "\"$3\"" | awk -v k="$2" '{ t = tolower($0); if (match(t, /^[ \t]*["\047]?(http_port|monitor_port)["\047]?/)) sub(/["\047]?[hHmM][A-Za-z]*_[A-Za-z]*["\047]?/, "http"); else if (match(t, /^[ \t]*["\047]?https_port["\047]?/)) sub(/["\047]?[hH][A-Za-z]*_[A-Za-z]*["\047]?/, "https") } { print }'; }
nats_server_host() { if nats_server_top get "$1" host\|net\|addr\|listen >/dev/null; then nats_server_top set "$1" host\|net\|addr 127.0.0.1 | sed -E 's/^([[:space:]]*"?listen"?[[:space:]]*[:=]?[[:space:]]*"?)([^"#[:space:]]*:)?([0-9]+)/\1127.0.0.1:\3/'; else awk '!d && /^[ \t]*\{[ \t\r]*$/ { print; print "host: 127.0.0.1"; d = 1; next } !d && !/^[ \t]*((#|\/\/).*)?\r?$/ { print "host: 127.0.0.1"; d = 1 } { print } END { if (!d) print "host: 127.0.0.1" }' "$1"; fi; }
nats_server_tls() { sed -E 's/^([^#]*min_version["'\'']?[[:space:]]*[:=]?[[:space:]]*["'\'']?)1\.[01](["'\''[:space:],;}]|$)/\11.2\2/; s/^([^#]*allow_insecure_cipher_suites["'\'']?[[:space:]]*[:=]?[[:space:]]*)(true|yes|on)/\1false/' "$1"; }
nats_server_secrets() { # file -> "user<TAB>password" pairs, tokens as user "token"
  sed -E 's/^[[:space:]]*(#|\/\/).*//; s/[[:space:]]#.*//' "$1" | tr '{},;[]' '\n\n\n\n\n\n' | awk '
    { t = $0; gsub(/^[ \t]+|[ \t\r]+$/, "", t); if (!match(t, /^["\047]?[A-Za-z_]+["\047]?[ \t]*[:= \t]/)) next
      k = tolower(substr(t, 1, RLENGTH)); gsub(/["\047:= \t]/, "", k); v = substr(t, RLENGTH + 1); sub(/^[ \t:=]+/, "", v); gsub(/^["\047]|["\047]$/, "", v)
      if (k == "user" || k == "username") u = v; else if (k == "password" || k == "pass") { print u "\t" v; u = "" } else if (k == "token") print "token\t" v }'; }
nats_server_harden() {
  local conf where i f ip v p k n fl secret=0 login=0 closes=""
  where=unit; [[ $APP_OS == freebsd ]] && where=rc:nats_options
  conf=$(app_arg_get $where '--config|-c'); [[ -f $conf ]] || conf=$(app_file "$APP_ETC/nats-server.conf" "$APP_ETC/nats/nats-server.conf" "$APP_ETC/nats.conf") || { report "$APP_TITLE: no settings file found"; return; }
  app_layers "$conf"
  while IFS= read -r f; do [[ $f == /* ]] || f=${conf%/*}/${f#./}; [[ -f $f ]] && _APP_LAYERS+=("$f"); done < <(sed -n -E 's/^[[:space:]]*include[[:space:]]+["'\'']?([^"'\''[:space:];]+).*/\1/p' "$conf")
  app_user nats "the message server needs no root rights" own="$(nats_server_get store_dir\|store_directory) /var/log/nats"

  # Trace writes every message into the log, the passwords of the clients with them.
  for k in debug trace trace_verbose; do v=$(nats_server_get $k); [[ ${v,,} == true || ${v,,} == yes || ${v,,} == on ]] && app_edit @ "$k off: it writes what people send into the log" nats_server_put $k false; done
  for fl in '-D|--debug' '-V|--trace' -VV -DV -DVV; do app_arg_drop $where "$fl" "what people send does not go into the log"; done
  v=$(nats_server_get prof_port) && (( ${v//[!0-9]/} + 0 )) && { closes+=" $v"; app_edit @ "no profiling port: it shows the memory to everybody" nats_server_away prof_port; }
  v=$(app_arg_get $where --profile) && { closes+=" $v"; app_arg_drop $where --profile "no profiling port" value; }
  [[ $(nats_server_get logfile\|log_file) == /dev/null ]] && app_edit @ "a log is kept" nats_server_away logfile\|log_file

  ip=$(nats_server_get host\|net\|addr) || { ip=$(nats_server_get listen) && { [[ $ip == *:* ]] && ip=${ip%:*} || ip=0.0.0.0; }; } || ip=0.0.0.0
  v=$(app_arg_get $where '-a|--net|--addr') && ip=$v
  # The status pages (/connz, /varz, ...) show who is connected and need no password. A port alone means the address above.
  for k in http https; do
    v=$(nats_server_get "$k|${k}_port$([[ $k == http ]] && echo '|monitor_port')") || continue
    p=${v##*:}; i=$ip; [[ $v == *:* ]] && i=${v%:*}
    [[ $p =~ ^[0-9]+$ ]] && (( p )) || continue; databases_loopback "${i:-0.0.0.0}" && continue
    if listen_stays "$APP_TITLE status pages" "$p" "$k|${k}_port|monitor_port"; then report "$APP_TITLE: its status pages on port $p need no password, and the config opens that port: let only the README's monitoring machine in"
    else app_edit @ "the status pages, which need no password, only on this machine" nats_server_web "$k|${k}_port|$([[ $k == http ]] && echo monitor_port)" "127.0.0.1:$p"; fi
  done
  v=$(app_arg_get $where '-m|--http_port') && ! databases_loopback "$ip" && report "$APP_TITLE: its status pages on port $v need no password (-m in its command line): write 'http: \"127.0.0.1:$v\"' into $conf instead"
  app_edit @ "old TLS versions and ciphers are broken" nats_server_tls

  for f in "${_APP_LAYERS[@]}"; do
    nats_server_top block "$f" 'authorization|accounts|operator|operators|resolver|trusted|trusted_keys' && login=1
    while IFS=$'\t' read -r n v; do secret=1; [[ $v == \$* ]] && continue; app_weak_password "$v" "$n" nats token && report "$APP_TITLE: '$n' has a weak password in $f - choose a long one (tell the programs that use it)"; done < <(nats_server_secrets "$f")
  done
  if app_arg_get $where '--user|--pass|--auth' >/dev/null; then login=1; report "$APP_TITLE: its password stands in the command line, where every user can read it: move it into an authorization block of $conf"; fi
  v=$(nats_server_get no_auth_user) && report "$APP_TITLE: whoever does not log in gets the rights of '$v' (no_auth_user in $conf): check that against the README"
  p=$(nats_server_get port) || p=$(nats_server_get listen) || p=4222; p=${p##*:}; [[ $p =~ ^[0-9]+$ ]] || p=4222
  if databases_local "$p" "host|net|addr|listen" "$conf"; then databases_loopback "$ip" || app_edit "$conf" "only this machine uses it (DATABASES_LOCAL_ONLY)" nats_server_host
  elif ! databases_loopback "$ip"; then databases_kept "$p" "host|net|addr|listen" "$conf"
    if (( login )); then info "$APP_TITLE listens on $ip, with a login"; else end_warn "$APP_TITLE: whoever reaches it can read and send every message without a login. Give the README's programs accounts (authorization { users = [...] } in $conf) and change them at the same time, or, when only this machine uses it: DATABASES_LOCAL_ONLY=(nats-server)"; fi
  fi
  if (( secret )); then for f in "${_APP_LAYERS[@]}"; do databases_private "$f" nats "passwords are in it"; done; else app_nowrite "$conf" "nobody else changes the settings"; fi
  app_commit check="nats-server -t -c $conf" closes="$closes" done="no debug output, status pages local, own account"
}
