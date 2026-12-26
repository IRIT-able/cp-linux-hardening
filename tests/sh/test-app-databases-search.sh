#!/usr/bin/env bash
# lib/apps/databases.sh with the real Elasticsearch 8 (its maker's Debian package, 620 MB) and, with SEARCH=opensearch or
# "both", OpenSearch 2 with its security plug-in (290 MB): no login, a debugger port and web pages from anywhere are repaired, the server
# starts again and asks for a login, a second run changes nothing. Neither is in Debian or Ubuntu. The FreeBSD part edits
# files written like the ports' samples; the programs themselves were not run on FreeBSD.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
SEARCH=${SEARCH:-both}
as() { echo "setpriv --reuid=$1 --regid=$1 --init-groups ${*:2}"; }
runs() { ps -o user= -p "$(cat "$SD/pid/$1")" 2>/dev/null | tr -d ' ' | cut -c1-8; }
q() { curl -ks -m 10 -o /dev/null -w '%{http_code}' "${@:2}" "$1"; }
for u in elasticsearch opensearch; do id $u >/dev/null 2>&1 || useradd -r -U $u; done
WAIT_UP='for i in {1..150}; do c=$(curl -ks -m 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:9200/ https://127.0.0.1:9200/); [[ $c == *[24]0[013]* ]] && exit 0; kill -0 $(cat $PIDFILE) || exit 1; sleep 1; done; exit 1'
export APP_WAIT=150
# systemd waits for the old process to end; so do these starts.
GONE='gone() { for i in {1..200}; do pgrep -u $1 java >/dev/null || break; sleep 0.2; done; }; gone'

# ---------- the edits alone, with stand-ins: FreeBSD's files, both ways to write a key, version 7 ----------
for p in elasticsearch opensearch; do
  apps_env freebsd databases; apps_conf "REQUIRED_SERVICES=($p)"; B=/usr/local/lib/$p; D=/usr/local/etc/$p; rm -rf $B $D; mkdir -p $B/{bin,lib,plugins} $D; touch $B/bin/$p; [[ $p == elasticsearch ]] && touch $B/lib/elasticsearch-8.19.26.jar || mkdir -p $B/plugins/opensearch-security
  printf 'path.data: /var/db/%s\npath.logs: /var/log/%s\nxpack.ml.enabled: false\nhttp:\n  cors:\n    enabled: true\n    allow-origin: "*"\naction.destructive_requires_name: false\nlogger.level: "OFF"\nreindex.remote.whitelist: ["*:*"]\n' $p $p >$D/$p.yml
  if [[ $p == elasticsearch ]]; then printf 'xpack:\n  security:\n    enabled: false\n    http:\n      ssl:\n        supported_protocols: ["TLSv1", "TLSv1.1", "TLSv1.2"]\n    authc.anonymous:\n      username: guest\n      roles: superuser\n' >>$D/$p.yml
  else printf 'plugins.security.disabled: true\nplugins.security.ssl.transport.pemcert_filepath: node.pem\nplugins.security.audit.type: noop\n' >>$D/$p.yml; fi
  printf 'rootLogger.level = off\n' >$D/log4j2.properties; printf -- '-Xms1g\n-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005\n' >$D/jvm.options; chmod 666 $D/$p.yml
  svc $p 9200 5005; svc_hook $p "echo 9200 >$SD/listen/$p"; app_cycle $D/$p.yml $D/log4j2.properties $D/jvm.options
  eq "$p on FreeBSD: cors, delete, log" "false true INFO info" "$(app_v enabled <(sed -n '/cors:/,/origin/p' $D/$p.yml)) $(app_v action.destructive_requires_name $D/$p.yml) $(app_v logger.level $D/$p.yml) $(app_v rootLogger.level $D/log4j2.properties)"
  eq "$p on FreeBSD: no debugger, no copying from anywhere" "1 1" "$(grep -c '^# disabled.*jdwp' $D/jvm.options) $(grep -c '^# disabled.*whitelist' $D/$p.yml)"
  eq "$p on FreeBSD: settings private" "640 root:$p" "$(mode $D/$p.yml)"
  if [[ $p == elasticsearch ]]; then eq "$p on FreeBSD: login, TLS, no rights for strangers" "    enabled: true 1 1" "$(grep -A1 '^  security' $D/$p.yml | tail -1) $(grep -c 'supported_protocols: \["TLSv1.3", "TLSv1.2"\]' $D/$p.yml) $(grep -c '^# disabled.*roles: superuser' $D/$p.yml)"
  else eq "$p on FreeBSD: login, audit" "false internal_opensearch" "$(app_v plugins.security.disabled $D/$p.yml) $(app_v plugins.security.audit.type $D/$p.yml)"; fi
  # who would be cut off
  mkdir -p /srv/shop; printf 'search:\n  url: http://localhost:9200\n' >/srv/shop/app.yml; if [[ $p == elasticsearch ]]; then echo 'xpack.security.enabled: false'; else printf 'plugins.security.disabled: true\nplugins.security.ssl.transport.pemcert_filepath: node.pem\n'; fi >$D/$p.yml
  app_run --apply; eq "$p: a program without a login: left and reported" 1 "$(has '/srv/shop/app.yml connects without a login')"
  printf '  username: shop\n  password: x\n' >>/srv/shop/app.yml; app_run --apply; eq "$p: a program with a login is no obstacle" 0 "$(has 'Not switched on')"
  sed -i -E 's/^(xpack.security.enabled: |plugins.security.disabled: ).*/\1OFF/; s/^(xpack.*)OFF/\1false/; s/^(plugins.*)OFF/\1true/' $D/$p.yml; printf 'output.elasticsearch:\n  hosts: ["localhost:9200"]\n  #username: "x"\n' >/srv/shop/app.yml; app_run --apply; eq "$p: a log shipper with an address only: left and reported" 1 "$(has '/srv/shop/app.yml connects without a login')"; rm -rf /srv/shop
done
apps_env freebsd databases; apps_conf 'REQUIRED_SERVICES=(elasticsearch8)'; D=/usr/local/etc/elasticsearch; rm /usr/local/lib/elasticsearch/lib/*; touch /usr/local/lib/elasticsearch/lib/elasticsearch-7.17.9.jar; printf 'path.data: /var/db/elasticsearch\nnetwork.host: 0.0.0.0\n' >$D/elasticsearch.yml; rm -f $D/jvm.options $D/log4j2.properties; svc elasticsearch 9200
app_run --apply; eq "version 7 without a login: reported, not changed; open address too" "1 1 0" "$(has 'version 7 comes without a login') $(has 'listens on 0.0.0.0') $(grep -c security $D/elasticsearch.yml)"
apps_conf 'ELASTICSEARCH_AUTH="yes"' 'DATABASES_LOCAL_ONLY=(elasticsearch)'; app_run --apply; eq "ELASTICSEARCH_AUTH=yes, DATABASES_LOCAL_ONLY" "true 127.0.0.1" "$(app_v xpack.security.enabled $D/elasticsearch.yml) $(app_v network.host $D/elasticsearch.yml)"
rm -rf /usr/local/lib/elasticsearch /usr/local/lib/opensearch

# ---------- the real Elasticsearch ----------
if [[ $SEARCH == both || $SEARCH == elasticsearch ]]; then
  if curl -fsS -m 200 -o "$HW/es.deb" https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.19.0-amd64.deb 2>"$HW/dl" && dpkg -i "$HW/es.deb" >"$HW/dpkg" 2>&1; then
    rm -f "$HW/es.deb"; C=/etc/elasticsearch/elasticsearch.yml; J=/etc/elasticsearch/jvm.options.d/site.options
    apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(elasticsearch)'; echo -e '-Xms512m\n-Xmx512m' >$J; cp $C "$HW/es.yml"
    # the installed files need nothing
    svc elasticsearch; app_run --apply; eq "elasticsearch: stock file unchanged" "" "$(diff "$HW/es.yml" $C)"; eq "elasticsearch: stock: a login is needed" 1 "$(has 'Elasticsearch: a login is needed, own account')"
    # weak
    sed -i -E 's/^(xpack.security.enabled|  enabled): true/\1: false/; s/^http.host:.*/http.host: 127.0.0.1/' $C; printf 'discovery.type: single-node\nhttp.cors.enabled: true\nhttp.cors.allow-origin: "*"\naction.destructive_requires_name: false\nxpack.ml.enabled: false\n' >>$C; sed -i '/^cluster.initial_master_nodes/d' $C
    echo '-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005' >>$J; chmod 664 $C
    svc_hook elasticsearch "$GONE elasticsearch; ulimit -n 65535; export ES_PATH_CONF=/etc/elasticsearch; $(as elasticsearch /usr/share/elasticsearch/bin/elasticsearch) >/tmp/es.log 2>&1 & echo \$! >\$PIDFILE; $WAIT_UP"
    "$FAKE/svc-do" restart elasticsearch; eq "elasticsearch: the weak one lets anybody in, the debugger port is open" "200 1" "$(q http://127.0.0.1:9200/_cat/indices) $(ss -H -lnt | grep -c ':5005 ')"
    : >"$SD/calls"; app_cycle $C $J
    eq "elasticsearch: it refuses strangers" "elastics 401 0" "$(runs elasticsearch) $(q http://127.0.0.1:9200/_cat/indices) $(ss -H -lnt | grep -c ':5005 ')"
    eq "elasticsearch: settings" "true false true" "$(app_v xpack.security.enabled $C) $(app_v http.cors.enabled $C) $(app_v action.destructive_requires_name $C)"
    eq "elasticsearch: settings private, how to set the password" "640 1" "$(/usr/bin/stat -c %a $C) $(has 'elasticsearch-reset-password')"
    grep -E 'ERROR|refused' "$OUT"; for i in {1..30}; do printf 'changeme\nchangeme\n' | /usr/share/elasticsearch/bin/elasticsearch-reset-password -b -i -u elastic --url http://127.0.0.1:9200 >"$HW/pw" 2>&1 && break; sleep 2; done
    app_run --audit; eq "elasticsearch: a well-known administrator password is told" 1 "$(has "administrator 'elastic' has a well-known password")"
    "$FAKE/svc-do" stop elasticsearch; apps_stop; sleep 2
  else echo "SKIP the real Elasticsearch: $(tail -1 "$HW/dl" "$HW/dpkg" 2>/dev/null | tr '\n' ' ')"; fi
fi

# ---------- the real OpenSearch ----------
if [[ $SEARCH == both || $SEARCH == opensearch ]]; then
  O=/usr/share/opensearch; C=/etc/opensearch/opensearch.yml; mkdir -p $O /var/lib/opensearch /var/log/opensearch
  if curl -fsS -m 150 https://artifacts.opensearch.org/releases/core/opensearch/2.19.1/opensearch-min-2.19.1-linux-x64.tar.gz 2>"$HW/dl" | tar -xzf - -C $O --strip-components=1 2>/dev/null &&
     curl -fsS -m 60 -o "$HW/sec.zip" https://repo1.maven.org/maven2/org/opensearch/plugin/opensearch-security/2.19.1.0/opensearch-security-2.19.1.0.zip 2>"$HW/dl" && $O/bin/opensearch-plugin install -b "file://$HW/sec.zip" >"$HW/dl" 2>&1; then
    OPENSEARCH_INITIAL_ADMIN_PASSWORD=Xk9-Truhe-Wolke-88 bash $O/plugins/opensearch-security/tools/install_demo_configuration.sh -y -i >"$HW/demo" 2>&1
    chmod -R a+rX $O   # the archive lets only its owner into the Java folder
    mv $O/config /etc/opensearch; ln -s /etc/opensearch $O/config; chown -R opensearch: /etc/opensearch /var/lib/opensearch /var/log/opensearch $O/logs
    printf 'path.data: /var/lib/opensearch\npath.logs: /var/log/opensearch\ndiscovery.type: single-node\nplugins.security.disabled: true\nhttp.cors.enabled: true\nhttp.cors.allow-origin: "*"\n' >>$C
    sed -i 's/audit.type: .*/audit.type: noop/' $C; echo -e '-Xms512m\n-Xmx512m\n-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005' >/etc/opensearch/jvm.options.d/site.options
    sed -i 's/anonymous_auth_enabled: false/anonymous_auth_enabled: true/' /etc/opensearch/opensearch-security/config.yml; chmod 644 $C /etc/opensearch/*.pem
    apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(opensearch)'; svc opensearch
    svc_hook opensearch "$GONE opensearch; ulimit -n 65535; $(as opensearch $O/bin/opensearch) >/tmp/os.log 2>&1 & echo \$! >\$PIDFILE; $WAIT_UP"
    "$FAKE/svc-do" restart opensearch; eq "opensearch: the weak one lets anybody in" 200 "$(q http://127.0.0.1:9200/_cat/indices)"; kill -0 "$(cat "$SD/real/opensearch" 2>/dev/null)" 2>/dev/null || tail -15 /tmp/os.log | cut -c1-300
    app_cycle $C /etc/opensearch/jvm.options.d/site.options /etc/opensearch/opensearch-security/config.yml
    for i in {1..40}; do [[ $(q https://127.0.0.1:9200/_cat/indices) == 401 ]] && break; sleep 1; done
    eq "opensearch: it refuses strangers, the administrator comes in" "opensear 401 200" "$(runs opensearch) $(q https://127.0.0.1:9200/_cat/indices) $(q https://127.0.0.1:9200/_cat/indices -u admin:Xk9-Truhe-Wolke-88)"
    eq "opensearch: settings" "false internal_opensearch false 1" "$(app_v plugins.security.disabled $C) $(app_v plugins.security.audit.type $C) $(app_v http.cors.enabled $C) $(grep -c 'anonymous_auth_enabled: false' /etc/opensearch/opensearch-security/config.yml)"
    eq "opensearch: demo certificates and demo passwords reported" "1 1" "$(has 'public demo certificates') $(has 'internal_users.yml: kibanaserver kibanaro logstash readall snapshotrestore')"
    eq "opensearch: keys private" "640 640" "$(/usr/bin/stat -c %a $C /etc/opensearch/kirk-key.pem | paste -sd' ')"
    grep -E 'ERROR|refused' "$OUT"; "$FAKE/svc-do" stop opensearch
  else echo "SKIP the real OpenSearch: $(tail -1 "$HW/dl" 2>/dev/null)"; fi
fi
apps_end
