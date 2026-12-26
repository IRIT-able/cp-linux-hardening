#!/usr/bin/env bash
# lib/apps/databases.sh with the real ActiveMQ: the package of Debian and Ubuntu (a broker without a web console) and, when
# it can be fetched, Apache's own 5.18 in /opt/activemq (with the console; it needs Java 11). Weak settings are repaired, the broker starts and
# keeps its port, a second run changes nothing. FreeBSD's port 6.4 (settings files as its samples): edits only, not run.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq --no-install-recommends activemq >"$HW/apt" 2>&1 </dev/null
apps_need /usr/bin/activemq activemq
export APP_WAIT=60
q() { curl -s -m 10 -o /dev/null -w '%{http_code}' "${@:2}" "$1"; }
listens() { ss -H -lnt | grep -cE ":$1 "; }
UP='for i in {1..60}; do p=$(pgrep -f "activemq.*[j]ar start" | head -1); [[ -n $p ]] && ss -H -lnt | grep -q ":61616 " && { echo $p >$PIDFILE; sleep 1; exit 0; }; sleep 0.5; done; exit 1'

# ---------- the package of Debian and Ubuntu ----------
D=/etc/activemq/instances-enabled/main; X=$D/activemq.xml; ln -sfn /etc/activemq/instances-available/main $D; cp $X "$HW/x"
apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(activemq)'
eq "stock settings: only told about" 0 "$(svc activemq; app_run --apply; diff "$HW/x" $X | wc -l)"; app_run --audit; eq "stock settings: on this machine only: no warning" 0 "$(has 'without a login')"
sed -i 's,useJmx="false",useJmx="true",; s,<transportConnectors>,<managementContext><managementContext createConnector="true" connectorPort="1099"/></managementContext>\n        <plugins>\n          <simpleAuthenticationPlugin anonymousAccessAllowed="true">\n            <users>\n              <authenticationUser username="system" password="manager" groups="admins"/>\n              <authenticationUser username="shop" password="Truhe-Wolke-88x" groups="users"/>\n            </users>\n          </simpleAuthenticationPlugin>\n        </plugins>\n        &,' $X
# the schema wants the elements in this order
python3 - $X <<'E'
import re, sys
s = open(sys.argv[1]).read()
m = re.search(r'<managementContext>.*?</managementContext>\s*(?=<plugins>)', s, re.S); s = s.replace(m.group(0), '')
g = re.search(r'<plugins>.*?</plugins>\s*', s, re.S); s = s.replace(g.group(0), '')
s = s.replace('<persistenceAdapter>', m.group(0) + '<persistenceAdapter>').replace('</persistenceAdapter>', '</persistenceAdapter>\n        ' + g.group(0))
open(sys.argv[1], 'w').write(s)
E
printf 'ACTIVEMQ_OPTS="-Xms64M -Xmx256M -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005 -Dorg.apache.activemq.UseDedicatedTaskRunner=true"\n' >$D/options; chmod 644 $X
sed 's/^ACTIVEMQ_USER=.*/ACTIVEMQ_USER="root"/' -i /etc/default/activemq
svc activemq; svc_hook activemq "/etc/init.d/activemq stop; pkill -9 -f 'activemq.*[j]ar'; sleep 1; /etc/init.d/activemq start; $UP"
"$FAKE/svc-do" restart activemq; eq "the weak one runs as root, with a debugger and remote management" "root 1 1" "$(ps -o user= -p "$(cat "$SD/pid/activemq")") $(listens 5005) $(listens 1099)"
: >"$SD/calls"; app_cycle $X $D/options /etc/default/activemq
eq "nobody without a login, no remote management" "1 1" "$(grep -c 'anonymousAccessAllowed="false"' $X) $(grep -c 'createConnector="false"' $X)"
eq "it runs with an account of its own; its port stays, the others are gone" "activemq 1 0 0" "$(ps -o user= -p "$(cat "$SD/pid/activemq")") $(listens 61616) $(listens 5005) $(listens 1099)"
eq "other Java options stay" 'ACTIVEMQ_OPTS="-Xms64M -Xmx256M -Dorg.apache.activemq.UseDedicatedTaskRunner=true"' "$(tail -1 $D/options)"
eq "weak account reported, the good one not" "1 0" "$(has "account 'system' in") $(has "account 'shop' in")"
eq "settings private, no password shown" "640 root:activemq 0" "$(mode "$(readlink -f $X)") $(cat "$OUT" "$LOG" | grep -c Truhe)"
sed -i 's,tcp://127.0.0.1:61616,tcp://0.0.0.0:61616,; /<plugins>/,/<\/plugins>/d' $X; app_run --audit; eq "open without accounts: a warning" 1 "$(has 'can read and send every message without a login')"
apps_conf 'DATABASES_LOCAL_ONLY=(activemq)'; app_run --apply; eq "DATABASES_LOCAL_ONLY" 1 "$(ss -H -lnt | grep -cE '127\.0\.0\.1\]?:61616 ')"
"$FAKE/svc-do" stop activemq; pkill -9 -f 'activemq.*[j]ar'; sleep 1; rm -f $D

# ---------- Apache's own, with the web console ----------
if mkdir -p /opt/activemq && curl -fsS -m 60 https://archive.apache.org/dist/activemq/5.18.6/apache-activemq-5.18.6-bin.tar.gz 2>"$HW/dl" | tar -xzf - -C /opt/activemq --strip-components=1; then
  A=/opt/activemq; J=$A/conf/jetty.xml; chown -R activemq: $A
  apps_env linux databases; apps_conf 'REQUIRED_SERVICES=(activemq)'; svc activemq
  sed -i 's/name="authenticate" value="true"/name="authenticate" value="false"/; s/name="host" value="127.0.0.1"/name="host" value="0.0.0.0"/' $J; sed -i 's/^rootLogger.level=.*/rootLogger.level=OFF/' $A/conf/log4j2.properties
  svc_hook activemq "pkill -9 -f 'activemq.*[j]ar'; sleep 1; setpriv --reuid=activemq --regid=activemq --init-groups $A/bin/activemq start; $UP"
  "$FAKE/svc-do" restart activemq; for i in {1..30}; do [[ $(q http://127.0.0.1:8161/admin/) == 200 ]] && break; sleep 1; done; eq "the console lets anybody in" 200 "$(q http://127.0.0.1:8161/admin/)"
  app_cycle $J $A/conf/activemq.xml $A/conf/log4j2.properties $A/bin/env
  eq "the console asks for a login" "401 200" "$(q http://127.0.0.1:8161/admin/) $(q http://127.0.0.1:8161/admin/ -u admin:admin)"
  eq "a log again" INFO "$(app_v rootLogger.level $A/conf/log4j2.properties)"
  eq "default accounts, the open console and the open broker reported" "1 1 1" "$(has "account 'admin' of the web console") $(has 'web console is open to the network') $(has 'without a login')"
  eq "console accounts private" 640 "$(/usr/bin/stat -c %a $A/conf/jetty-realm.properties)"
  "$FAKE/svc-do" stop activemq; pkill -9 -f 'activemq.*[j]ar'; rm -rf $A
else echo "SKIP Apache's own ActiveMQ: $(tail -1 "$HW/dl")"; fi

# ---------- FreeBSD: files written like the port's samples ----------
D=/usr/local/etc/activemq; mkdir -p $D; apps_env freebsd databases; apps_conf 'REQUIRED_SERVICES=(activemq)'
cat >$D/activemq.xml <<'E'
<beans xmlns="http://www.springframework.org/schema/beans">
    <!-- <plugins> <jaasAuthenticationPlugin configuration="activemq" /> </plugins> -->
    <broker xmlns="http://activemq.apache.org/schema/core" brokerName="localhost">
        <managementContext>
            <managementContext createConnector="false"/>
        </managementContext>
        <transportConnectors>
            <transportConnector name="openwire" uri="tcp://0.0.0.0:61616?maximumConnections=1000&amp;wireFormat.maxFrameSize=10485760"/>
        </transportConnectors>
    </broker>
    <import resource="jetty-spring.xml"/>
</beans>
E
printf 'jettyXmlFiles=jetty.xml,jetty-security.xml\njetty.http.host=0.0.0.0\n' >$D/jetty-spring.properties; printf 'admin=admin' >$D/users.properties; printf 'rootLogger.level=OFF\n' >$D/log4j2.properties
printf 'activemq_enable="YES"\nactivemq_user="root"\nactivemq_audit_log="NO"\nactivemq_javargs="-Xmx512M -Dcom.sun.management.jmxremote.port=1616 -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.ssl=false -Dx=y"\n' >/etc/rc.conf
svc activemq 61616 1616; svc_hook activemq "echo 61616 >$SD/listen/activemq"; app_cycle $D/activemq.xml $D/jetty-spring.properties $D/users.properties $D/log4j2.properties /etc/rc.conf
eq "FreeBSD: own account, audit log, no open remote management" $'activemq_enable="YES"\nactivemq_user="activemq"\nactivemq_audit_log="YES"\nactivemq_javargs="-Xmx512M -Dx=y"' "$(cat /etc/rc.conf)"
eq "FreeBSD: a log; default account, open broker and console reported" "INFO 1 1 1" "$(app_v rootLogger.level $D/log4j2.properties) $(has "account 'admin' of the web console") $(has 'without a login') $(has 'web console is open to the network')"
sed -i 's/,jetty-security.xml//' $D/jetty-spring.properties; app_run --audit; eq "FreeBSD: a console without a login is told about" 1 "$(has 'the web console asks for no login')"
apps_end
