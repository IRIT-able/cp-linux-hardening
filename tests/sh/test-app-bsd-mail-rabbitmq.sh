#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, RabbitMQ with FreeBSD's folders. The settings are repaired on stand-ins first, then the real broker reads them.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
id rabbitmq >/dev/null 2>&1 || useradd -r -d /var/lib/rabbitmq rabbitmq
D=/usr/local/etc/rabbitmq C=/usr/local/etc/rabbitmq/rabbitmq.conf; G=$(id -gn rabbitmq)
[[ -e /usr/local/sbin/rabbitmq-server ]] || { printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/rabbitmq-server; chmod 755 /usr/local/sbin/rabbitmq-server; }
fresh() { apps_env freebsd bsd-mail; rm -rf $D /var/db/rabbitmq; mkdir -p $D/conf.d /var/db/rabbitmq /var/log/rabbitmq; chown rabbitmq $D /var/db/rabbitmq /var/log/rabbitmq; chmod 750 $D /var/db/rabbitmq /var/log/rabbitmq; printf 'rabbitmq_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(rabbitmq)'; }

fresh; cat >$C <<X
listeners.tcp.default = 5672
loopback_users.guest = false
management.tcp.port = 15672
management.tcp.ip = 0.0.0.0
management.cors.allow_origins.1 = *
load_definitions = $D/extra.json
log.connection.level = none
log.file.level = none
log.file = false
ssl_options.versions.1 = tlsv1.2
ssl_options.versions.2 = tlsv1.1
ssl_options.versions.3 = tlsv1
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = ANONYMOUS
password_hashing_module = rabbit_password_hashing_md5
heartbeat = 0
channel_max = 0
default_user = shop
default_pass = shop123
X
printf 'anonymous_login_user = shop\nmqtt.allow_anonymous = true\nstomp.default_user = guest\nstomp.default_pass = guest\n' >$D/conf.d/20-mqtt.conf; printf '[{rabbit, [{loopback_users, []}]}].\n' >$D/advanced.config
echo '{"users":[]}' >$D/extra.json; echo 'cookie' >/var/db/rabbitmq/.erlang.cookie; chmod 644 /var/db/rabbitmq/.erlang.cookie; chown rabbitmq /var/db/rabbitmq/.erlang.cookie; chmod 777 $D /var/db/rabbitmq; chmod 666 $C
printf 'rabbitmq_user="root"\n' >>/etc/rc.conf; printf 'NODENAME=rabbit@localhost\n' >$D/rabbitmq-env.conf; chmod 666 $D/rabbitmq-env.conf
svc rabbitmq 5672 15672; app_cycle $C $D/conf.d/20-mqtt.conf $D/advanced.config /etc/rc.conf $D/rabbitmq-env.conf
eq "guest only from here, management here" "true 127.0.0.1" "$(app_v loopback_users.guest $C) $(app_v management.tcp.ip $C)"
eq "guest in the old settings file" 1 "$(grep -c 'loopback_users, *\[<<"guest">>\]' $D/advanced.config)"
eq "no other sites, no unknown definitions" "0 0" "$(grep -c '^management.cors' $C) $(grep -c '^load_definitions' $C)"
eq "log on" "info info " "$(app_v log.connection.level $C) $(app_v log.file.level $C) $(app_v log.file $C)"
eq "TLS 1.2, no anonymous login" "1 0" "$(grep -c '^ssl_options.versions' $C) $(grep -c '^auth_mechanisms.*ANONYMOUS' $C)"
eq "MQTT and STOMP" "none false 0" "$(app_v anonymous_login_user $D/conf.d/20-mqtt.conf) $(app_v mqtt.allow_anonymous $D/conf.d/20-mqtt.conf) $(grep -c '^stomp' $D/conf.d/20-mqtt.conf)"
eq "limits, hashes" "60 2047 0" "$(app_v heartbeat $C) $(app_v channel_max $C) $(grep -c '^password_hashing' $C)"
eq "ports and accounts stay" "5672 15672 shop" "$(app_v listeners.tcp.default $C) $(app_v management.tcp.port $C) $(app_v default_user $C)"; eq "weak password: reported, not shown" "1 0" "$(has 'default_pass in '$C' is a weak password for shop') $(cat "$OUT" "$LOG" | grep -c shop123)"
eq "own account" 'rabbitmq_user="rabbitmq"' "$(grep _user /etc/rc.conf)"
eq "files" "640 root:$G 600 644 750 750" "$(mode $C) $(/usr/bin/stat -c %a /var/db/rabbitmq/.erlang.cookie $D/rabbitmq-env.conf $D /var/db/rabbitmq | paste -sd' ')"

# a settings folder of root that everybody could read: the broker still reads it
fresh; printf 'heartbeat = 30\n' >$C; chown root:root $D; chmod 755 $D; svc rabbitmq; app_cycle $C; eq "the settings folder is closed, not for the broker" "750 rabbitmq 30" "$(/usr/bin/stat -c '%a %U' $D) $(su -s /bin/sh rabbitmq -c "sed 's/.*= //' $C")"
fresh; printf '# listeners.tcp.default = 5672\n' >$C; cp $C "$HW/s"; printf '[rabbitmq_management].\n' >$D/enabled_plugins; svc rabbitmq; app_run --apply
eq "all defaults: nothing changed; the open management page is reported" " 1" "$(diff "$HW/s" $C) $(has 'other machines reach the management page')"
apps_conf 'RABBITMQ_MGMT_REMOTE="yes"'; printf 'management.tcp.ip = 0.0.0.0\n' >$C; app_run --apply; eq "RABBITMQ_MGMT_REMOTE" "0.0.0.0 0" "$(app_v management.tcp.ip $C) $(grep -c REPORT "$OUT")"

# the real broker
rm -f /usr/local/sbin/rabbitmq-server; printf 'exit 101\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; apps_need /usr/lib/rabbitmq/bin/rabbitmq-server rabbitmq-server
fresh; cat >$C <<X
loopback_users.guest = false
management.cors.allow_origins.1 = *
log.connection.level = none
log.file.level = none
ssl_options.versions.1 = tlsv1.2
ssl_options.versions.2 = tlsv1.1
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = ANONYMOUS
heartbeat = 0
channel_max = 0
mqtt.allow_anonymous = true
X
E="HOME=/var/lib/rabbitmq RABBITMQ_CONFIG_FILE=$C RABBITMQ_ADVANCED_CONFIG_FILE=$D/advanced.config RABBITMQ_NODENAME=rabbit@localhost ERL_EPMD_ADDRESS=127.0.0.1"
run="pkill -f beam.smp; for i in \$(seq 80); do /usr/bin/ss -H -lnt | grep -q ':5672 ' || break; sleep 0.25; done; setsid su -s /bin/sh rabbitmq -c 'env $E /usr/lib/rabbitmq/bin/rabbitmq-server' & echo \$! >\$PIDFILE; for i in \$(seq 240); do /usr/bin/ss -H -lnt | grep -q ':5672 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"
sed -i '/^mqtt/d; /^management/d' $C   # those plugins are off here, and their keys are unknown then
svc rabbitmq 5672; svc_hook rabbitmq "$run"; "$FAKE/svc-do" restart rabbitmq; eq "the weak broker runs" 1 "$(/usr/bin/ss -H -lnt | grep -c ':5672 ')"
app_cycle $C; eq "the real broker takes the settings" "true 1 0" "$(app_v loopback_users.guest $C) $(/usr/bin/ss -H -lnt | grep -c ':5672 ') $(grep -cE 'refused|ERROR' "$OUT")"
eq "it read them" 1 "$(su -s /bin/sh rabbitmq -c "env $E /usr/lib/rabbitmq/bin/rabbitmqctl environment" 2>/dev/null | tr -d ' \n' | grep -c 'loopback_users,\[<<"guest">>\]')"
apps_stop; pkill -u rabbitmq; apps_end
