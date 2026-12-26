#!/usr/bin/env bash
# lib/apps/monitoring.sh: Zabbix server, agent and web pages with the real programs. Commands from outside go, the agent and the server
# keep their own account, settings with passwords become private, the shipped web password is found in the
# database the package makes; what the README gives (its server, commands it wants) stays.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
export APP_WAIT=60   # a busy machine starts these programs slowly; a failed start is still noticed at once
apps_need zabbix_agentd zabbix-agent openssl
apps_need zabbix_server zabbix-server-mysql mariadb-server
AG=/etc/zabbix/zabbix_agentd.conf; SV=/etc/zabbix/zabbix_server.conf; S=$HW/stock; mkdir -p "$S" /run/zabbix /run/mysqld /etc/zabbix/web; cp -p $AG $SV "$S"/; chown zabbix: /run/zabbix; id www-data >/dev/null
( chown mysql: /run/mysqld; mysqld_safe --skip-networking >/dev/null 2>&1 & ); for i in $(seq 30); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done
# the database as the package makes it, so that the real server starts with it (one file, or schema, images and data)
Q=$(ls -d /usr/share/zabbix-server-mysql /usr/share/doc/zabbix-server-mysql 2>/dev/null | while read -r d; do ls "$d"/*.sql.gz >/dev/null 2>&1 && echo "$d"; done | head -1)
{ echo "set global log_bin_trust_function_creators = 1; set global innodb_strict_mode = 0; create database zabbix character set utf8 collate utf8_bin; create user zabbix@localhost identified by 'zabbix123'; grant all on zabbix.* to zabbix@localhost; use zabbix; set innodb_strict_mode = 0;"
  if [[ -f $Q/schema.sql.gz ]]; then zcat "$Q"/schema.sql.gz "$Q"/images.sql.gz "$Q"/data.sql.gz; else zcat "$Q"/server.sql.gz; fi; } | mysql --default-character-set=utf8 2>"$HW/sql"
db() { mysql zabbix -Ne "$1"; }
SHIPPED=$(db "select passwd from users where userid = 1"); [[ -n $SHIPPED ]] || cat "$HW/sql"
eq "the shipped password is the one looked for" 1 "$(grep -cF "$(sed 's/\$/\\$/g' <<<"${SHIPPED:-none}")" "$REPO/lib/apps/monitoring.sh")"
GUESTS=$(db "select usrgrpid from usrgrp where name = 'Guests'"); DISABLED=$(db "select min(usrgrpid) from usrgrp where users_status = 1"); guest=$(db "select userid from users_groups where usrgrpid = $GUESTS")
weak_agent() { cp "$S/zabbix_agentd.conf" "$1"; sed -i "s,/etc/zabbix/zabbix_agentd.conf.d/,$2/," "$1"; sed -i -E 's/^Server=.*/Server=0.0.0.0\/0/' "$1"
  printf 'EnableRemoteCommands=1\nUnsafeUserParameters=1\nAllowRoot=1\nUser=root\nDebugLevel=0\nTLSCipherAll=ALL:eNULL\n' >>"$1"; mkdir -p "$2"
  printf 'UserParameter=run[*],sh -c "$1"\nUserParameter=mem.free,/usr/bin/free -b | /usr/bin/head -2\nUserParameter=own.check,/usr/local/bin/own_check $1\nTLSPSKFile=%s/agent.psk\nTLSPSKIdentity=agent\nTLSConnect=unencrypted\nTLSAccept=unencrypted,psk\n' "$2" >"$2/site.conf"; echo 0123456789abcdef0123456789abcdef >"$2/agent.psk"; chmod 644 "$1" "$2"/*; }
printf '#!/bin/sh\necho 1\n' >/usr/local/bin/own_check; chmod 755 /usr/local/bin/own_check
php_conf() { printf '<?php\n$DB["TYPE"]     = "MYSQL";\n$DB['\''USER'\'']     = '\''zabbix'\'';\n$DB['\''PASSWORD'\''] = '\''zabbix'\'';\n' >"$1"; chmod 644 "$1"; }
ask() { local r; exec 7<>"/dev/tcp/127.0.0.1/$1" || return; { printf 'ZBXD\1'"\\x$(printf %02x ${#2})"'\0\0\0\0\0\0\0%s' "$2"; } >&7; r=$(timeout 3 cat <&7 | tr -cd '[:print:]'); exec 7>&-; printf '%s\n' "$r"; }

for sys in linux freebsd; do
  apps_env $sys monitoring; apps_conf 'REQUIRED_SERVICES=(zabbix-server zabbix-agent)' 'ZABBIX_SERVER="10.0.0.5"'
  if [[ $sys == linux ]]; then E=/etc/zabbix; NA=zabbix-agent; NS=zabbix-server; P=$E/web/zabbix.conf.php; O=root:www-data
  else E=/usr/local/etc/zabbix7; NA=zabbix_agentd; NS=zabbix_server; mkdir -p $E /usr/local/www/zabbix7/conf; P=/usr/local/www/zabbix7/conf/zabbix.conf.php; O=root:www; getent group www >/dev/null || useradd -r www; mv /etc/zabbix "$HW/away"; fi
  weak_agent $E/zabbix_agentd.conf $E/agent.d; php_conf $P; rm -f /var/log/zabbix-agent/*; touch /var/log/zabbix-agent/zabbix_agentd.log
  cp "$S/zabbix_server.conf" $E/; sed -i -E "s/^StatsAllowedIP=.*/StatsAllowedIP=0.0.0.0\/0/; s,^Include=.*,," $E/zabbix_server.conf; printf 'DBPassword=zabbix123\nDebugLevel=1\nDBSocket=/run/mysqld/mysqld.sock\n' >>$E/zabbix_server.conf; chmod 644 $E/zabbix_server.conf
  # Debian 12 has a newer MariaDB than its Zabbix wants to see
  grep -q AllowUnsupportedDBVersions "$S/zabbix_server.conf" && echo 'AllowUnsupportedDBVersions=1' >>$E/zabbix_server.conf
  mkdir -p /var/log/zabbix; chown zabbix: /var/log/zabbix; sed -i 's,^LogFile=.*,LogFile=/dev/null,' $E/zabbix_server.conf
  db "update users set passwd = '$SHIPPED' where userid = 1; insert ignore into users_groups values (9001, $DISABLED, $guest)" 2>/dev/null
  svc $NA; svc_hook $NA "for i in \$(seq 300); do ss -H -lnt | grep -q :10050 || break; sleep 0.2; done; zabbix_agentd -f -c $E/zabbix_agentd.conf >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 60); do ss -H -lnt | grep -q :10050 && break; sleep 0.5; done; kill -0 \$!"; "$FAKE/svc-do" restart $NA
  svc $NS; svc_hook $NS "for i in \$(seq 300); do ss -H -lnt | grep -q :10051 || break; sleep 0.2; done; zabbix_server -f -c $E/zabbix_server.conf >/dev/null 2>&1 & echo \$! >\$PIDFILE; for i in \$(seq 120); do ss -H -lnt | grep -q :10051 && break; sleep 0.5; done; kill -0 \$!"; "$FAKE/svc-do" restart $NS
  eq "the weak agent runs commands of the caller" 1 "$(ask 10050 'system.run[echo q$((40+2))]' | grep -c q42)"
  app_cycle $E/zabbix_agentd.conf $E/agent.d/site.conf $E/agent.d/agent.psk $E/zabbix_server.conf $P
  A=$E/zabbix_agentd.conf
  eq "agent: no commands, own account, a log" "0 0 0 zabbix 3" "$(app_v EnableRemoteCommands $A) $(app_v UnsafeUserParameters $A) $(app_v AllowRoot $A) $(app_v User $A) $(app_v DebugLevel $A)"
  eq "agent: weak ciphers off" 0 "$(grep -c '^TLSCipherAll' $A)"
  eq "agent: the README's server and this machine may ask" "127.0.0.1,10.0.0.5" "$(app_v Server $A)"
  eq "agent: the parameter that runs anything is off, the others stay" "0 2" "$(grep -c '^UserParameter=run' $E/agent.d/site.conf) $(grep -c '^UserParameter=' $E/agent.d/site.conf)"
  eq "agent: answers, but runs nothing for the caller" "1 0 0" "$(ask 10050 agent.ping | grep -c 1) $(ask 10050 'system.run[echo q$((40+2))]' | grep -c q42) $(ask 10050 'run[echo q$((40+2))]' | grep -c q42)"
  eq "agent: runs as zabbix and writes its log" "zabbix 1" "$(ps -o user= -p "$(cat "$SD/pid/$NA")") $([[ -s /var/log/zabbix-agent/zabbix_agentd.log ]] && echo 1)"
  eq "own program named" 1 "$(has 'a UserParameter runs /usr/local/bin/own_check')"
  eq "server: figures only for this machine, a log" "127.0.0.1 3" "$(app_v StatsAllowedIP $E/zabbix_server.conf) $(app_v DebugLevel $E/zabbix_server.conf)"
  eq "server: its log is a file again" "$([[ $sys == linux ]] && echo /var/log/zabbix-server || echo /var/log/zabbix)/zabbix_server.log" "$(app_v LogFile $E/zabbix_server.conf)"
  eq "modes" "640 root:zabbix 640 root:zabbix 640 root:zabbix 640 $O" "$(mode $A) $(mode $E/agent.d/agent.psk) $(mode $E/zabbix_server.conf) $(mode $P)"
  eq "weak passwords told, not shown" "1 1 1 0" "$(has 'weak database password (DBPassword') $(has "weak database password in $P") $(has 'still has the shipped password') $(cat "$OUT" "$LOG" | grep -c zabbix123)"
  eq "guest is in Disabled: no word" 0 "$(has "let in as 'guest'")"
  db "update users set passwd = 'other' where userid = 1; delete from users_groups where userid = $guest and usrgrpid = $DISABLED"; app_run --audit; eq "changed web password, guest open" "0 1" "$(has 'still has the shipped password') $(has "let in as 'guest'")"
  eq "the server runs as zabbix and listens" "zabbix 1" "$(ps -o user= -p "$(cat "$SD/pid/$NS")") $(ss -H -lnt | grep -c '0\.0\.0\.0:10051')"
  [[ $sys == freebsd ]] && { rm -rf /etc/zabbix; mv "$HW/away" /etc/zabbix; }
done

# the README has Zabbix run commands here; and nobody said which server
apps_env linux monitoring; apps_conf 'REQUIRED_SERVICES=(zabbix)' 'ZABBIX_REMOTE_COMMANDS="yes"'; weak_agent $AG /etc/zabbix/agent.d; rm -f /etc/zabbix/web/zabbix.conf.php; cp "$S/zabbix_server.conf" $SV; svc zabbix-agent; app_run --apply
eq "commands the README wants stay, and are logged" "1 1" "$(app_v EnableRemoteCommands $AG) $(app_v LogRemoteCommands $AG)"
eq "an open agent is told, not closed on a guess" "0.0.0.0/0 1" "$(app_v Server $AG) $(has 'every machine may ask it')"
printf 'AllowKey=system.run[*]\nAllowKey=system.run[/usr/bin/uptime]\n' >/etc/zabbix/agent.d/site.conf; sed -i '/^EnableRemoteCommands/d' $AG; apps_conf 'ZABBIX_REMOTE_COMMANDS="no"'; app_run --apply
eq "AllowKey: everything goes, one named command stays" 'AllowKey=system.run[/usr/bin/uptime]' "$(grep ^AllowKey /etc/zabbix/agent.d/site.conf)"
# the packages' own files: only modes
cp -p "$S"/zabbix_agentd.conf $AG; cp -p "$S"/zabbix_server.conf $SV; rm -rf /etc/zabbix/agent.d; app_run --apply; eq "stock: settings untouched" "" "$(diff "$S/zabbix_agentd.conf" $AG; diff "$S/zabbix_server.conf" $SV)"; eq "stock: no error" "" "$(grep ERROR "$OUT")"
echo 'NoSuchKey=1' >"$HW/bad.conf"; eq "the test of the agent refuses a wrong file" 1 "$(( $(zabbix_agentd -c "$HW/bad.conf" -t agent.ping >/dev/null 2>&1; echo $?) != 0 ))"
apps_env linux monitoring; app_run --audit; eq "not required: not reviewed" 1 "$(has 'Zabbix agent is installed but not in REQUIRED_SERVICES')"
mysqladmin shutdown >/dev/null 2>&1
apps_end
