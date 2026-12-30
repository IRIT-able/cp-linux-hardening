#!/usr/bin/env bash
# 110-apps-desktop.sh, Mosquitto, snmpd and Redis: an outside bridge goes without the broker's own settings after it, each
# listener has its own rule, and write access or a missing password is found in every spelling and in included files. The
# servers' systemctl is a stand-in. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-daemons: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/mosquitto/conf.d /etc/snmp/site /etc/redis
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; printf '#!/bin/sh\necho PONG\n' >"$W/stub/redis-cli"; chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
M=/etc/mosquitto/mosquitto.conf; S=/etc/mosquitto/conf.d/site.conf; N=/etc/snmp/snmpd.conf; R=/etc/redis/redis.conf
redis_ok() { printf 'bind 127.0.0.1 -::1\nprotected-mode yes\nport 6379\nrequirepass abcdefghijklmnopqrst\n' >$R; chmod 640 $R; chgrp redis $R 2>/dev/null; }
snmp_ok() { printf 'agentaddress 127.0.0.1\nrocommunity harbour\n' >$N; chmod 600 $N; }

printf 'include_dir /etc/mosquitto/conf.d\n' >$M; redis_ok; snmp_ok
printf 'listener 1883\nconnection offsite\naddress 203.0.113.90:1883\ntopic tides/# out 1\nremote_username hall\npassword_file /etc/mosquitto/passwd\nallow_anonymous false\n' >$S; : >/etc/mosquitto/passwd
run q1 ''
eq "the bridge goes" 4 "$(grep -c '^# disabled by cp scripts: \(connection\|address\|topic\|remote_username\)' $S)"
eq "the broker's accounts after it stay" "password_file /etc/mosquitto/passwd allow_anonymous false" "$(sed -n '6,7p' $S | paste -sd' ')"
s=$(cat $M $S); run q2 ''; eq "second run changes nothing" "$s 0" "$(cat $M $S) $(grep -c 'CHANGED\] mosquitto' "$W/out")"
printf 'per_listener_settings true\ninclude_dir /etc/mosquitto/conf.d\n' >$M
printf 'listener 1884\nallow_anonymous true\npassword_file /etc/mosquitto/passwd\nlistener 1885\nallow_anonymous true\nlistener 1883 127.0.0.1\npassword_file /etc/mosquitto/passwd\nallow_anonymous false\n' >$S; cp $S "$W/three"; echo 'alice:$7$101$abc$def' >/etc/mosquitto/passwd
run q3 ''
eq "each listener by its own rule" "false true false" "$(awk '$1 == "allow_anonymous" {print $2}' $S | paste -sd' ')"
eq "client IDs are asked for in each listener, not in the main file" "3 0" "$(grep -A1 '^listener' $S | grep -c '^allow_zero_length_clientid false') $(grep -c zero_length $M)"
s=$(cat $M $S); run q3b ''; eq "listeners: second run changes nothing" "$s 0" "$(cat $M $S) $(grep -c 'CHANGED\] mosquitto' "$W/out")"
eq "a listener without accounts is named, no OK is given" "1 0" "$(grep -c 'listener on port 1885' "$W/st/cp-warn-q3.txt") $(grep -c 'OK\] mosquitto' "$W/out")"
cp "$W/three" $S; : >/etc/mosquitto/passwd; run q3c ''   # no account in the password file: closing it would shut every client out
eq "a listener whose password file is empty stays open" "true true false" "$(awk '$1 == "allow_anonymous" {print $2}' $S | paste -sd' ')"

snmp_ok; printf 'RWCommunity pier\ncom2sec me default pier\ngroup g v2c me\nview all included .1\naccess g "" any noauth exact all all none\nincludeDir /etc/snmp/site\nextend up /bin/sh /usr/local/bin/qa-up\n' >>$N
printf 'rwuser keeper\n' >/etc/snmp/site/a.conf; printf '#!/bin/sh\nid\n' >/usr/local/bin/qa-up; chmod 755 /usr/local/bin/qa-up; chmod 600 $N /etc/snmp/site/a.conf
run q4 ''
eq "write access in capitals and through access lines" 'roCommunity pier|access g "" any noauth exact all none none' "$(grep -E '^(ro|rw)Comm|^access' $N | paste -sd'|')"
eq "an included folder" "rouser keeper" "$(cat /etc/snmp/site/a.conf)"
eq "a script behind a shell" 1 "$(grep -c '^# disabled by cp scripts: extend' $N)"
s=$(cat $N /etc/snmp/site/*); run q5 ''; eq "snmpd: second run changes nothing" "$s 0" "$(cat $N /etc/snmp/site/*) $(grep -c 'CHANGED\] snmpd' "$W/out")"
printf 'RWCommunity pier\n' >$N; run q6 'SNMP_WRITE="yes"'; eq "SNMP_WRITE=yes leaves it" "RWCommunity pier" "$(cat $N)"

redis_ok; echo 'user default on nopass ~* &* +@all' >>$R; run q7 ''
eq "Redis: the default user needs the password" 1 "$(grep -c '^# disabled by cp scripts: user default on nopass' $R)"
redis_ok; printf 'bind 0.0.0.0\nrequirepass ""\n' >/etc/redis/site.conf; echo 'include /etc/redis/site.conf' >>$R; run q8 ''
eq "an included file from no package whose lines win is commented out, the main file's values hold" "1|bind 127.0.0.1 -::1|1" "$(grep -cx '# disabled by cp scripts: include /etc/redis/site.conf' $R)|$(grep '^bind' $R)|$(grep -c '^requirepass abcdefghijklmnopqrst' $R)"
eq "... checked after the restart in the files Redis reads (the stand-in answers no CONFIG GET)" 1 "$(grep -c 'redis after the restart: protected-mode yes (the files Redis reads)' "$W/out")"
redis_ok; printf 'protected-mode no\n' >/etc/redis/site.conf; sed -i '1a include /etc/redis/site.conf' $R; run q8b ''
eq "an include the main file overrides later stays, OK is given" "1 1" "$(grep -cx 'include /etc/redis/site.conf' $R) $(grep -c 'OK\] redis: local' "$W/out")"
# aclfile: the ACL users decide the logins - no requirepass, the weak users named, a refused login (NOAUTH) counts as running
cat >"$W/stub/redis-cli" <<X
#!/bin/sh
[ -e $W/refuse ] && grep -q '^bind 127' $R && { echo "Could not connect to Redis at 127.0.0.1:6379: Connection refused"; exit 1; }
grep -q '^aclfile' $R && { echo "NOAUTH Authentication required."; exit 0; }
echo PONG
X
printf 'bind 127.0.0.1\nprotected-mode no\nport 6379\naclfile /etc/redis/users.acl\nenable-debug-command yes\n' >$R; chmod 644 $R
printf 'user default on >Lantern-Tide-0042 ~* +@all\nuser shop on nopass ~cache:* +get\n' >/etc/redis/users.acl; run q9 ''
eq "Redis aclfile: the fixes hold, no requirepass, nothing failed" "protected-mode yes|enable-debug-command no|0|0|640" "$(grep '^protected-mode' $R)|$(grep '^enable-debug-command' $R)|$(grep -c '^requirepass' $R)|$(grep -c 'FAILED: redis' "$W/out")|$(stat -c %a $R)"
eq "Redis aclfile: the user with nopass is named" 1 "$(grep -c 'ACL user shop: nopass' "$W/st/cp-warn-q9.txt")"
# Redis stops with one change: only that one is undone and named
printf 'bind 0.0.0.0\nprotected-mode no\nport 6379\n' >$R; chmod 644 $R; touch "$W/refuse"; run q10 ''; rm -f "$W/refuse"
eq "Redis stops with bind: only bind undone, the rest stays" "bind 0.0.0.0|protected-mode yes|1|640" "$(grep '^bind' $R)|$(grep '^protected-mode' $R)|$(grep -c '^requirepass' $R)|$(stat -c %a $R)"
eq "... and named" 1 "$(grep -c 'redis stops with: bind - only that is undone' "$W/st/cp-warn-q10.txt")"
rm -rf /etc/mosquitto /etc/snmp /etc/redis /usr/local/bin/qa-up
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-daemons: $pass passed, $fail failed"; (( fail == 0 ))
