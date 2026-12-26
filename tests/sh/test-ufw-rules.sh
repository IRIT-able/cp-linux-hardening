#!/usr/bin/env bash
# 40-firewall.sh with the real ufw's own rule store: which rules are added, kept, deleted and reported. Only the parts that
# need the kernel (status, enable, reload) are stand-ins, and so are systemctl, sshd and ss. Runs as root in a container.
if (( EUID != 0 )); then echo "ufw-rules: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -x /usr/sbin/ufw ]]; then
  { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw; } >/dev/null 2>&1
  [[ -x /usr/sbin/ufw ]] || { echo "ufw-rules: ufw is not installed - skipped"; exit 0; }
fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX) || exit 1; cp -r "$REPO/." "$W/"; mkdir "$W/fake"
cat >"$W/fake/ufw" <<'S'
#!/bin/bash
case "$*" in
  status*) if grep -q '^ENABLED=yes' /etc/ufw/ufw.conf; then echo 'Status: active'; echo 'Default: deny (incoming), allow (outgoing), deny (routed)'; else echo 'Status: inactive'; fi; exit 0 ;;
  '--force enable') sed -i 's/^ENABLED=.*/ENABLED=yes/' /etc/ufw/ufw.conf; exit 0 ;;
  reload) exit 0 ;;
esac
n=$(sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf); sed -i 's/^ENABLED=.*/ENABLED=no/' /etc/ufw/ufw.conf   # no kernel here
/usr/sbin/ufw "$@"; rc=$?; sed -i "s/^ENABLED=.*/ENABLED=$n/" /etc/ufw/ufw.conf; exit $rc
S
# Units: the names in $W/units. A unit with a pid in $W/pid.NAME runs; ss prints $W/ss.
cat >"$W/fake/systemctl" <<S
#!/bin/bash
u=\${!#}; u=\${u%.service}
case "\$*" in cat*) grep -qx "\$u" $W/units ;; *MainPID*) cat $W/pid.\$u 2>/dev/null || echo 0 ;; show*) ;; *) exit 1 ;; esac
S
printf '#!/bin/bash\ncat %s\n' "$W/ss" >"$W/fake/ss"
printf '#!/bin/bash\n[[ $1 == -T ]] && cat %s; [[ -s %s ]]\n' "$W/sshd-T" "$W/sshd-T" >"$W/fake/sshd"
chmod 755 "$W"/fake/*
mkdir -p /etc/ufw/applications.d /etc/ssh /etc/nginx/sites-enabled
grep -qs '^\[OpenSSH\]' /etc/ufw/applications.d/* || printf '[OpenSSH]\ntitle=x\ndescription=x\nports=22/tcp\n' >/etc/ufw/applications.d/qa-ssh
printf '[Web Both]\ntitle=x\ndescription=x\nports=80,443/tcp\n\n[Other Thing]\ntitle=x\ndescription=x\nports=5901/tcp\n' >/etc/ufw/applications.d/qa-web
cp /etc/default/ufw "$W/default.stock"
U() { "$W/fake/ufw" "$@" >/dev/null 2>&1 || echo "FAIL to plant: ufw $*"; }
fresh() { # start again: stock ufw, sshd on 22, no unit running
  local f; for f in user.rules user6.rules; do cp "/usr/share/ufw/$f" /etc/ufw/ 2>/dev/null || cp "/usr/share/ufw/iptables/$f" /etc/ufw/; done
  cp "$W/default.stock" /etc/default/ufw; sed -i 's/^ENABLED=.*/ENABLED=no/' /etc/ufw/ufw.conf
  printf 'port 22\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:22\n' >"$W/sshd-T"; : >"$W/ss"; : >"$W/units"; rm -f "$W"/pid.* /etc/default/ssh /etc/vsftpd.conf /etc/nginx/sites-enabled/*
  printf 'Port 22\n' >/etc/ssh/sshd_config
}
run() { # OUTPUT CONFIG-LINE...
  local o=$1; shift; { cat "$REPO/config.conf.example"; printf '%s\n' "$@"; } >"$W/config.conf"
  (cd "$W" && CP_TS="$o" CP_IF_INET6=/proc/version PATH="$W/fake:$PATH" bash ./40-firewall.sh "${MODE:---apply}" >"$W/$o" 2>&1)
}
rules() { "$W/fake/ufw" show added 2>/dev/null | sed -n 's/^ufw //p' | paste -sd'|' -; }
has() { rules | tr '|' '\n' | grep -qxF -- "$1" && echo yes || echo no; }
n() { grep -cE -- "$1" "$W/$2"; }

# ---- UFW_ALLOW in ufw's own syntax ----
fresh
A='UFW_ALLOW=("http" "443,81/tcp" "from 10.0.0.0/8 to any port 5432" "5433/TCP" "8080/tcp" "ufw allow smtp")'
run a1 'REQUIRED_SERVICES=(ssh)' "$A"
eq "names, lists and addresses from the config stay" "allow 22/tcp|allow 80/tcp|allow 81,443/tcp|allow from 10.0.0.0/8 to any port 5432|allow 5433/tcp|allow 8080/tcp|allow 25/tcp" "$(rules)"
eq "nothing failed" 0 "$(n '\[ERROR\]' a1)"
run a2 'REQUIRED_SERVICES=(ssh)' "$A"
eq "second run changes nothing" 0 "$(n '\[CHANGED\]' a2)"
eq "a rule of the config is not reported" 0 "$(n 'REPORT.*5432' a2)"

fresh; A='UFW_ALLOW=("proto tcp from any to any port 5434" "from any to any port 5435 proto udp" "to any port 5436" "in 8090/tcp")'
run a3 'REQUIRED_SERVICES=(ssh)' "$A"; run a4 'REQUIRED_SERVICES=(ssh)' "$A"
eq "the long form of a plain rule survives a second run" "allow 22/tcp|allow 5434/tcp|allow 5435/udp|allow 5436|allow 8090/tcp" "$(rules)"
eq "... which changes nothing" "0 0" "$(n '\[CHANGED\]' a4) $(n '\[ERROR\]' a3)"

# ---- where sshd listens ----
fresh; U allow 2222/tcp; printf 'port 22\nlistenaddress 0.0.0.0:2222\n' >"$W/sshd-T"
run b1 'REQUIRED_SERVICES=(ssh)'
eq "ListenAddress ADDR:PORT: that port and not 22" "allow 2222/tcp" "$(rules)"
fresh; U allow 2222/tcp; : >"$W/sshd-T"; printf 'Port=2222\n#Port 2300\n' >/etc/ssh/sshd_config
run b2 'REQUIRED_SERVICES=(ssh)'
eq "sshd -T says nothing: the port of the file" "allow 2222/tcp" "$(rules)"
fresh; U allow 2222/tcp; : >"$W/sshd-T"; printf 'ListenAddress [::]:2222\nListenAddress 10.0.0.1:2223\n' >/etc/ssh/sshd_config
run b3 'REQUIRED_SERVICES=(ssh)'
eq "... and of its ListenAddress lines" "allow 2222/tcp|allow 2223/tcp" "$(rules)"
fresh; echo ssh >"$W/units"; echo 9 >"$W/pid.ssh"
printf '%s\n' 'tcp LISTEN 0 128 0.0.0.0:2200 0.0.0.0:* users:(("sshd",pid=9,fd=3))' >"$W/ss"
run b4 'REQUIRED_SERVICES=(ssh)'
eq "the port the running sshd has is allowed too" "allow 22/tcp|allow 2200/tcp" "$(rules)"

# ---- ports of required services ----
fresh; U allow 3389/tcp; U allow 3306/tcp; U allow 5900/tcp
run c1 'REQUIRED_SERVICES=(ssh xrdp mysql cron)'
eq "stopped service without a built-in port: its rule stays, VNC goes" "allow 3389/tcp|allow 3306/tcp|allow 22/tcp" "$(rules)"
eq "... and is named" 2 "$(n 'REPORT.*rule kept, required service' c1)"
fresh; U allow 3390/tcp; U allow 3389/tcp; echo xrdp >"$W/units"; echo 77 >"$W/pid.xrdp"
printf '%s\n' 'tcp LISTEN 0 2 0.0.0.0:3390 0.0.0.0:* users:(("xrdp",pid=77,fd=11))' 'tcp LISTEN 0 2 0.0.0.0:3389 0.0.0.0:* users:(("nc",pid=770,fd=3))' >"$W/ss"
run c2 'REQUIRED_SERVICES=(ssh xrdp)'
eq "running service: the port it really has" "allow 3390/tcp|allow 22/tcp" "$(rules)"
fresh; U allow 8080/tcp; echo nginx >"$W/units"; echo 55 >"$W/pid.nginx"
printf '%s\n' 'tcp LISTEN 0 511 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=56,fd=6),("nginx",pid=55,fd=6))' 'tcp LISTEN 0 511 127.0.0.1:9000 0.0.0.0:* users:(("nginx",pid=55,fd=7))' >"$W/ss"
run c3 'REQUIRED_SERVICES=(ssh nginx)'
eq "web server on 8080 only" yes "$(has 'allow 8080/tcp')"; eq "... said in the end summary" 1 "$(grep -c "listens on 8080/tcp, not on 80/tcp 443/tcp" /root/cp-warn-c3.txt)"
fresh; printf 'server {\n  listen 8081 default_server; # listen 9\n listen [::]:8081;\n}\n' >/etc/nginx/sites-enabled/qa
run c4 'REQUIRED_SERVICES=(ssh nginx)'
eq "stopped web server: the port of its config" "allow 22/tcp|allow 80/tcp|allow 443/tcp|allow 8081/tcp" "$(rules)"
fresh; U allow 40000:40100/tcp; printf 'pasv_min_port=40000\npasv_max_port=40100\n' >/etc/vsftpd.conf
run c5 'REQUIRED_SERVICES=(vsftpd)'
eq "vsftpd's passive range" "allow 40000:40100/tcp|allow 21/tcp" "$(rules)"
fresh; printf 'pasv_min_port=1024\npasv_max_port=65000\nlisten_port=2121\n' >/etc/vsftpd.conf
run c6 'REQUIRED_SERVICES=(vsftpd)'
eq "a range too wide is not opened; the moved port is" "allow 2121/tcp" "$(rules)"
fresh; U allow OpenSSH
run c7 'REQUIRED_SERVICES=(x2goserver)'
eq "X2Go needs SSH" "allow OpenSSH|allow 22/tcp" "$(rules)"

# A required service answers on the network: its port is opened. A database's only when the config says so.
fresh; printf '%s\n' rsync mysql ledgerd dovecot >"$W/units"; echo 31 >"$W/pid.rsync"; echo 32 >"$W/pid.mysql"; echo 33 >"$W/pid.ledgerd"; echo 34 >"$W/pid.dovecot"
printf '%s\n' 'tcp LISTEN 0 5 0.0.0.0:873 0.0.0.0:* users:(("rsync",pid=31,fd=4))' 'tcp LISTEN 0 5 0.0.0.0:4873 0.0.0.0:* users:(("rsync",pid=31,fd=5))' 'tcp LISTEN 0 80 0.0.0.0:3306 0.0.0.0:* users:(("mariadbd",pid=32,fd=9))' \
  'tcp LISTEN 0 80 0.0.0.0:7070 0.0.0.0:* users:(("ledgerd",pid=33,fd=9))' 'tcp LISTEN 0 80 127.0.0.1:7071 0.0.0.0:* users:(("ledgerd",pid=33,fd=8))' 'tcp LISTEN 0 80 0.0.0.0:993 0.0.0.0:* users:(("dovecot",pid=34,fd=9))' 'tcp LISTEN 0 80 0.0.0.0:143 0.0.0.0:* users:(("dovecot",pid=34,fd=7))' >"$W/ss"
run c8 'REQUIRED_SERVICES=(ssh rsync mysql ledgerd dovecot)'
eq "the port of a required service is opened, a database's is not" "allow 22/tcp|allow 873/tcp|allow 7070/tcp|allow 993/tcp" "$(rules)"
eq "... what stays closed is named at the end of the run" "1 1 1" "$(grep -c "'rsync' also listens on 4873/tcp: not opened" /root/cp-warn-c8.txt) $(grep -c "'mysql' listens on 3306/tcp: not opened" /root/cp-warn-c8.txt) $(grep -c "'dovecot' also listens on 143/tcp: not opened" /root/cp-warn-c8.txt)"
run c9 'REQUIRED_SERVICES=(ssh rsync mysql ledgerd dovecot)' 'MYSQL_NETWORK="yes"'
eq "MYSQL_NETWORK=yes opens it" yes "$(has 'allow 3306/tcp')"
run c10 'REQUIRED_SERVICES=(ssh rsync mysql ledgerd dovecot)' 'MYSQL_NETWORK="yes"'; eq "... once" 0 "$(n '\[CHANGED\]' c10)"
fresh; echo snapserver >"$W/units"; echo 35 >"$W/pid.snapserver"; printf 'tcp LISTEN 0 5 0.0.0.0:%s 0.0.0.0:* users:(("snapserver",pid=35,fd=4))\n' 1704 1705 1780 >"$W/ss"; run c14 'REQUIRED_SERVICES=(ssh snapserver)'
eq "a control port beside the usual ones stays closed" "allow 22/tcp|allow 1704/tcp|allow 1780/tcp" "$(rules)"
# A service with no known port answers on three; the config names the one the README gives. Only that one is opened, and
# rules someone added for its management ports go, as they would for any port no one asked for.
fresh; echo pbxd >"$W/units"; echo 36 >"$W/pid.pbxd"; U allow 5038/tcp; U allow 8088/tcp
printf '%s\n' 'udp UNCONN 0 0 0.0.0.0:5060 0.0.0.0:* users:(("pbxd",pid=36,fd=4))' 'tcp LISTEN 0 5 0.0.0.0:5038 0.0.0.0:* users:(("pbxd",pid=36,fd=5))' \
  'tcp LISTEN 0 5 0.0.0.0:8088 0.0.0.0:* users:(("pbxd",pid=36,fd=6))' >"$W/ss"
run c15 'REQUIRED_SERVICES=(ssh pbxd)' 'UFW_ALLOW=("5060/udp")'
eq "only the port the config names is open" "yes no no" "$(has 'allow 5060/udp') $(has 'allow 5038/tcp') $(has 'allow 8088/tcp')"
eq "... the others are named at the end of the run" 1 "$(grep -c "'pbxd' also listens on 5038/tcp 8088/tcp: not opened" /root/cp-warn-c15.txt)"
run c16 'REQUIRED_SERVICES=(ssh pbxd)' 'UFW_ALLOW=("5060/udp")'; eq "... and a second run changes nothing" 0 "$(n '\[CHANGED\]' c16)"
fresh; echo mysql >"$W/units"; echo 32 >"$W/pid.mysql"; echo 'tcp LISTEN 0 80 0.0.0.0:3306 0.0.0.0:* users:(("mariadbd",pid=32,fd=9))' >"$W/ss"; U allow from 10.0.0.0/8 to any port 3306 proto tcp; run c13 'REQUIRED_SERVICES=(ssh mysql)' 'MYSQL_NETWORK="yes"'
eq "a rule for certain addresses is not made wider" "no yes" "$(has 'allow 3306/tcp') $(has 'allow from 10.0.0.0/8 to any port 3306 proto tcp')"
fresh; printf 'xrdp\nmysql\n' >"$W/units"; run c12 'REQUIRED_SERVICES=(ssh xrdp mysql cron)'
eq "installed but stopped: its usual port, so it is reachable once it is started" "allow 22/tcp|allow 3389/tcp" "$(rules)"
fresh; printf '#!/bin/sh\n[ "$1" = -M ] && printf "smtp inet n - y - - smtpd\\nsubmission inet n - y - - smtpd\\n0.0.0.0:465 inet n - y - - smtpd\\npickup unix n - y 60 1 pickup\\n"\n' >"$W/fake/postconf"; chmod 755 "$W/fake/postconf"
run c11 'REQUIRED_SERVICES=(ssh postfix)'; rm "$W/fake/postconf"
eq "Postfix: the ports where people sign in to send" "allow 22/tcp|allow 25/tcp|allow 465/tcp|allow 587/tcp" "$(rules)"

# ---- what turning ufw on brings into force ----
fresh; U deny 22; U deny 20:25/tcp; U reject 80,443/tcp; U deny 23; U deny out 53; U deny from 10.9.9.9; U limit 21/tcp
sed -i 's/^DEFAULT_OUTPUT_POLICY=.*/DEFAULT_OUTPUT_POLICY="DROP"/' /etc/default/ufw
run d1 'REQUIRED_SERVICES=(ssh vsftpd apache2)'
eq "no deny in front of a required port" "deny 23|deny out 53|deny from 10.9.9.9|limit 21/tcp|allow 22/tcp|allow 80/tcp|allow 443/tcp" "$(rules)"
eq "no DROP for 22 in the file the kernel gets" 0 "$(grep -cE -- '--dport 22 -j DROP' /etc/ufw/user.rules)"
eq "outgoing traffic still allowed" 'DEFAULT_OUTPUT_POLICY="ACCEPT"' "$(grep ^DEFAULT_OUTPUT /etc/default/ufw)"
eq "other blocking rules in the end summary" 2 "$(grep -c 'blocks traffic' /root/cp-warn-d1.txt)"
fresh; U allow out 53; sed -i 's/^DEFAULT_OUTPUT_POLICY=.*/DEFAULT_OUTPUT_POLICY="DROP"/' /etc/default/ufw
run d2 'REQUIRED_SERVICES=(ssh)'
eq "an outgoing policy with its own rules is only reported" 'DEFAULT_OUTPUT_POLICY="DROP"' "$(grep ^DEFAULT_OUTPUT /etc/default/ufw)"

fresh; U deny from any; U deny log 22; U deny from 10.9.9.9; run d3 'REQUIRED_SERVICES=(ssh)'
eq "a rule that blocks everything goes, and one that logs" "deny from 10.9.9.9|allow 22/tcp" "$(rules)"; eq "nothing failed (blocks)" 0 "$(n '\[ERROR\]' d3)"
fresh; mv /etc/ufw/user.rules "$W/keep.rules"; run d4 'REQUIRED_SERVICES=(ssh)'; mv "$W/keep.rules" /etc/ufw/user.rules
eq "ufw is not turned on without the rule for SSH" "1 0" "$(n 'ERROR.*NOT turned on.*22/tcp' d4) $(grep -c '^ENABLED=yes' /etc/ufw/ufw.conf)"

# ---- rules for everything ----
fresh; U allow from any; U allow proto udp from any; U allow log 5900/tcp; run j1 'REQUIRED_SERVICES=(ssh)'
eq "allow from any and a logged rule go" "allow 22/tcp 0" "$(rules) $(n '\[ERROR\]' j1)"
fresh; U allow from any; run j2 'REQUIRED_SERVICES=(ssh mysql)'
eq "... reported when a required service may need it" "allow to any|allow 22/tcp 1" "$(rules) $(grep -c 'opens every port to everyone' /root/cp-warn-j2.txt)"
fresh; A='UFW_ALLOW=("from any" "limit 2222/tcp")'; run j3 'REQUIRED_SERVICES=(ssh)' "$A"; run j4 'REQUIRED_SERVICES=(ssh)' "$A"
eq "... and kept when the config asks for it" "allow 22/tcp|allow to any|allow 2222/tcp 0" "$(rules) $(n '\[CHANGED\]' j4)"
fresh; U allow 53; run j5 'REQUIRED_SERVICES=(ssh named)' 'UFW_CLOSE=("53/tcp")'; eq "UFW_CLOSE 53/tcp leaves DNS over UDP" "allow 22/tcp|allow 53/udp" "$(rules)"
fresh; run j6 'REQUIRED_SERVICES=(ssh named)' 'UFW_CLOSE=("53")'; eq "UFW_CLOSE 53 closes both" "allow 22/tcp" "$(rules)"

# ---- IPv6 ----
fresh; sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw
run e1 'REQUIRED_SERVICES=(ssh apache2)'
eq "IPV6=no at the start: the rules cover IPv6 too" 3 "$(grep -c '^-A ufw6-user-input .*ACCEPT' /etc/ufw/user6.rules)"
fresh; sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; U allow 22/tcp; cp "$W/default.stock" /etc/default/ufw
run e2 'REQUIRED_SERVICES=(ssh)'
eq "an IPv4-only rule gets its IPv6 half" 1 "$(grep -c '^-A ufw6-user-input .*--dport 22 -j ACCEPT' /etc/ufw/user6.rules)"
run e3 'REQUIRED_SERVICES=(ssh)'; eq "... once" 0 "$(n '\[CHANGED\]' e3)"

# ---- rules with addresses, comments, limit, profiles, routes ----
fresh; U allow from 192.168.1.0/24; U allow out 53; U allow out 443/tcp; U allow in on eth1; U allow from 10.1.1.5 to any port 3306
run f1 'REQUIRED_SERVICES=(ssh)'
eq "rules with addresses, out or an interface stay" "allow from 192.168.1.0/24|allow out 53|allow out 443/tcp|allow in on eth1|allow from 10.1.1.5 to any port 3306|allow 22/tcp" "$(rules)"
eq "... each reported" 5 "$(n 'REPORT.*rule with addresses' f1)"
fresh; U limit 5900/tcp; U limit 22/tcp; U route allow in on eth0 out on eth1; U allow 'Other Thing'; U allow 'Web Both'; U allow 8000/tcp comment 'old app'
run f2 'REQUIRED_SERVICES=(ssh nginx)'
eq "limit 5900, unneeded profile and commented rule gone; limit 22 kept" "limit 22/tcp|route allow in on eth0 out on eth1|allow 'Web Both'|allow 80/tcp|allow 443/tcp" "$(rules)"
eq "route rule reported" 1 "$(n 'REPORT.*routed traffic' f2)"; eq "nothing failed (profiles)" 0 "$(n '\[ERROR\]' f2)"
fresh; U allow 22/tcp comment 'my ssh'
run f3 'REQUIRED_SERVICES=(ssh)'; eq "a commented rule counts as present" "allow 22/tcp comment 'my ssh'" "$(rules)"
fresh; U allow 139/tcp; U allow 5900/tcp
run g1 'REQUIRED_SERVICES=(ssh)' 'UFW_PRUNE="no"' 'UFW_CLOSE=("139/tcp")'
eq "UFW_CLOSE works without UFW_PRUNE" "allow 5900/tcp|allow 22/tcp" "$(rules)"

# ---- ufw's own files ----
fresh; U allow 22/tcp
printf '%s\n' '-A ufw-user-input -p tcp --dport 5555 -j ACCEPT' >"$W/raw"
sed -i "/^### RULES ###/r $W/raw" /etc/ufw/user.rules
sed -i 's/^LOGLEVEL=.*/LOGLEVEL="off"/' /etc/ufw/ufw.conf
cp /etc/ufw/before.rules "$W/before"; sed -i 's/^COMMIT/-A ufw-before-input -p tcp --dport 4444 --jump ACCEPT\nCOMMIT/' /etc/ufw/before.rules
run h1 'REQUIRED_SERVICES=(ssh)'
eq "a raw line in user.rules is reported" 1 "$(n 'REPORT.*does not list: .*--dport 5555' h1)"
eq "ufw's own lines are not" 1 "$(n 'REPORT.*does not list' h1)"
eq "--jump ACCEPT in before.rules off" 1 "$(grep -c '^# disabled by cp scripts: .*4444' /etc/ufw/before.rules)"
eq "LOGLEVEL in quotes" 0 "$(grep -ci '^LOGLEVEL="*off' /etc/ufw/ufw.conf)"
cp "$W/before" /etc/ufw/before.rules
fresh; U allow http; U deny 22; U limit 5900/tcp; cat /etc/ufw/user*.rules /etc/default/ufw | md5sum >"$W/sum"
MODE=--audit run i1 'REQUIRED_SERVICES=(ssh)' 'UFW_ALLOW=("http")'
eq "audit changes nothing" "$(cat "$W/sum")" "$(cat /etc/ufw/user*.rules /etc/default/ufw | md5sum)"
eq "audit: the rule of the config is present" 1 "$(n '\[OK\] rule present: allow 80/tcp' i1)"
# A required service on a port of its own, and UFW_ALLOW lets only one address in to it: the rest of the module still runs.
fresh; echo graphnode >"$W/units"; echo 37 >"$W/pid.graphnode"; printf 'tcp LISTEN 0 5 0.0.0.0:4949 0.0.0.0:* users:(("graphnode",pid=37,fd=4))\n' >"$W/ss"
run c20 'REQUIRED_SERVICES=(ssh graphnode)' 'UFW_ALLOW=("22/tcp" "from 192.0.2.40 to any port 4949 proto tcp")'
eq "an address rule in UFW_ALLOW: the module goes on and switches ufw on" "0 yes 1" "$(n '\[ERROR\]|unbound variable' c20) $(grep -q '^ENABLED=yes' /etc/ufw/ufw.conf && echo yes || echo no) $(n 'summary for 40-firewall' c20)"
eq "an address rule in UFW_ALLOW: that rule is there, and the port is not opened to everyone" "yes no" "$(has 'allow from 192.0.2.40 to any port 4949 proto tcp') $(has 'allow 4949/tcp')"
# A planted rule opens that port to everyone: it goes, the address rule stays; without the address rule it is kept.
fresh; echo graphnode >"$W/units"; echo 37 >"$W/pid.graphnode"; printf 'tcp LISTEN 0 5 0.0.0.0:4949 0.0.0.0:* users:(("graphnode",pid=37,fd=4))\n' >"$W/ss"; U allow 4949/tcp
run c21 'REQUIRED_SERVICES=(ssh graphnode)' 'UFW_ALLOW=("22/tcp" "from 192.0.2.40 to any port 4949 proto tcp")'
eq "a planted open rule for a port UFW_ALLOW limits to an address goes" "no yes" "$(has 'allow 4949/tcp') $(has 'allow from 192.0.2.40 to any port 4949 proto tcp')"
run c22 'REQUIRED_SERVICES=(ssh graphnode)' 'UFW_ALLOW=("22/tcp" "from 192.0.2.40 to any port 4949 proto tcp")'
eq "a second run changes nothing" 0 "$(n '\[CHANGED\]' c22)"
fresh; echo graphnode >"$W/units"; echo 37 >"$W/pid.graphnode"; printf 'tcp LISTEN 0 5 0.0.0.0:4949 0.0.0.0:* users:(("graphnode",pid=37,fd=4))\n' >"$W/ss"; U allow 4949/tcp
run c23 'REQUIRED_SERVICES=(ssh graphnode)' 'UFW_ALLOW=("22/tcp")'
eq "no address rule: the required service's port stays open to all" "yes 0" "$(has 'allow 4949/tcp') $(n 'ufw delete allow 4949/tcp' c23)"
# A cache the toolkit keeps on 127.0.0.1: planted rules that open its port go, unless its network option is set.
mc() { fresh; echo memcached >"$W/units"; echo 41 >"$W/pid.memcached"; printf 'tcp LISTEN 0 5 0.0.0.0:11211 0.0.0.0:* users:(("memcached",pid=41,fd=4))\nudp UNCONN 0 0 0.0.0.0:11211 0.0.0.0:* users:(("memcached",pid=41,fd=5))\n' >"$W/ss"; U allow 11211/tcp; U allow 11211/udp; }
mc; run c24 'REQUIRED_SERVICES=(ssh memcached)' 'UFW_ALLOW=("22/tcp")'
eq "a cache kept to this machine: rules that open its port go, ssh stays" "no no yes" "$(has 'allow 11211/tcp') $(has 'allow 11211/udp') $(has 'allow 22/tcp')"
run c25 'REQUIRED_SERVICES=(ssh memcached)' 'UFW_ALLOW=("22/tcp")'
eq "and a second run changes nothing" 0 "$(n '\[CHANGED\]' c25)"
mc; run c26 'REQUIRED_SERVICES=(ssh memcached)' 'UFW_ALLOW=("22/tcp")' 'MEMCACHED_REMOTE="yes"'
eq "MEMCACHED_REMOTE=yes: they stay" "yes yes" "$(has 'allow 11211/tcp') $(has 'allow 11211/udp')"
mc; run c27 'REQUIRED_SERVICES=(ssh memcached)' 'UFW_ALLOW=("22/tcp")' 'MEMCACHED_FIX="no"'
eq "MEMCACHED_FIX=no (it is not moved to 127.0.0.1): they stay" "yes yes" "$(has 'allow 11211/tcp') $(has 'allow 11211/udp')"
mc; rm -f "$W/pid.memcached"; : >"$W/ss"; run c28 'REQUIRED_SERVICES=(ssh memcached)' 'UFW_ALLOW=("22/tcp")'
eq "memcached not running: its rules stay and are named" "yes 2" "$(has 'allow 11211/tcp') $(n 'REPORT.*rule kept, required service .memcached' c28)"
# The config names the README's ports. A rule someone added for another port of a required service goes: Dovecot's
# plain 143 beside the 993 the config names, and a mail filter's port (only the local mail server talks to it).
# Without UFW_ALLOW such a rule stays, as before.
fresh; printf '%s\n' dovecot opendkim >"$W/units"; echo 41 >"$W/pid.dovecot"; echo 42 >"$W/pid.opendkim"
printf '%s\n' 'tcp LISTEN 0 80 0.0.0.0:993 0.0.0.0:* users:(("dovecot",pid=41,fd=9))' 'tcp LISTEN 0 80 0.0.0.0:143 0.0.0.0:* users:(("dovecot",pid=41,fd=7))' \
  'tcp LISTEN 0 80 0.0.0.0:8891 0.0.0.0:* users:(("opendkim",pid=42,fd=3))' >"$W/ss"; U allow 143/tcp; U allow 8891/tcp
run c29 'REQUIRED_SERVICES=(ssh dovecot opendkim)' 'UFW_ALLOW=("22/tcp" "993/tcp")'
eq "UFW_ALLOW names the ports: Dovecot's 143 and the filter's 8891 rules go, 993 and 22 stay" "no no yes yes" "$(has 'allow 143/tcp') $(has 'allow 8891/tcp') $(has 'allow 993/tcp') $(has 'allow 22/tcp')"
run c30 'REQUIRED_SERVICES=(ssh dovecot opendkim)' 'UFW_ALLOW=("22/tcp" "993/tcp")'; eq "... a second run changes nothing" 0 "$(n '\[CHANGED\]' c30)"
fresh; printf '%s\n' dovecot opendkim >"$W/units"; echo 41 >"$W/pid.dovecot"; echo 42 >"$W/pid.opendkim"
printf '%s\n' 'tcp LISTEN 0 80 0.0.0.0:993 0.0.0.0:* users:(("dovecot",pid=41,fd=9))' 'tcp LISTEN 0 80 0.0.0.0:143 0.0.0.0:* users:(("dovecot",pid=41,fd=7))' \
  'tcp LISTEN 0 80 0.0.0.0:8891 0.0.0.0:* users:(("opendkim",pid=42,fd=3))' >"$W/ss"; U allow 143/tcp; U allow 8891/tcp
run c31 'REQUIRED_SERVICES=(ssh dovecot opendkim)'
eq "no UFW_ALLOW: those rules stay, and the filter's port is not opened as the service's own" "yes yes" "$(has 'allow 143/tcp') $(has 'allow 8891/tcp')"
eq "no shell error in any run" "" "$(grep -lE 'unbound variable|syntax error|command not found|: line [0-9]+:' "$W"/[a-j][0-9]* | tr '\n' ' ')"
(( fail )) && grep -hE 'ERROR|: line [0-9]+:' "$W"/[a-i][0-9] | sort | uniq -c | head -20
rm -f /etc/ufw/applications.d/qa-*
echo "ufw-rules: $pass passed, $fail failed"; (( fail == 0 ))
