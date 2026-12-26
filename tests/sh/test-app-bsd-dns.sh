#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, chrony as FreeBSD's port has it (/usr/local/etc/chrony.conf, account chronyd), with the real chronyd:
# weak settings repaired, accepted and started; the port's own sample stays as it is; the README's values are used.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need chronyd chrony
command -v ss >/dev/null || apps_need ss iproute2
id chronyd >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin chronyd
E=/usr/local/etc; C=$E/chrony.conf; D=$E/chrony.d; K=$E/chrony.keys; S=/var/db/chrony
fresh() { # start over: a FreeBSD with chrony, its state folder and rc.conf
  apps_env freebsd bsd-dns; rm -rf $D $S $C $K; mkdir -p $D $S; chown chronyd: $S; chmod 755 $S $D
  printf 'chronyd_enable="YES"\n' >/etc/rc.conf; apps_conf 'REQUIRED_SERVICES=(chrony)'; }
# -x: no clock is set, which a container would refuse
real() { svc chronyd; svc_hook chronyd "chronyd -n -x -f $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart chronyd; }
act() { grep -vE '^[[:space:]]*[#!;%]' "$1" | grep -cE -- "$2"; }

fresh
cat >$C <<X
# time for the office
server 192.168.4.10 iburst
server 203.0.113.77 iburst
server ntp.example.net iburst
user root
driftfile $S/drift
keyfile $K
confdir $D
pidfile /var/run/chronyd-test.pid
allow
cmdallow all
bindcmdaddress 0.0.0.0
local stratum 1
noclientlog
authselectmode ignore
X
printf 'allow 0/0\ncmdallow 192.0.2.0/24\n' >$D/10-site.conf; printf '1 SHA1 ASCII:secret\n' >$K; chmod 666 $C $D/10-site.conf; chmod 644 $K; echo '1.0 1.0' >$S/drift; chown -R root $S; chmod 777 $S
printf 'chronyd_flags="-u root -4"\n' >>/etc/rc.conf
real; eq "the weak server runs" 1 "$(kill -0 "$(cat "$SD/pid/chronyd")" 2>/dev/null && echo 1)"
app_cycle $C $D/10-site.conf $K /etc/rc.conf
eq "own account, also on the command line" "user chronyd 1" "$(grep '^user' $C) $(grep -c '^chronyd_flags="-4"' /etc/rc.conf)"
eq "chronyc from here only" "0 0" "$(act $C '^(cmdallow|bindcmdaddress)') $(act $D/10-site.conf '^cmdallow')"
eq "no local clock, clients recorded, keys preferred" 0 "$(act $C '^(local|noclientlog|authselectmode)')"
eq "answers are limited" 1 "$(act $C '^ratelimit interval 1 burst 16')"
eq "open to everyone: reported, not closed on a guess" "1 1 1" "$(has 'answers every address') $(act $C '^allow$') $(act $D/10-site.conf '^allow 0/0')"
eq "an outside server is named, the inside one not" "1 1 0" "$(has 'server 203.0.113.77 - if') $(has 'server ntp.example.net - if') $(has 'server 192.168.4.10 - if')"
eq "its state is its own" "chronyd chronyd" "$(/usr/bin/stat -c %U $S) $(/usr/bin/stat -c %U $S/drift)"
eq "a weak key is named, not shown" "1 0" "$(has "key 1 in $K is weak") $(cat "$OUT" "$LOG" | grep -c 'ASCII:secret')"
eq "files" "644 640 root:chronyd 755" "$(mode $C | cut -d' ' -f1) $(mode $K) $(mode $S | cut -d' ' -f1)"
eq "servers and other lines stay" "3 1" "$(act $C '^server') $(act $C '^driftfile')"
eq "chronyd accepts it" 0 "$(chronyd -p -f $C >/dev/null 2>&1; echo $?)"
eq "it runs as its account" chronyd "$(ps -o user= -p "$(cat "$SD/pid/chronyd")")"

# the README's networks and servers
fresh; printf 'server 203.0.113.77 iburst\nallow all\npool 0.freebsd.pool.ntp.org iburst\npidfile /var/run/chronyd-test.pid\ndriftfile %s/drift\nratelimit interval 3\n' $S >$C; real
apps_conf 'CHRONY_ALLOW=(192.168.0.0/16)' 'CHRONY_SERVERS=(192.168.4.10)'
app_cycle $C
eq "README networks and servers" "1 0 1 0 1" "$(act $C '^allow 192.168.0.0/16') $(act $C '^allow all') $(act $C '^server 192.168.4.10') $(act $C '^server 203') $(act $C '^ratelimit')"

apps_conf 'CHRONY_ALLOW=(all)'; printf 'allow all\n' >>$C; : >"$SD/calls"; app_cycle $C; eq "README: everyone" "1 0" "$(act $C '^allow all') $(has 'answers every address')"

# the port's sample: nothing to change; without the account chronyd the port was built for ntpd
fresh; printf '%% a comment\n! a comment\npool 0.freebsd.pool.ntp.org iburst\n! keyfile /usr/local/etc/chrony.keys\ndriftfile /var/db/chrony/drift\nntsdumpdir /var/db/chrony\n! allow 192.168/16\n! local stratum 10\n! noclientlog\n' >$C
cp $C "$HW/s"; svc chronyd; app_run --apply; eq "the port's sample stays" "" "$(diff "$HW/s" $C)"; eq "... and is found good" 1 "$(has 'chrony: own account, chronyc only from here')"
printf 'user root\n' >>$C; chmod 755 $S; userdel chronyd; id ntpd >/dev/null 2>&1 || useradd -r ntpd; chown ntpd $S; app_run --apply; eq "a port without its own account: ntpd" "user ntpd" "$(grep '^user' $C)"
useradd -r chronyd; printf 'user root\n' >>$C; apps_conf 'CHRONY_FIX="no"'; app_run --apply; eq "CHRONY_FIX=no only reports" 1 "$(grep -c '^user root' $C)"
# words in capitals, every address in its short form, an account of its own choice, no line end at the end of the file
fresh; printf 'Server 192.168.4.10 iburst\nUser root\nCmdAllow all\nAllow 0/0\nallow all 0/0\nLocal stratum 3\nNoClientLog\npidfile /var/run/chronyd-test.pid\nDriftFile %s/drift' $S >$C; real; apps_conf 'CHRONY_ALLOW=(192.168.0.0/16)' 'CHRONY_SERVERS=(192.168.4.10)'
app_cycle $C; eq "other spellings" "1 0 1 1 1" "$(grep -ciE '^server' $C) $(grep -ciE '^(cmdallow|allow (all|0)|local|noclientlog)' $C) $(act $C '^allow 192.168.0.0/16$') $(act $C '^user chronyd$') $(grep -c "^DriftFile $S/drift\$" $C)"
eq "... and a line of its own for the limit" 1 "$(act $C '^ratelimit interval 1 burst 16$')"
fresh; printf 'server 192.168.4.10 iburst\nuser timekeeper\ndriftfile %s/drift\n' $S >$C; id timekeeper >/dev/null 2>&1 || useradd -r timekeeper; svc chronyd; app_run --apply; eq "another account that is not root stays" "user timekeeper" "$(grep '^user' $C)"
# a file that was broken before the run: the server that still runs with what it read earlier keeps running
fresh; printf 'user root\nserver 192.168.4.10 iburst\npidfile /var/run/chronyd-test.pid\ndriftfile %s/drift\n' $S >$C; chown -R root $S; real; p=$(cat "$SD/pid/chronyd"); printf 'nonsense 1\n' >>$C; cp $C "$HW/w"
app_run --apply; eq "broken before: nothing changed, still running, said" " 0 1 1 root" "$(diff "$HW/w" $C) $(svc_calls | grep -c .) $(kill -0 "$p" 2>/dev/null && echo 1) $(has 'already fails with the settings as they are') $(/usr/bin/stat -c %U $S)"
apps_env linux bsd-dns; app_run --audit; eq "Linux: chrony is 50-services.sh's" 0 "$(has 'chrony')"
apps_end
