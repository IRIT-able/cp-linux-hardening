#!/usr/bin/env bash
# lib/apps/bsd-dns.sh, conserver on Linux and as FreeBSD's port has it (/usr/local/etc/conserver.cf and conserver.passwd), with
# the real conserver: weak settings repaired, accepted and started; a sample stays as it is; the README's hosts.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need conserver conserver-server
command -v ss >/dev/null || apps_need ss iproute2
id alice >/dev/null 2>&1 || useradd -m alice; mkdir -p /usr/local/bin; printf '#!/bin/sh\nexec cat\n' >/usr/local/bin/room; chmod 777 /usr/local/bin/room
f() { bash -c '. "$1/lib/common.sh"; . "$1/lib/apps.sh"; . "$1/lib/apps/bsd-dns.sh"; bsd_dns_block conserver "$2" dump' _ "$REPO" "$1" 2>/dev/null | awk -F'\t' -v p="$2" '$1 == p { print $2 }' | paste -sd'|'; }
fresh() { sys=$1; apps_env $sys bsd-dns; apps_conf 'REQUIRED_SERVICES=(conserver)'; E=/etc/conserver; N=conserver-server; [[ $sys == freebsd ]] && { E=/usr/local/etc; N=conserver; }; C=$E/conserver.cf; P=$E/conserver.passwd; L=/var/log/consoles; rm -rf $L; mkdir -p $E $L; [[ $sys == linux ]] && chown conservr $L; printf 'conserver_enable="YES"\n' >/etc/rc.conf; [[ $sys == linux ]] && printf "OPTS='-p 3109'\n" >$E/server.conf; return 0; }
real() { svc $N 3109; svc_hook $N "o=\$(sed -n 's/^OPTS=//p; s/^conserver_flags=//p' $1 | tr -d '\"'\"'\"); u=root; [[ $sys == linux ]] && u=conservr; for i in {1..25}; do pgrep -x conserver >/dev/null || break; sleep 0.2; done; runuser -u \$u -- conserver \$o -C $C -P $P -L /tmp/cons.\$u.log & sleep 1.5; pgrep -o -x conserver >\$PIDFILE; kill -0 \$(cat \$PIDFILE)"; "$FAKE/svc-do" restart $N; }

for s in linux freebsd; do
  fresh $s; W=$E/server.conf; [[ $s == freebsd ]] && W=/etc/rc.conf
  cat >$C <<X
# the consoles of the office
config * { defaultaccess trusted; sslrequired no; logfile /dev/null; }
default full { rw *; }
default * { logfile $L/&.log; timestamp ""; include full; master localhost; }
console room { type exec; exec /usr/local/bin/room; }
console shell { type exec; exec ""; execrunas nobody; }
console top { type exec; exec ""; }
access * {
	trusted 127.0.0.1, 192.168.4.0/24;   # the office
	allowed 10.0.0.0/8; admin *;
	trusted 0.0.0.0/0;
}
X
  printf '# users\nalice:\ncarol:\n*any*:*passwd*\n' >$P; chmod 666 $C $P; chmod 777 $L; : >$L/room.log
  if [[ $s == linux ]]; then printf "OPTS='-p 3109 -a t -E -D'\n" >$W; else printf 'conserver_flags="-p 3109 -a t -E -D"\n' >>$W; fi
  real $W; eq "the weak server runs" 1 "$(/usr/bin/ss -H -lnt | grep -c ':3109 ')"
  app_cycle $C $P $W
  eq "command line: a password instead of no question" "-p 3109 -a a" "$(sed -n 's/^OPTS=//p; s/^conserver_flags=//p' $W | tr -d "\"'")"
  eq "a password for everyone but this machine" "127.0.0.1 192.168.4.0/24|10.0.0.0/8|0.0.0.0/0 allowed" "$(f $C 'access *>trusted') $(f $C 'access *>allowed') $(f $C 'config *>defaultaccess')"
  eq "encrypted, logged" "yes 0" "$(f $C 'config *>sslrequired') $(f $C 'config *>logfile' | grep -c .)"
  eq "a user without a password uses his login where the server can check it; one without a login is named" "$([[ $s == linux ]] && echo '0 1 1 1' || echo '1 1 1 0')" "$(grep -c '^alice:\*passwd\*' $P) $(grep -c '^carol:$' $P) $(has 'carol needs no password') $(has 'alice needs no password')"
  eq "named: admin *, the program from no package; a root shell only where it is root's" "1 1 $([[ $s == linux ]] && echo 0 || echo 1) 0" "$(has 'admin *') $(has 'console room runs /usr/local/bin/room') $(has 'console top is a shell of root') $(has 'console shell is a shell')"
  eq "modes" "644 $([[ $s == linux ]] && echo '640 conservr:root' || echo '640 root:root') 750 755" "$(/usr/bin/stat -c %a $C) $(mode $P) $(/usr/bin/stat -c %a $L) $(/usr/bin/stat -c %a /usr/local/bin/room)"
  eq "comments and consoles stay" "1 1 3" "$(grep -c '^# the consoles' $C) $(grep -c '# the office' $C) $(grep -c '^console' $C)"
  eq "conserver accepts it" 0 "$(conserver -S -C $C >/dev/null 2>&1; echo $?)"
  eq "it runs and listens" 1 "$(/usr/bin/ss -H -lnt | grep -c ':3109 ')"
  chmod 777 /usr/local/bin/room; pkill -x conserver; sleep 0.3
done

# nobody could log in: the hosts stay as they are, named. Then the README's hosts.
fresh freebsd; printf 'default * { logfile ""; rw *; master localhost; }\nconsole a { type exec; exec "/bin/cat"; }\naccess * { trusted 192.168.4.7; trusted 192.168.4.8; }\n' >$C; : >$P; chmod 600 $P; cp $C "$HW/w"; svc conserver
svc conserver; app_run --apply; eq "no user yet: left, named" " 1" "$(diff "$HW/w" $C) $(has 'names no user yet')"
: >"$SD/calls"; printf 'alice:*passwd*\n' >$P; apps_conf 'CONSERVER_TRUSTED=(192.168.4.7)'; app_cycle $C; eq "README hosts" "192.168.4.7 192.168.4.8" "$(f $C 'access *>trusted') $(f $C 'access *>allowed')"
# "-a t" with no user yet: closing it would let nobody in
fresh freebsd; cp "$HW/w" $C; : >$P; chmod 600 $P; printf 'conserver_flags="-d -a t"\n' >>/etc/rc.conf; svc conserver; app_run --apply; eq "no user yet: -a t stays, named" '1 1' "$(grep -c -- '-a t' /etc/rc.conf) $(has 'names no user yet')"
# Debian: only root can check the passwords of this machine's logins
fresh linux; printf 'default * { logfile ""; rw *; master localhost; }\nconsole a { type exec; exec "/bin/cat"; }\naccess * { trusted 192.168.4.7; }\n' >$C; printf '*any*:*passwd*\n' >$P; chown conservr $P; chmod 600 $P; cp $C "$HW/w"; svc $N
app_run --apply; eq "logins it cannot check: the hosts stay, named" " 1" "$(diff "$HW/w" $C) $(has 'cannot check')"
U=/etc/systemd/system/conserver-server.service.d; mkdir -p $U; printf '[Service]\nUser=root\n' >$U/x.conf; app_run --apply; eq "run by root for them: stays, named; the hosts get a password" "1 1 192.168.4.7" "$(grep -c '^User=root' $U/x.conf) $(has 'runs as root') $(f $C 'access *>allowed')"; rm -rf $U
# a sample: nothing to change
fresh freebsd; printf 'default full { rw *; }\ndefault * {\n\tlogfile %s/&;\n\ttimestamp 1hab;\n\tinclude full;\n\tmaster localhost;\n}\nconsole ssh {\n\ttype exec;\n\texec "ssh localhost";\n\tmotd "just a simple ssh";\n}\naccess * {\n\tallowed 10.0.0.0/8 192.168.0.0/16;\n\ttrusted 127.0.0.1;\n}\n' $L >$C; printf '*any*:*passwd*\n' >$P; chmod 640 $P; chmod 750 $L; cp $C "$HW/s"; svc conserver
app_run --apply; eq "the sample stays" " 1" "$(diff "$HW/s" $C) $(has 'conserver: a password for everyone')"
apps_end
