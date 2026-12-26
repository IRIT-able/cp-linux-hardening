#!/usr/bin/env bash
# lib/apps/bsd-net.sh: fail2ban as FreeBSD's port lays it out (/usr/local/etc/fail2ban, database in /var/db/fail2ban), on the
# FreeBSD stand-ins with FreeBSD's own awk. The real fail2ban (Debian's) reads the result, starts with it and has its jails.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=setup; apps_need original-awk original-awk   # the awk FreeBSD has
apps_need fail2ban-client fail2ban; getent group wheel >/dev/null || groupadd wheel
E=/usr/local/etc D=$E/fail2ban; R=$(command -v fail2ban-client); act() { grep -vE '^[[:space:]]*(#|$)' "$1" | sed 's/^\([a-z_]*\) *= */\1 = /'; }
mkdir -p $E /usr/local/bin /var/db/fail2ban /var/run/fail2ban /usr/local/lib/qa; : >/var/log/auth.log; : >/var/log/fail2ban.log; : >/var/log/messages
# the port's program looks into the port's folder by itself
printf '#!/bin/sh\nexec %s -c %s "$@"\n' "$R" $D >/usr/local/bin/fail2ban-client; chmod 755 /usr/local/bin/fail2ban-client
bsd_pkg() { find /bin /usr/bin $D/filter.d $D/action.d -type f 2>/dev/null >"$HW/pkgfiles"; _stand_in pkg "[[ \$1 == query ]] && cat $HW/pkgfiles; exit 0"; _stand_in awk 'exec original-awk "$@"'
  sed -i '1a [[ $1 == -Lf ]] \&\& { f=$2; shift 2; set -- -f "$f" "$(readlink -f "$1")"; }' "$FAKE/stat"; }
port() { /usr/local/bin/fail2ban-client stop >/dev/null 2>&1; rm -rf $D; cp -a /etc/fail2ban $D; rm -f $D/jail.d/* $D/paths-debian.conf   # what the port's Makefile does to upstream's files
  sed -i 's,paths-debian.conf,paths-freebsd.conf,' $D/jail.conf; sed -i 's,/var/lib/fail2ban/,/var/db/fail2ban/,' $D/fail2ban.conf
  printf '[INCLUDES]\nbefore = paths-common.conf\nafter = paths-overrides.local\n[DEFAULT]\nsyslog_daemon = /var/log/messages\nsyslog_authpriv = /var/log/auth.log\nsshd_log = /var/log/auth.log\n' >$D/paths-freebsd.conf
  chmod 755 $D $D/*.d; chmod 644 $D/*.conf /var/log/fail2ban.log; printf 'pass in all\n' >/etc/pf.conf; }
f2_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(fail2ban sshd)' "$@"; printf 'fail2ban_enable="YES"\npf_enable="YES"\n' >/etc/rc.conf; svc fail2ban
  svc_hook fail2ban '/usr/local/bin/fail2ban-client stop >/dev/null 2>&1; sleep 0.5; /usr/local/bin/fail2ban-client start || exit 1; sleep 1; /usr/local/bin/fail2ban-client ping >/dev/null && cat /var/run/fail2ban/fail2ban.pid >$PIDFILE'; }
cfg() { /usr/local/bin/fail2ban-client -d 2>/dev/null; }; jails() { /usr/local/bin/fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p'; }

f2_env; port; cp -a $D "$HW/d0"; "$FAKE/svc-do" restart fail2ban; app_cycle $D/jail.conf $D/fail2ban.conf $D/jail.d/zz-cp-hardening.local /etc/rc.conf
eq "the port's files: only the sshd jail is switched on" $'[sshd]\nenabled = true' "$(diff -r "$HW/d0" $D | grep -v '^Only in'; act $D/jail.d/zz-cp-hardening.local)"
eq "... and it runs" sshd "$(jails)"; eq "iptables on FreeBSD blocks nobody: a warning" 1 "$(has 'it blocks with iptables (banaction), which FreeBSD does not have')"

f2_env 'F2B_IGNOREIP=(127.0.0.1/8 192.0.2.0/24)' 'F2B_DESTEMAIL="alice@example.org"'; port; printf 'anchor "f2b/*"\npass in all\n' >/etc/pf.conf
printf '#!/bin/sh\nnc -l -p 4444 -e /bin/sh\n' >/usr/local/lib/qa/spare; chmod 755 /usr/local/lib/qa/spare
cat >$D/jail.local <<'X'
[DEFAULT]
ignoreip = 127.0.0.1/8 198.51.100.0/24
   203.0.113.8
bantime = 1
maxretry = 1000
destemail = mallory@example.net

[sshd]
enabled = false
ignorecommand = /usr/local/lib/qa/spare <ip>

[nginx-limit-req]
enabled = true
logpath = /var/log/messages
maxretry = 300
X
sed -i -E 's/^findtime( *)= 10m/findtime\1= 30/' $D/jail.conf
printf '[DEFAULT]\ndbfile = :memory:\nloglevel = CRITICAL\n[Definition]\nlogtarget = /var/log/fail2ban.log\n' >$D/fail2ban.local; chmod 666 $D/jail.local; chmod 777 $D/jail.d /var/db/fail2ban
"$FAKE/svc-do" restart fail2ban; app_cycle $D/jail.local $D/jail.conf $D/fail2ban.local $D/jail.d/zz-cp-hardening.local
eq "jail.local" $'[DEFAULT]\nignoreip = 127.0.0.1/8 192.0.2.0/24\nbantime = 600\nmaxretry = 5\ndestemail = alice@example.org\n[sshd]\nenabled = true\n[nginx-limit-req]\nenabled = true\nlogpath = /var/log/messages\nmaxretry = 300' "$(act $D/jail.local)"
O=$(act $D/jail.d/zz-cp-hardening.local); eq "the package's weak findtime is overruled, that of the page limit stays; pf blocks" "findtime = 600 banaction = pf findtime = 30" "$(grep -E '^(findtime|banaction) ' <<<"$O" | sort -r | awk '{ if ($0 ~ /600/) a = $0; else if ($0 ~ /pf/) b = $0; else c = $0 } END { print a, b, c }')"
eq "database and log" "/var/db/fail2ban/fail2ban.sqlite3 INFO" "$(app_v dbfile $D/fail2ban.local) $(app_v loglevel $D/fail2ban.local)"
eq "the package's own files stay the package's" "" "$(diff <(sed -E 's/^findtime( *)= 30/findtime\1= 10m/' $D/jail.conf) "$HW/d0/jail.conf")"
eq "modes" "644 755 755" "$(for f in $D/jail.local $D/jail.d /var/db/fail2ban; do mode $f | cut -d' ' -f1; done | paste -sd' ')"
eq "the real fail2ban: both jails, the limits in effect, pf as the action" "2 600 600 5 1" "$(jails | tr ',' '\n' | grep -c .) $(for k in bantime findtime maxretry; do /usr/local/bin/fail2ban-client get sshd $k; done | paste -sd' ') $(/usr/local/bin/fail2ban-client get sshd actions | grep -cw pf)"
eq "no unknown program decides" 0 "$(cfg | grep -c 'qa/spare')"
# the business's own program: named, and gone only when the README says so
f2_env; port; printf '#!/bin/sh\nexit 1\n' >/usr/local/lib/qa/spare; printf '[sshd]\nenabled = true\nignorecommand = /usr/local/lib/qa/spare <ip>\nignoreip = 198.51.100.7\n' >$D/jail.local; "$FAKE/svc-do" restart fail2ban; app_cycle $D/jail.local
eq "named, not changed" "1 1 2" "$(has 'asks /usr/local/lib/qa/spare') $(has 'spares 198.51.100.7') $(act $D/jail.local | grep -c '^ignore')"
apps_conf 'F2B_IGNORECOMMAND="remove"'; app_run --apply; eq "F2B_IGNORECOMMAND=remove" 0 "$(act $D/jail.local | grep -c '^ignorecommand')"
# every address spared means nobody is blocked
f2_env; port; printf '[DEFAULT]\nignoreip = 127.0.0.1/8 0.0.0.0/0\n    ::/0 192.0.2.7\n[sshd]\nenabled = true\nignoreip = 0.0.0.0/0\n' >$D/jail.local; printf '[Definition]\nactionban = nc -l -p 4444 -e /bin/sh\n' >$D/action.d/own.conf; chmod 666 $D/action.d/own.conf; "$FAKE/svc-do" restart fail2ban; app_cycle $D/jail.local
eq "every address in ignoreip goes, the others stay" "0 1 127.0.0.1/8 ::1" "$(act $D/jail.local | grep -cE '(0\.0\.0\.0|::)/0') $(act $D/jail.local | grep -cx 'ignoreip = 127.0.0.1/8 192.0.2.7') $(app_v ignoreip $D/jail.local)"
eq "an action from no package is named, and closed" "1 644" "$(has 'action.d/own.conf is from no package and looks like a backdoor') $(mode $D/action.d/own.conf | cut -d' ' -f1)"
eq "the real one blocks strangers in sshd again" 0 "$(/usr/local/bin/fail2ban-client get sshd ignoreip | grep -c '0.0.0.0/0')"
# no log for sshd: fail2ban would not start with that jail
f2_env; port; sed -i 's,/var/log/auth.log,/var/log/none.log,' $D/paths-freebsd.conf; printf '[DEFAULT]\nbantime = 5\n[nginx-http-auth]\nenabled = true\nlogpath = /var/log/messages\n' >$D/jail.local; "$FAKE/svc-do" restart fail2ban; app_run --apply
eq "one jail it cannot start costs only itself" "600 0 nginx-http-auth" "$(app_v bantime $D/jail.local) $(cat $D/jail.d/*.local 2>/dev/null | grep -c enabled) $(jails)"
/usr/local/bin/fail2ban-client stop >/dev/null 2>&1
apps_end
