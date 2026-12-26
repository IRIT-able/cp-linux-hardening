#!/usr/bin/env bash
# lib/apps/bsd-net.sh: FreeRADIUS and tac_plus as FreeBSD's ports lay them out. The real radiusd (Debian's freeradius) tests
# and runs the result and answers log-ins; tac_plus has no package on Linux, so there only the text, modes and rc.conf are looked at.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
OS=setup; apps_need original-awk original-awk   # the awk FreeBSD has
apps_need freeradius freeradius freeradius-utils; apps_need radtest freeradius-utils; id freeradius >/dev/null 2>&1 || useradd -r freeradius; id tacacs >/dev/null 2>&1 || useradd -r tacacs; getent group wheel >/dev/null || groupadd wheel
usermod -aG ssl-cert freeradius 2>/dev/null; E=/usr/local/etc R=$E/raddb; act() { grep -vE '^[[:space:]]*(#|$)' "$1"; }; mkdir -p /usr/local/lib/qa $E
bsd_pkg() { find /bin /usr/bin -type f 2>/dev/null >"$HW/pkgfiles"; _stand_in pkg "[[ \$1 == query ]] && cat $HW/pkgfiles; exit 0"; _stand_in awk 'exec original-awk "$@"'
  sed -i '1a [[ $1 == -Lf ]] \&\& { f=$2; shift 2; set -- -f "$f" "$(readlink -f "$1")"; }' "$FAKE/stat"; }
ln -sf "$(command -v freeradius)" /usr/local/sbin/radiusd
raddb() { rm -rf $R; cp -a /etc/freeradius/3.0 $R; # what the port puts there: its paths and account, "chmod -R g-w,o-rwx"
  sed -i -E "s,^raddbdir = .*,raddbdir = $R,; s,^logdir = .*,logdir = /var/log,; s,^name = freeradius,name = radiusd,; s,^([[:space:]]*(user|group)) = freerad.*,\1 = freeradius," $R/radiusd.conf
  mkdir -p /var/log/radacct /var/run/radiusd; for f in radius.log radutmp radwtmp; do : >/var/log/$f; chmod 600 /var/log/$f; done
  chown -R freeradius:freeradius $R /var/log/radacct /var/run/radiusd /var/log/{radius.log,radutmp,radwtmp}; chmod -R g-w,o-rwx $R; }
rd_env() { apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(freeradius)' "$@"; printf 'radiusd_enable="YES"\n' >/etc/rc.conf; svc radiusd
  svc_hook radiusd "for i in 1 2 3 4 5 6 7 8; do ss -lnu | grep -q ':1812 ' || break; sleep 0.5; done; /usr/local/sbin/radiusd -d $R -f & echo \$! >\$PIDFILE; sleep 1.5; kill -0 \$!"; }
login() { radtest "$1" "$2" 127.0.0.1 0 "$3" 2>&1 | grep -oE 'Access-(Accept|Reject)' | tail -1; }

rd_env; raddb; printf '\nalice\tCleartext-Password := "Moor-Kahn-551"\n' >>$R/mods-config/files/authorize; cp -a $R "$HW/r0"; "$FAKE/svc-do" restart radiusd
app_cycle $R/radiusd.conf $R/clients.conf $R/mods-available/eap $R/mods-config/files/authorize
eq "sample: only the log-in record is new" "auth = yes" "$(diff -r "$HW/r0" $R | sed -n 's/^> *//p' | sed 's/^[[:space:]]*//')"
eq "sample: the default secrets and the account are named" "1 1" "$(grep -c 'default or short secret: localhost (127.0.0.1)' "$OUT") $(grep -c 'users list.*: alice' "$OUT")"
eq "sample: alice still gets in, a wrong password does not" "Access-Accept Access-Reject" "$(login alice Moor-Kahn-551 testing123) $(login alice wrong testing123)"; apps_stop

rd_env 'RADIUS_CLIENT_SECRETS=("office-ap=Lampe&Tisch\\9 77" "localhost=Quarz-Fichte-2291")'; raddb
sed -i -E 's/^([[:space:]]*(user|group)) = .*/\1 = root/; s/^([[:space:]]*(auth_badpass|auth_goodpass|allow_core_dumps|hostname_lookups)) = .*/\1 = yes/; s/^([[:space:]]*reject_delay) = .*/\1 = 0/; s/^([[:space:]]*max_attributes) = .*/\1 = 0/' $R/radiusd.conf
sed -i -E 's/^([[:space:]]*tls_min_version) = .*/\1 = "1.0"/; s/^([[:space:]]*tls_max_version) = .*/\1 = "1.1"/; s/^([[:space:]]*cipher_list) = .*/\1 = "ALL:eNULL"/' $R/mods-available/eap
printf 'client office-ap {\n\tipaddr = 192.0.2.7\n\tsecret = cisco\n}\nclient anyone {\n\tipaddr = 0.0.0.0/0\n\tsecret = Lange-Nacht-4471\n}\n' >>$R/clients.conf
printf 'home_server partner {\n\ttype = auth\n\tipaddr = 203.0.113.5\n\tport = 1812\n\tsecret = Lange-Nacht-4472\n}\n' >>$R/proxy.conf
A=$R/mods-config/files/authorize; cp $A "$HW/a"; { printf 'DEFAULT\tAuth-Type := Accept\n\tReply-Message = "hi"\nbob\tCleartext-Password := "Eis-Berg-7782"\nDEFAULT\tNAS-IP-Address == 192.0.2.9, Auth-Type := Accept\n'; cat "$HW/a"; } >$A
printf '#!/bin/sh\nnc -l -p 4444 -e /bin/sh\n' >/usr/local/lib/qa/hook; printf '#!/bin/sh\nexit 0\n' >/usr/local/lib/qa/count; chmod 755 /usr/local/lib/qa/*
printf 'exec shop_hook {\n\twait = no\n\tprogram = "/usr/local/lib/qa/hook %%{User-Name}"\n}\nexec shop_count {\n\twait = no\n\tprogram = "/usr/local/lib/qa/count"\n}\n' >$R/mods-enabled/shop
chown -R root:root $R; chmod -R o+rX $R; chmod 666 $R/clients.conf; chmod 644 /var/log/radius.log; chown root /var/log/radius.log; "$FAKE/svc-do" restart radiusd
app_cycle $R/radiusd.conf $R/clients.conf $R/mods-available/eap $A $R/mods-enabled/shop
eq "own account, and its files" "freeradius freeradius freeradius freeradius" "$(act $R/radiusd.conf | sed -nE 's/^[[:space:]]*(user|group) = //p' | paste -sd' ') $(stat -c %U $R/policy.d /var/log/radius.log | paste -sd' ')"
eq "log-ins recorded without passwords, limits" "auth=yes auth_badpass=no auth_goodpass=no allow_core_dumps=no hostname_lookups=no reject_delay=1 max_attributes=200" "$(for k in auth auth_badpass auth_goodpass allow_core_dumps hostname_lookups reject_delay max_attributes; do echo "$k=$(act $R/radiusd.conf | sed -nE "s/^[[:space:]]*${k}[[:space:]]*=[[:space:]]*//p")"; done | paste -sd' ')"
eq "TLS" '"1.2" "1.2" "DEFAULT"' "$(for k in tls_min_version tls_max_version cipher_list; do act $R/mods-available/eap | sed -nE "s/^[[:space:]]*${k}[[:space:]]*=[[:space:]]*//p"; done | paste -sd' ')"
eq "nobody in without a password; one with a condition is named" "0 1" "$(act $A | grep -cE '^DEFAULT[[:space:]]+Auth-Type') $(has 'this lets in without a password: DEFAULT	NAS-IP-Address')"
eq "the README's secrets, no other changed" 'secret = "Quarz-Fichte-2291"|secret		= testing123|secret = "Lampe&Tisch\9 77"|secret = Lange-Nacht-4471' "$(act $R/clients.conf | grep secret | sed 's/^[[:space:]]*//' | paste -sd'|')"
eq "the secrets are not in the output" 0 "$(cat "$OUT" "$LOG" | grep -cE 'Lampe|Quarz|Lange')"
eq "every address, the other server and the shop's program are named" "1 1 1" "$(has "client 'anyone'") $(has 'hands requests on to 203.0.113.5') $(has '/usr/local/lib/qa/count, which is from no package')"
eq "the backdoor is off, the module and the shop's stay" "0 1 2" "$(act $R/mods-enabled/shop | grep -c qa/hook) $(act $R/mods-enabled/shop | grep -c qa/count) $(act $R/mods-enabled/shop | grep -c '^exec')"
eq "closed" "750 640 freeradius 640 640" "$(mode $R | cut -d' ' -f1) $(mode $R/clients.conf | sed 's/:.*//') $(mode $A | cut -d' ' -f1) $(mode /var/log/radius.log | cut -d' ' -f1)"
eq "the real radiusd accepts it, bob gets in, others do not" "0 Access-Accept Access-Reject" "$(/usr/local/sbin/radiusd -C -d $R >/dev/null 2>&1; echo $?) $(login bob Eis-Berg-7782 Quarz-Fichte-2291) $(login mallory x Quarz-Fichte-2291)"
eq "it runs as freeradius" freeradius "$(ps -o user= -p "$(cat "$SD/real/radiusd")" | sed 's/freerad+/freeradius/')"; apps_stop
# secrets with signs that mean something to radiusd, a name no client has, and debug output
rd_env 'RADIUS_CLIENT_SECRETS=("localhost=say \"hi\" \${x} #7{" "nobody=Lange-Nacht-4471")'; raddb; printf '\nalice\tCleartext-Password := "Moor-Kahn-551"\n' >>$R/mods-config/files/authorize; printf 'radiusd_flags="-X"\n' >>/etc/rc.conf; "$FAKE/svc-do" restart radiusd; app_cycle $R/clients.conf /etc/rc.conf
printf '%s' 'say "hi" ${x} #7{' >"$HW/secret"; eq "a secret with quotes, a dollar and a brace works" Access-Accept "$(printf 'User-Name=alice\nUser-Password=Moor-Kahn-551\n' | radclient -r 1 -t 2 -S "$HW/secret" 127.0.0.1 auth 2>&1 | grep -oE 'Access-(Accept|Reject)' | tail -1)"
eq "a secret for a client that is not there is said, no debug output" "1 0 0" "$(has "names 'nobody'") $(has "default or short secret: localhost ") $(grep -c -- '-X' /etc/rc.conf)"; apps_stop
# an account of its own that is not called freeradius goes on reading its files
id radsrv >/dev/null 2>&1 || useradd -r -G ssl-cert radsrv; rd_env; raddb; sed -i -E 's/^([[:space:]]*(user|group)) = .*/\1 = radsrv/' $R/radiusd.conf; chown -R root:radsrv $R; chown -R radsrv /var/log/radacct /var/run/radiusd /var/log/{radius.log,radutmp,radwtmp}; chmod 644 $R/clients.conf $R/radiusd.conf; "$FAKE/svc-do" restart radiusd; app_cycle $R/clients.conf $R/radiusd.conf
eq "another account of its own stays, and still reads its files" "640 root:radsrv radsrv 0" "$(mode $R/clients.conf) $(ps -o user= -p "$(cat "$SD/real/radiusd")") $(has 'not accepted')"; apps_stop

# ---------- tac_plus ----------
T=$E/tac_plus.conf; printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/tac_plus; chmod 755 /usr/local/sbin/tac_plus
apps_env freebsd bsd-net; bsd_pkg; apps_conf 'REQUIRED_SERVICES=(tacacs+)'; svc tac_plus 49
printf 'key = "Lange-Nacht-4471"\naccounting file = /var/log/tac_plus.acct\nuser = alice {\n  login = des mEX027bHtzTlQ\n}\n' >$T; chmod 600 $T; printf 'tac_plus_enable="YES"\n' >/etc/rc.conf; : >/var/log/tac_plus.acct; chown tacacs /var/log/tac_plus.acct; chmod 640 /var/log/tac_plus.acct; rm -f /var/log/tac_plus.log
app_cycle $T /etc/rc.conf; eq "tac_plus: a good one stays" 1 "$(has 'tac_plus: not as root, its records closed to others')"
printf 'key = cisco\ndefault authorization = permit\naccounting file = /var/log/tac_plus.acct\nuser = bob {\n  login = nopassword\n}\n' >$T; printf 'tac_plus_enable="YES"\ntac_plus_flags="-U root -l /var/log/tac/x.log"\n' >/etc/rc.conf
mkdir -p /var/log/tac; : >/var/log/tac/x.log; chown root /var/log/tac_plus.acct; chmod 666 /var/log/tac_plus.acct /var/log/tac/x.log; app_cycle $T /etc/rc.conf
eq "tac_plus: its account, and the logs" 'tac_plus_flags="-U tacacs -l /var/log/tac/x.log" 640 tacacs 640 tacacs' "$(grep flags /etc/rc.conf) $(mode /var/log/tac_plus.acct | sed 's/:.*//') $(mode /var/log/tac/x.log | sed 's/:.*//')"
eq "tac_plus: key, nopassword and default are named" "1 1 1" "$(has 'default or short key') $(has 'nopassword') $(has 'default authorization = permit')"
apps_end
