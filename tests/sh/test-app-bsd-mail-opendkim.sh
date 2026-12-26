#!/usr/bin/env bash
# lib/apps/bsd-mail.sh, OpenDKIM: Debian's filter started the way FreeBSD's rc.d/milter-opendkim does it (variables milteropendkim_*, the
# account mailnull). A weak file is repaired and the filter comes up again; the port's sample file stays as it is.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
APP_WAIT=30; apps_need opendkim opendkim; id mailnull >/dev/null 2>&1 || useradd -r mailnull
( cd "$HW" && apt-get download opendkim >/dev/null 2>&1 && dpkg-deb -x opendkim_*.deb x ) </dev/null
D=/usr/local/etc/mail C=/usr/local/etc/mail/opendkim.conf R=/usr/local/etc/rc.d/milter-opendkim
fresh() { apps_env freebsd bsd-mail; rm -rf $D /var/db/dkim $R; mkdir -p $D /var/db/dkim /var/run/milteropendkim; apps_conf 'REQUIRED_SERVICES=(opendkim)'; }
key() { openssl genrsa 2048 2>/dev/null >"$1"; chown root:root "$1"; chmod 644 "$1"; }
run=". /etc/rc.conf; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':8891 ' || break; sleep 0.25; done; opendkim -f -l -p \$milteropendkim_socket -u \${milteropendkim_uid:-mailnull}:\${milteropendkim_gid:-mailnull} -x $C & echo \$! >\$PIDFILE; for i in \$(seq 40); do /usr/bin/ss -H -lnt | grep -q ':8891 ' && exit 0; kill -0 \$! || exit 1; sleep 0.25; done; exit 1"

fresh; key /var/db/dkim/example.private; key $D/office.private
printf 'milteropendkim_enable="YES"\nmilteropendkim_uid="root"\nmilteropendkim_gid="wheel"\nmilteropendkim_socket="inet:8891"\nmilteropendkim_socket_perms="0777"\n' >/etc/rc.conf
sed -i 's/"wheel"/"root"/' /etc/rc.conf   # no wheel in the container
cat >$C <<X
Syslog no
UserID root
UMask 000
SignatureAlgorithm rsa-sha1
MinimumKeyBits 512
RequireSafeKeys no
SoftwareHeader yes
AllowSHA1Only yes
KeepTemporaryFiles yes
KeyTable $D/keys.tab
SigningTable refile:$D/signing.tab
InternalHosts refile:$D/hosts
ExternalIgnoreList 0.0.0.0/0,192.0.2.5
FinalPolicyScript /usr/local/etc/mail/copy.lua
ReportBccAddress boss@example.net
X
printf 'office example.org:office:%s/office.private\n' $D >$D/keys.tab; printf '*@example.org office\n' >$D/signing.tab
printf '127.0.0.1\n192.0.2.0/24   # the office\n0.0.0.0/0\n' >$D/hosts; printf -- '-- nothing\n' >$D/copy.lua; chmod 666 $C $D/signing.tab; chmod 777 /var/db/dkim
sed 's/^FinalPolicyScript.*//' $C >"$HW/c"; svc milter-opendkim 8891; svc_hook milter-opendkim "$run"; "$FAKE/svc-do" restart milter-opendkim
eq "the weak filter runs" 1 "$(/usr/bin/ss -H -lnt | grep -c ':8891 ')"
app_cycle $C /etc/rc.conf $D/hosts $D/keys.tab $D/signing.tab $D/office.private /var/db/dkim/example.private
eq "own account" "mailnull mailnull mailnull 0770" "$(app_v UserID $C) $(. /etc/rc.conf; echo $milteropendkim_uid $milteropendkim_gid $milteropendkim_socket_perms)"
eq "it runs as mailnull and listens" "mailnull 1" "$(ps -eo user:20,args | awk '$2 ~ /opendkim$/ { u = $1 } END { print u }') $(/usr/bin/ss -H -lnt | grep -c ':8891 ')"
eq "signatures, keys, files" "rsa-sha256 1024 true no false false 007" "$(app_v SignatureAlgorithm $C) $(app_v MinimumKeyBits $C) $(app_v RequireSafeKeys $C) $(app_v SoftwareHeader $C) $(app_v AllowSHA1Only $C) $(app_v KeepTemporaryFiles $C) $(app_v UMask $C)"
eq "log on, no script from no package" "true " "$(app_v Syslog $C) $(app_v FinalPolicyScript $C)"
eq "who is signed: the office stays, everybody goes" "127.0.0.1 192.0.2.0/24 192.0.2.5" "$(grep -v '^#' $D/hosts | cut -d' ' -f1 | paste -sd' ') $(app_v ExternalIgnoreList $C)"
eq "keys: the filter reads them, others do not" "640 root:mailnull 640 root:mailnull 755" "$(mode $D/office.private) $(mode /var/db/dkim/example.private) $(/usr/bin/stat -c %a /var/db/dkim)"
eq "settings" "644 644" "$(/usr/bin/stat -c %a $C $D/signing.tab | paste -sd' ')"
eq "reported: the open socket, the copies" "1 1" "$(has 'every machine reaches the filter and can have mail signed (socket inet:8891)') $(has 'copies go to boss@example.net')"
eq "opendkim accepts it" 0 "$(opendkim -n -x $C >/dev/null 2>&1; echo $?)"; apps_stop

fresh; printf 'milteropendkim_enable="YES"\n' >/etc/rc.conf; printf 'InternalHosts 0.0.0.0/0\n' >$C; svc milter-opendkim; app_run --apply
eq "nobody but everybody on the list: reported" "0.0.0.0/0 1" "$(app_v InternalHosts $C) $(has 'set OPENDKIM_INTERNAL to the README')"
apps_conf 'OPENDKIM_INTERNAL="192.0.2.0/24, 198.51.100.7"'; app_run --apply; eq "OPENDKIM_INTERNAL" "192.0.2.0/24,198.51.100.7" "$(app_v InternalHosts $C)"

# Postfix comes to the filter's socket by the rights everybody has: that way stays open, and is reported
fresh; id postfix >/dev/null 2>&1 || useradd -r postfix; mkdir -p /usr/local/etc/postfix; printf 'smtpd_milters =\n  unix:/var/run/milteropendkim/socket\n' >/usr/local/etc/postfix/main.cf
printf 'milteropendkim_enable="YES"\nmilteropendkim_socket="local:/var/run/milteropendkim/socket"\nmilteropendkim_socket_perms="0777"\n' >/etc/rc.conf; printf 'umask 000\nRequireSafeKeys no\n' >$C; svc milter-opendkim; app_cycle $C /etc/rc.conf
eq "Postfix still reaches the socket" "000 0777 true 2" "$(app_v umask $C) $(. /etc/rc.conf; echo $milteropendkim_socket_perms) $(app_v RequireSafeKeys $C) $(grep -c 'Postfix comes in that way too' "$OUT")"
groupadd -f mailnull; usermod -a -G "$(id -gn mailnull)" postfix; app_run --apply; eq "... closed once Postfix is in the group" "007 0770" "$(app_v umask $C) $(. /etc/rc.conf; echo $milteropendkim_socket_perms)"; rm -rf /usr/local/etc/postfix

S=$(find "$HW/x" -name 'opendkim.conf.sample*' | head -1)
if [[ -n $S ]]; then
  fresh; printf 'milteropendkim_enable="YES"\n' >/etc/rc.conf; case $S in *.gz) zcat "$S" ;; *) cat "$S" ;; esac | sed 's/inet:port@localhost/inet:8891@localhost/' >$C; key /var/db/dkim/example.private; chmod 600 /var/db/dkim/example.private; cp $C "$HW/s"
  svc milter-opendkim; app_run --apply; eq "sample file: nothing changed, nothing reported" " 0" "$(diff "$HW/s" $C) $(grep -cE 'REPORT|CHANGED' "$OUT")"
fi
apps_end
