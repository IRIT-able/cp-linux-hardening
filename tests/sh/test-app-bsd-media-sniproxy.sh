#!/usr/bin/env bash
# lib/apps/bsd-media.sh, sniproxy: weak settings are repaired on the stand-in Linux and FreeBSD, the real program starts with them;
# the package's own file.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need sniproxy sniproxy
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
cp /etc/sniproxy.conf "$HW/stock"; C=""
act() { grep -vE '^[[:space:]]*#' $C | grep -cE -- "$1"; }
for sys in linux freebsd; do
  if [[ $sys == linux ]]; then C=/etc/sniproxy.conf A=daemon; else C=/usr/local/etc/sniproxy.conf A=nobody; fi
  begin() { apps_env $sys bsd-media; [[ $sys == freebsd ]] && command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; mkdir -p /var/log/sniproxy; rm -f /var/log/sniproxy/*; chown root:root /var/log/sniproxy; apps_conf 'REQUIRED_SERVICES=(sniproxy)'; svc sniproxy
    svc_hook sniproxy "sniproxy -f -c $C & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; }
  weak() { cat >$C <<'X'
user root
group root
pidfile /var/run/sniproxy.pid
error_log {
    filename /dev/null
}
access_log {
    filename /var/log/sniproxy/access.log
}
listen 18443 {
    proto tls
    table names
}
table names {
    ^www\.example\.org$ 192.0.2.10:443
    .* *:443
}
X
    chmod 666 $C; }
  begin; weak; "$FAKE/svc-do" restart sniproxy; app_cycle $C
  eq "own account, a log" "1 0 1" "$(act "^user $A\$") $(act '^group') $(act '^    syslog daemon$')"
  eq "the open entry stays and is reported" "1 1" "$(act '^    \.\* \*:443$') $(has 'an open proxy')"
  eq "its log is its own, only root changes the settings" "$A 644 root:root" "$(/usr/bin/stat -c %U /var/log/sniproxy/access.log) $(mode $C)"
  eq "it runs as its account and listens" "$A 1" "$(ps -o user= -p "$(cat "$SD/real/sniproxy")") $(ss -Hlnt | grep -c ':18443 ')"
  begin; weak; apps_conf 'SNIPROXY_ANY_HOST="no"'; app_run --apply; eq "no: only named hosts" "0 1" "$(act '\*:443') $(act 'www')"
  begin; weak; sed -i '/www/d' $C; apps_conf 'SNIPROXY_ANY_HOST="no"'; app_run --apply; eq "nothing else in the table: stays, reported" "1 1" "$(act '\*:443') $(has 'without it nothing would work')"
  begin; weak; apps_conf 'SNIPROXY_ANY_HOST="yes"'; app_run --apply; eq "yes: stays, no word" "1 0" "$(act '\*:443') $(has 'an open proxy')"
  begin; sed 's/^user .*/user '$A'/' "$HW/stock" >$C; chmod 644 $C; cp $C "$HW/s"; app_run --apply; eq "stock file: untouched" "" "$(diff "$HW/s" $C)"
  begin; weak; sed -i 's/^user root/user "root"/; s/^    \.\* \*:443/    ".*" "*:443"/' $C; apps_conf 'SNIPROXY_ANY_HOST="no"'; app_cycle $C; eq "words in quotes: the same" "1 0" "$(act "^user $A\$") $(act '\*:443')"
done
apps_end
