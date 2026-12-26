#!/usr/bin/env bash
# lib/apps/web-proxy.sh, H2O and Caddy with the real programs: weak settings are repaired on a stand-in Linux and a stand-in
# FreeBSD, the program accepts the result, starts with it and keeps its ports. Ubuntu 22.04 has no caddy package: skipped there.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need h2o h2o openssl curl
id www >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin www   # the web servers' account on FreeBSD
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HW/k" -out "$HW/c" -days 30 -subj /CN=www.example.test >/dev/null 2>&1
mkdir -p /etc/webtls /srv/site; cp "$HW/c" /etc/webtls/site.crt; echo hello >/srv/site/index.html; chmod 755 /srv /srv/site; mkdir -p /srv/site/files; echo a >/srv/site/files/a.txt
line() { grep -E "^[[:space:]]*$1" "$2" | sed -E 's/^[[:space:]]+//'; }
code() { curl -ks -o /dev/null -w '%{http_code}' "$@"; }
# A container may not look into processes of another account, so ss names no process there: the socket counts for the service tested.
ports_of() {
  [[ $OS == linux ]] && _stand_in ss "/usr/bin/ss \"\$@\" 2>/dev/null | sed -E \"/pid=/!s/\$/ users:((\\\"x\\\",pid=\$(cat $SD/pid/$1),fd=3))/\"" ||
    _stand_in sockstat "echo USER COMMAND PID FD PROTO LOCAL FOREIGN; /usr/bin/ss -H -lnt 2>/dev/null | awk -v p=\$(cat $SD/pid/$1) '{ print \"root x\", p, \"3 tcp4\", \$4, \"*:*\" }'"; }

# ---------- H2O ----------
STOCK=/etc/h2o/h2o.conf; cp $STOCK "$HW/h2o.stock"
weak() { cp "$HW/k" /etc/webtls/site.key; chmod 644 /etc/webtls/site.key; cat >"$1" <<'X'
# the old settings
server-name: "h2o"
user: 'root'
access-log: /dev/null
error-log: /var/log/h2o/error.log
listen: 8480
listen:
  port: 8443
  ssl:
    minimum-version: TLSv1   # for old phones
    cipher-suite: ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!DSS
    certificate-file: /etc/webtls/site.crt
    key-file: /etc/webtls/site.key
hosts:
  default:
    listen:
      port: 8444
      ssl:
        certificate-file: /etc/webtls/site.crt
        key-file: /etc/webtls/site.key
    http2-debug-state: hpack
    paths:
      /:
        file.dir: /srv/site
        file.dirlisting: ON
      /server-status:
        status: ON
      "/numbers":
        mruby.handler: |
          Proc.new { |env| [403, {}, []] }
        status: ON
      /system:
        file.dir: /etc
X
chmod 644 "$1"; }
tls() { echo | timeout 5 openssl s_client -connect "127.0.0.1:$1" "-$2" -cipher 'ALL:@SECLEVEL=0' >/dev/null 2>&1 && echo yes || echo no; }
for sys in linux freebsd; do
  apps_env $sys web-proxy; apps_conf 'REQUIRED_SERVICES=(h2o)'; C=$STOCK; A=debian-h2o; [[ $sys == freebsd ]] && { C=/usr/local/etc/h2o/h2o.conf; A=www; }; mkdir -p "${C%/*}" /var/log/h2o; rm -f /var/log/h2o/*
  weak $C; svc h2o; svc_hook h2o "h2o -c $C & echo \$! >\$PIDFILE; sleep 0.7; kill -0 \$!"; ports_of h2o; "$FAKE/svc-do" restart h2o
  eq "the weak one runs, its status page is open" "200 200" "$(code http://127.0.0.1:8480/) $(code http://127.0.0.1:8480/server-status/)"
  app_cycle $C /etc/webtls/site.key
  eq "own account" "user: $A" "$(line user: $C)"
  eq "TLS 1.2 in both services, the comment stays" "2 1" "$(line 'minimum-version: TLSv1.2' $C | grep -c .) $(grep -c 'TLSv1.2   # for old phones' $C)"
  eq "no weak ciphers" "1 0" "$(line 'cipher-suite: "ECDHE' $C | grep -c .) $(line cipher-suite $C | grep -c DES)"
  eq "the open status page is gone, the one with a handler stays" "1 1" "$(line 'status: ON' $C | grep -c .) $(line '"/numbers"' $C | grep -c .)"
  eq "no debug page" 0 "$(line http2-debug $C | grep -c .)"
  eq "logging" "access-log: /var/log/h2o/access.log" "$(line access-log $C)"
  eq "folder listing and system folder reported" "1 1" "$(has 'folder listings are on (file.dirlisting') $(has 'shows the folder /etc of the system')"
  eq "key private" "640 root:root" "$(mode /etc/webtls/site.key)"
  eq "h2o accepts it" 0 "$(h2o -t -c $C >/dev/null 2>&1; echo $?)"
  eq "it runs under its account and answers" "$A 200 404 200 200" "$(ps -o user:20= -p "$(cat "$SD/pid/h2o")" | tr -d ' ') $(code http://127.0.0.1:8480/) $(code http://127.0.0.1:8480/server-status/) $(code https://127.0.0.1:8443/) $(code https://127.0.0.1:8444/)"
  eq "old TLS refused, new accepted" "no yes no yes" "$(tls 8443 tls1_1) $(tls 8443 tls1_2) $(tls 8444 tls1_1) $(tls 8444 tls1_2)"
  eq "requests are logged" 1 "$([[ -s /var/log/h2o/access.log ]] && echo 1)"
  weak $C; apps_conf 'H2O_STATUS="yes"' 'H2O_LISTING="no"'; app_run --apply; eq "README: status page stays, listings off" "200 404" "$(code http://127.0.0.1:8480/server-status/) $(code http://127.0.0.1:8480/files/)"
done
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(h2o)'; cp "$HW/h2o.stock" $STOCK; chmod 644 $STOCK; svc h2o
app_cycle $STOCK; eq "the package's file: only the status page goes" $'>#disabledbycpscripts:/server-status:\n>#disabledbycpscripts:status:ON' "$(diff "$HW/h2o.stock" $STOCK | grep '^>' | tr -d ' ')"
eq "the package's file still works" 0 "$(h2o -t -c $STOCK >/dev/null 2>&1; echo $?)"
printf '#!/bin/sh\ncat >/dev/null\n' >/opt/logger.sh; chmod 777 /opt/logger.sh; sed -i 's,^error-log:.*,error-log: "| /opt/logger.sh -x",' $STOCK; app_run --apply; eq "a log program from no package is reported" "1 755 root:root" "$(has 'runs /opt/logger.sh, which is in no package') $(mode /opt/logger.sh)"
# the sample file of the FreeBSD port has two listen keys and a cipher list with 3DES; h2o itself cannot read it here (no certificates)
apps_env freebsd web-proxy; apps_conf 'REQUIRED_SERVICES=(h2o)'; C=/usr/local/etc/h2o/h2o.conf; svc h2o; _stand_in h2o 'exit 0'
printf '#!/bin/sh\ncat >/dev/null\n' >/usr/bin/qa-log; chmod 755 /usr/bin/qa-log; touch -d 2001-01-01 /usr/bin/qa-log   # as old as the system: part of it
printf 'user: www\npid-file: /var/run/h2o.pid\naccess-log: /var/log/h2o/access.log\nerror-log:  "| qa-log -i -p daemon.err -t h2o"\nlisten: 80\nlisten:\n  port: 443\n  ssl:\n    # old devices\n    minimum-version: TLSv1.1\n    dh-file: /usr/local/etc/ssl/dhparam.pem\n    certificate-file: /usr/local/etc/ssl/fullchain.pem\n    key-file: /usr/local/etc/ssl/privkey.pem\n    cipher-preference: server\n    cipher-suite: ECDHE-RSA-AES128-GCM-SHA256:EDH-RSA-DES-CBC3-SHA:DES-CBC3-SHA:!DSS\nhosts:\n  www.example.org:\n    paths:\n      "/server-status":\n        mruby.handler: |\n          require "htpasswd.rb"\n          Htpasswd.new("/usr/local/etc/h2o/private/htpasswd", "example.org")\n        status: ON\n' >$C; cp $C "$HW/s"
app_cycle $C; eq "FreeBSD sample: TLS and ciphers only" "2 2" "$(diff "$HW/s" $C | grep -c '^>') $(diff "$HW/s" $C | grep -cE '^> +(minimum-version: TLSv1.2|cipher-suite: "ECDHE.*SHA384")$')"
eq "a program of the system itself is not reported" 0 "$(has 'which is in no package')"
touch /usr/bin/qa-log; app_run --audit; eq "one that was put there later is" 1 "$(has 'runs /usr/bin/qa-log, which is in no package')"; rm -f /usr/bin/qa-log

# options only the newer h2o of the FreeBSD port knows
printf 'user: www\naccess-log: /var/log/h2o/access.log\nneverbleed: OFF\nlisten: 80\nhosts:\n  a:\n    paths:\n      /log:\n        h2olog: "ON"\n' >$C; : >"$SD/calls"; app_cycle $C; eq "log over the web off, keys in their own process" "h2olog: OFF|0" "$(line h2olog $C)|$(line neverbleed $C | grep -c .)"

# the newer way to name certificates, and a block that takes over the settings of another one
printf 'user: www\naccess-log: /var/log/h2o/access.log\nlisten: &tls\n  port: 443\n  ssl: &ssl\n    identity:\n      - key-file: /k1\n        certificate-file: /c1\nhosts:\n  a:\n    listen:\n      port: 444\n      ssl:\n        <<: *ssl\n        key-file: /k2\n' >$C
: >"$SD/calls"; app_cycle $C; eq "one minimum-version, at the right depth" "1 1" "$(grep -c minimum-version $C) $(grep -A1 'ssl: &ssl' $C | grep -cx '    minimum-version: TLSv1.2')"

# ---------- Caddy ----------
command -v caddy >/dev/null || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy; } >/dev/null 2>&1 </dev/null; hash -r
if ! command -v caddy >/dev/null; then echo "SKIP the Caddy part: this system has no caddy package"; apps_end; fi
STOCK=/etc/caddy/Caddyfile; cp $STOCK "$HW/caddy.stock"; id caddy >/dev/null 2>&1 || useradd -r -m -d /var/lib/caddy caddy
weakc() { mkdir -p "${1%/*}/sites"; cat >"$1" <<'X'
# the old settings
{
	debug
	admin 0.0.0.0:2019
	auto_https off
}
:8580 {
	root * /srv/site
	file_server browse
	log {
		output discard
		level DEBUG
	}
	reverse_proxy /control/* localhost:2019 {
		trusted_proxies 0.0.0.0/0
	}
	metrics /metrics
}
import sites/*.caddy
X
  printf ':8581 {\n\troot * /etc\n\tfile_server {\n\t\tbrowse\n\t}\n\tbasicauth /x/* {\n\t\tanna JDJhJDE0JDRkbi5mUXpZUjJ4WWh1eGRuNVhkQS5YbEt5Q0k5bGRXaEtRZTFvblh6SVB2QnlVdnZvNVVh\n\t}\n}\n' >"${1%/*}/sites/a.caddy"; chmod 644 "$1" "${1%/*}/sites/a.caddy"; }
for sys in linux freebsd; do
  apps_env $sys web-proxy; apps_conf 'REQUIRED_SERVICES=(caddy)'; C=$STOCK; O=/etc/systemd/system/caddy.service.d/override.conf; [[ $sys == freebsd ]] && { C=/usr/local/etc/caddy/Caddyfile; O=/etc/rc.conf; }
  weakc $C; S=${C%/*}/sites/a.caddy; svc caddy; mkdir -p /etc/systemd/system/caddy.service.d
  if [[ $sys == linux ]]; then printf '[Service]\nUser=root\nGroup=root\n' >$O; run='u=$(systemctl show -p User --value caddy)'; else printf 'caddy_enable="YES"\ncaddy_admin=":2019"\nportacl_users="www"\n' >$O; run='u=$(sed -n "s/^caddy_user=//p" /etc/rc.conf | tr -d \"); export CADDY_ADMIN=$(sed -n "s/^caddy_admin=//p" /etc/rc.conf | tr -d \")'; fi
  mkdir -p /var/run/caddy /var/log/caddy /var/db/caddy; chown -R root:root /var/lib/caddy /var/log/caddy /var/run/caddy /var/db/caddy
  svc_hook caddy "PATH=$FAKE:\$PATH; $run; runuser -u \${u:-root} -- env HOME=/var/lib/caddy caddy run --config $C --adapter caddyfile & sleep 1.2; pgrep -xn caddy >\$PIDFILE; kill -0 \$(cat \$PIDFILE)"; ports_of caddy; "$FAKE/svc-do" restart caddy
  eq "the weak one runs" 200 "$(code http://127.0.0.1:8580/)"
  app_cycle $C $S $O
  eq "admin API on this computer only" "admin localhost:2019" "$(line admin $C)"
  eq "no debug output, the log is kept" "0 0 0" "$(line debug $C | grep -c .) $(line level $C | grep -c .) $(line output $C | grep -c .)"
  eq "reports" "1 1 1 1 1 1" "$(has 'every client may claim another address') $(has "Caddy's own admin API, which has no login") $(has "'metrics' in $C") $(has "file_server browse in $C") $(has 'shows the folder /etc of the system') $(has 'auto_https off')"
  eq "file with a login is private" "640 root:$([[ $sys == linux ]] && echo caddy || echo www)" "$(mode $S)"
  if [[ $sys == linux ]]; then eq "own account" "[Service]" "$(grep -vE '^#' $O)"; else eq "own account, API socket" 'caddy_user="www"|caddy_group="www"|caddy_admin="unix//var/run/caddy/caddy.sock"' "$(line caddy_user $O)|$(line caddy_group $O)|$(line caddy_admin $O)"; fi
  eq "it answers under its account" "200 401 $([[ $sys == linux ]] && echo caddy || echo www)" "$(code http://127.0.0.1:8580/) $(code http://127.0.0.1:8581/x/) $(ps -o user= -p "$(cat "$SD/pid/caddy")")"
  eq "the admin port listens for this computer only" 0 "$(/usr/bin/ss -H -lnt | awk '{print $4}' | grep ':2019$' | grep -vcE '^(127\.|\[::1\])')"
  weakc $C; apps_conf 'CADDY_LISTING="no"' 'CADDY_REMOTE_ADMIN="yes"'; app_run --apply; eq "README: remote admin stays, no listings" "1 404 404" "$(line 'admin 0.0.0.0:2019' $C | grep -c .) $(code http://127.0.0.1:8580/files/) $(code http://127.0.0.1:8581/ssl/)"
  rm -rf "${C%/*}/sites" /etc/systemd/system/caddy.service.d
done
# without a way to open low ports for www, FreeBSD keeps root and the player is told
printf 'caddy_enable="YES"\n' >/etc/rc.conf; rm -f "$CONF"; apps_conf 'REQUIRED_SERVICES=(caddy)'; cp "$HW/caddy.stock" $C; _stand_in sysctl 'echo 1023'; a=$(_state $C /etc/rc.conf); app_run --apply; eq "FreeBSD, no portacl: reported, not changed" "1 0 $a" "$(has 'it runs as root. To change that') $(has 'Caddy: own account') $(_state $C /etc/rc.conf)"
apps_env linux web-proxy; apps_conf 'REQUIRED_SERVICES=(caddy)'; cp "$HW/caddy.stock" $STOCK; svc caddy; a=$(_state $STOCK); app_run --apply; eq "the package's file stays, no restart" "$a|1|" "$(_state $STOCK)|$(has 'Caddy: own account')|$(svc_calls)"
printf '{"admin":{"listen":":2020"},"logging":{"logs":{"default":{"level":"DEBUG"}}},"apps":{}}\n' >/etc/caddy/c.json; sed -E 's,--config [^ ]+,--config /etc/caddy/c.json,' /lib/systemd/system/caddy.service >/etc/systemd/system/caddy.service
app_cycle /etc/caddy/c.json; eq "settings in JSON" "localhost:2020 INFO" "$(python3 -c "import json; d = json.load(open('/etc/caddy/c.json')); print(d['admin']['listen'], d['logging']['logs']['default']['level'])")"; rm -f /etc/systemd/system/caddy.service
apps_env linux web-proxy; app_run --audit; eq "not required: not reviewed" "1 1" "$(has 'Caddy is installed but not in REQUIRED_SERVICES') $(has 'H2O is installed but not in REQUIRED_SERVICES')"
apps_end
