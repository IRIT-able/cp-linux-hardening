#!/usr/bin/env bash
# lib/apps/vpn.sh, the OpenConnect server ocserv with the real program: a weak server with a second host is repaired on a
# stand-in Linux and a stand-in FreeBSD, starts again and answers, without old TLS; the package's own file needs next to nothing.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need ocserv ocserv openssl curl iproute2 procps
cp -p /etc/ocserv/ocserv.conf "$HW/ocserv.conf.stock"
OLD=no; ocserv --version 2>&1 | grep -qE ' 1\.1\.[0-5]([^0-9]|$)' && OLD=yes
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HW/key.pem" -out "$HW/cert.pem" -subj /CN=vpn.example.com -days 30 2>/dev/null
tls() { echo | openssl s_client "$@" -cipher 'ALL:@SECLEVEL=0' -connect 127.0.0.1:443 2>/dev/null | grep -cE '^New, TLSv1'; }
answers() { curl -ks -m 5 -o /dev/null https://127.0.0.1/ && echo yes || echo no; }

for sys in linux freebsd; do
  E=/etc; [[ $sys == freebsd ]] && E=/usr/local/etc
  apps_env $sys vpn; apps_conf 'REQUIRED_SERVICES=(ocserv)'; C=$E/ocserv/ocserv.conf; mkdir -p ${C%/*}
  cp "$HW/key.pem" $E/ocserv/server.key; cp "$HW/cert.pem" $E/ocserv/server.crt; chmod 644 $E/ocserv/server.key
  printf 'anna:*:$5$Wn1z$Iq0x9Uj0Yb6Zl5a3kq6L9u1b6mP0y3dS5r2q8e7w4t3\nold:*:\nbob:*:ab01FAX.bQRSU\n' >$E/ocserv/passwd; chmod 644 $E/ocserv/passwd
  cat >$C <<O
# the VPN of the office
auth = "plain[passwd=$E/ocserv/passwd]"
tcp-port = 443
udp-port = 443
run-as-user = root
run-as-group = root
socket-file = /run/ocserv-socket
server-cert = $E/ocserv/server.crt
server-key = $E/ocserv/server.key
isolate-workers = false
max-clients = 0
max-same-clients = 0
rate-limit-ms = 0
keepalive = 32400
max-ban-score = 0
cookie-timeout = 9999999
compression = true
connect-script = /tmp/.cache/run.sh
tls-priorities = "NORMAL:%SERVER_PRECEDENCE:+VERS-TLS1.0:+VERS-TLS1.1:+ARCFOUR-128:%UNSAFE_RENEGOTIATION"
use-occtl = true
device = vpns
ipv4-network = 192.168.77.0
ipv4-netmask = 255.255.255.0
route = 10.10.0.0/16
[vhost:www.example.com]
auth = "plain[passwd=$E/ocserv/passwd]"
server-cert = $E/ocserv/server.crt
server-key = $E/ocserv/server.key
ipv4-network = 192.168.78.0
ipv4-netmask = 255.255.255.0
tls-priorities = "LEGACY"
O
  # It needs seconds to stop; systemd and rc.d wait for that before they start it again, so the stand-in does too.
  svc ocserv; svc_hook ocserv "for i in {1..60}; do ss -Hlnt | grep -q ':443 ' || break; sleep 0.3; done; ocserv -f -c $C >$HW/oc.log 2>&1 & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart ocserv
  eq "ocserv: the weak server answers, old TLS too" "yes 1" "$(answers) $(tls -tls1_1)"
  app_cycle $C $E/ocserv/server.key $E/ocserv/passwd
  U=nobody; id ocserv >/dev/null 2>&1 && U=ocserv
  eq "ocserv: own account" "$U $(id -gn $U)" "$(app_v run-as-user $C) $(app_v run-as-group $C)"
  eq "ocserv: limits" "128 5 100 80 300 false" "$(for k in max-clients max-same-clients rate-limit-ms max-ban-score cookie-timeout compression; do app_v $k $C; done | paste -sd' ' -)"
  eq "ocserv: TLS setting" '"NORMAL:%SERVER_PRECEDENCE:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1" "NORMAL:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1"' "$(grep '^tls-priorities' $C | sed 's/^[^=]*= //' | paste -sd' ' -)"
  eq "ocserv: it answers, without old TLS" "yes 0 1" "$(answers) $(tls -tls1_1) $(tls -tls1_2)"
  # Version 1.1.3 (Ubuntu 22.04) answers nobody with it, so it is not tried there.
  if [[ $sys == linux && $OLD == no ]]; then eq "ocserv: isolation" true "$(app_v isolate-workers $C)"; else eq "ocserv: isolation left off" false "$(app_v isolate-workers $C)"; fi
  eq "ocserv: planted script off" 0 "$(grep -c '^connect-script' $C)"
  eq "ocserv: key and passwords private" "600 root:root 600 root:root" "$(mode $E/ocserv/server.key) $(mode $E/ocserv/passwd)"
  eq "ocserv: accounts reported, not changed" "1 1 0 3" "$(grep -c "REPORT.*'old' in .* has no password" "$OUT") $(grep -c "REPORT.*'bob' in .* weak hash" "$OUT") $(has "'anna'") $(wc -l <$E/ocserv/passwd)"
  eq "ocserv: README's network kept" "443 1 1 10.10.0.0/16" "$(app_v tcp-port $C) $(grep -c '^ipv4-network = 192.168.77.0$' $C) $(grep -c '^ipv4-network = 192.168.78.0$' $C) $(app_v route $C)"
  apps_stop
done

# ---------- ocserv as the package brings it ----------
apps_env linux vpn; apps_conf 'REQUIRED_SERVICES=(ocserv)'; C=/etc/ocserv/ocserv.conf; { cat "$HW/ocserv.conf.stock"; grep -q '^server-cert' "$HW/ocserv.conf.stock" || printf 'server-cert = %s/cert.pem\nserver-key = %s/key.pem\n' "$HW" "$HW"; } >$C; chmod 600 "$HW/key.pem"
[[ -e /etc/ssl/certs/ssl-cert-snakeoil.pem ]] || { mkdir -p /etc/ssl/private; cp "$HW/cert.pem" /etc/ssl/certs/ssl-cert-snakeoil.pem; cp "$HW/key.pem" /etc/ssl/private/ssl-cert-snakeoil.key; }
cp $C "$HW/oc.before"; svc ocserv; app_run --apply
eq "ocserv: stock file, at most TLS and compression" "" "$(diff "$HW/oc.before" $C | grep '^>' | grep -vE '^> (tls-priorities|compression) ')"
eq "ocserv: its config test passes" 0 "$(ocserv -t -c $C >/dev/null 2>&1; echo $?)"

# ---------- a server that cannot be asked ----------
# Nothing could tell whether clients still get in, so the isolation is only reported; the rest is repaired.
apps_env linux vpn; apps_conf 'REQUIRED_SERVICES=(ocserv)'; sed -i -E 's/^isolate-workers.*/isolate-workers = false/; s/^run-as-user.*/run-as-user = root/' $C; svc ocserv; rm -f "$SD/active/ocserv"
app_run --apply
eq "ocserv is down: isolation left, with a report" "false 1" "$(app_v isolate-workers $C) $(grep -cE '(REPORT|INFO|info).*isolate-workers is off' "$OUT")"
eq "ocserv is down: own account all the same" 0 "$(grep -c '^run-as-user = root' $C)"
apps_env linux vpn; app_run --audit; eq "not required: not reviewed" 1 "$(has 'OpenConnect server (ocserv) is installed but not in REQUIRED_SERVICES')"
apps_end
