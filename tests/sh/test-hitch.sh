#!/usr/bin/env bash
# lib/common.sh hitch_conf_stream / hitch_harden: TLS 1.2/1.3 only, no weak cipher, prefer-server-ciphers and syslog on,
# log-level >= 1, key files closed to others; sni-nomatch-abort is only reported. With hitch installed (root, container)
# a real client gets its page by every name it used before, and what hitch needs is put back when it does not start.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/hitch.conf" <<CONF
frontend = {
  host = "*"
  port = "8443"
  tls-protos = TLSv1.0 TLSv1.2
}
backend = "[127.0.0.1]:8080"
# tls-protos = SSLv3
tls-protos = TLSv1.0 TLSv1.1 TLSv1.2
ciphers = "ALL:!aNULL:RC4-SHA"
prefer-server-ciphers = off
sni-nomatch-abort = off
syslog = off
log-level = 0 # quiet
workers = 2
CONF
o=$(hitch_conf_stream "$T/hitch.conf")
eq "tls-protos, in a block too" 2 "$(grep -cE '^ *tls-protos = TLSv1.2 TLSv1.3$' <<<"$o")"
eq "weak cipher list replaced" 1 "$(grep -c '^ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:' <<<"$o")"
eq "two switches on" 2 "$(grep -cE '^(prefer-server-ciphers|syslog) = on$' <<<"$o")"
eq "sni-nomatch-abort stays" 1 "$(grep -cx 'sni-nomatch-abort = off' <<<"$o")"
eq "log-level 1, a comment behind the value or not" "log-level = 1" "$(grep '^log-level' <<<"$o")"
eq "backend, workers and comment kept" 3 "$(grep -cE '^(backend|workers) = |^# tls-protos = SSLv3' <<<"$o")"
eq "a strong cipher list kept" 'ciphers = "EECDH+AESGCM:EDH+AESGCM"' "$(printf 'ciphers = "EECDH+AESGCM:EDH+AESGCM"\n' >"$T/c.conf"; hitch_conf_stream "$T/c.conf")"
for c in 'RC4-SHA' 'DES-CBC3-SHA' 'EXP-RC4-MD5' 'NULL-SHA' 'ADH-AES256-SHA' 'ECDHE-RSA-DES-CBC3-SHA'; do
  printf 'ciphers = "ECDHE-RSA-AES128-GCM-SHA256:%s"\n' "$c" >"$T/c.conf"; eq "the suite $c is weak" 0 "$(hitch_conf_stream "$T/c.conf" | grep -c -- "$c")"; done
printf 'ciphers = "ECDHE-RSA-AES128-SHA256:!RC4-SHA:-DES-CBC3-SHA:DHE-RSA-CHACHA20-POLY1305"\n' >"$T/c.conf"; eq "a list that only names weak suites to leave them out stays" "" "$(diff <(hitch_conf_stream "$T/c.conf") "$T/c.conf")"
printf 'tls = on\n' >"$T/c.conf"; eq "tls = on becomes tls-protos" "tls-protos = TLSv1.2 TLSv1.3" "$(hitch_conf_stream "$T/c.conf")"
printf 'ssl = off\n' >"$T/c.conf"; eq "ssl = off stays" "ssl = off" "$(hitch_conf_stream "$T/c.conf")"
mkdir -p "$T/pd"; echo '-----BEGIN PRIVATE KEY-----' | tee "$T/a.pem" "$T/b.key" >"$T/pd/c.pem"; echo '-----BEGIN CERTIFICATE-----' >"$T/b.crt"
printf 'pem-file = "%s"\npem-file = {\n  cert = "%s"\n  private-key = "%s"\n}\npem-dir = "%s"\n' "$T/a.pem" "$T/b.crt" "$T/b.key" "$T/pd" >"$T/k.conf"
eq "a pem-dir written with a slash at its end gives the same names" "$T/pd/c.pem" "$(printf 'pem-dir = "%s/"\n' "$T/pd" >"$T/k2.conf"; hitch_key_files "$T/k2.conf")"
eq "key files: pem-file, private-key and pem-dir, no public certificate" "$T/a.pem $T/b.key $T/pd/c.pem " "$(hitch_key_files "$T/k.conf" | tr '\n' ' ')"

if (( EUID == 0 )) && [[ -n ${CP_TEST_SANDBOX:-} ]] && command -v hitch >/dev/null 2>&1; then
  C=/etc/hitch/hitch.conf; K=/etc/hitch/qa-keys; mkdir -p "$T/stub" $K "$T/web"; [[ -f $C ]] && cp -a $C "$T/stock.conf"
  cat >"$T/stub/systemctl" <<'X'
#!/bin/bash
echo "$*" >>/tmp/qa-systemctl.log
case "$*" in
  "is-active --quiet hitch") pgrep -x hitch >/dev/null ;;
  "restart hitch") pkill -x hitch; sleep 1; [[ -s /tmp/qa-refuse ]] && grep -qxFf /tmp/qa-refuse /etc/hitch/hitch.conf && exit 1
    if [[ -f /tmp/qa-user ]]; then setpriv --reuid qatls --regid qatls --init-groups hitch --daemon --config=/etc/hitch/hitch.conf; else hitch --daemon --user=nobody --group=nogroup --config=/etc/hitch/hitch.conf; fi >/dev/null 2>&1 </dev/null ;;
  "show -p User --value hitch") [[ -f /tmp/qa-user ]] && echo qatls; exit 0 ;;
  *) exit 0 ;;
esac
X
  chmod +x "$T/stub/systemctl"; PATH=$T/stub:$PATH; hash -r
  export CP_BACKUP=$T/backup; MODE=apply
  fix() { echo "FIX $1"; shift; "$@" || { echo FAILED; return 1; }; }; forensics_gate() { return 0; }; report() { echo "REPORT $*"; }; ok() { echo "OK $*"; }
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=shop.test -keyout "$T/k" -out "$T/c" -days 2 >/dev/null 2>&1
  echo shop-page >"$T/web/index.html"; (cd "$T/web" && exec python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1) & web=$!
  page() { python3 - "$1" <<'P'
import socket, ssl, sys
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
try:
    s = c.wrap_socket(socket.create_connection(("127.0.0.1", 8443), 5), server_hostname=sys.argv[1]); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); d = b""
    while True:
        x = s.recv(4096)
        if not x: break
        d += x
    print("page" if b"shop-page" in d else "other")
except Exception as e: print("refused")
P
  }
  pages() { echo "$(page shop.test) $(page localhost)"; }
  setup() { pkill -x hitch; rm -f /tmp/qa-refuse /tmp/qa-user $C; rm -rf $K; mkdir -p $K; cat "$T/k" "$T/c" >$K/shop.pem; chmod 644 $K/shop.pem; : >/tmp/qa-systemctl.log
    printf 'frontend = "[127.0.0.1]:8443"\nbackend = "[127.0.0.1]:8080"\nwrite-proxy-v2 = off\n%b' "$1" >$C; }
  setup "pem-file = \"$K/shop.pem\"\ntls-protos = TLSv1.0 TLSv1.2\nsni-nomatch-abort = off\nlog-level = 0\n"; systemctl restart hitch; sleep 1; was=$(pages); o=$(hitch_harden $C 2>&1); sleep 1
  eq "a client gets the page by the certificate's name and by localhost, before and after" "page page|page page" "$was|$(pages)"
  eq "TLS versions and key file" "tls-protos = TLSv1.2 TLSv1.3|640" "$(grep '^tls-protos' $C)|$(stat -c %a $K/shop.pem)"
  eq "sni-nomatch-abort is reported" 1 "$(grep -c '^REPORT.*sni-nomatch-abort' <<<"$o")"
  o=$(hitch_harden $C 2>&1); eq "second run OK" "1|0" "$(grep -c '^OK' <<<"$o")|$(grep -c '^FIX' <<<"$o")"
  setup "pem-file = \"$K/shop.pem\"\nlog-level = 0\n"; useradd -r -U qatls 2>/dev/null; touch /tmp/qa-user; systemctl restart hitch; sleep 1; was=$(pages); o=$(hitch_harden $C 2>&1); sleep 1
  eq "hitch under its own account still reads its key, which is reported" "page page|page page|644|1" "$was|$(pages)|$(stat -c %a $K/shop.pem)|$(grep -c '^REPORT.*hitch runs as qatls' <<<"$o")"
  setup "pem-file = \"$K/shop.pem\"\nlog-level = 0\n"; mv $C /etc/hitch/qa-real.conf; ln -s qa-real.conf $C; cp /etc/hitch/qa-real.conf "$T/rc"; systemctl restart hitch; echo 'log-level = 1' >/tmp/qa-refuse; o=$(hitch_harden $C 2>&1); sleep 1
  eq "it does not come back: settings and key mode put back, page served" "1||644|page page|1" "$(grep -c FAILED <<<"$o")|$(diff /etc/hitch/qa-real.conf "$T/rc")|$(stat -c %a $K/shop.pem)|$(pages)|$( [[ -L $C ]] && echo 1)"; rm -f /etc/hitch/qa-real.conf
  setup "pem-file = \"$K/link.pem\"\n"; mv $K/shop.pem $K/real.pem; chmod 640 $K/real.pem; ln -s real.pem $K/link.pem; o=$(hitch_harden $C 2>&1)
  eq "a linked key file that is closed is OK; a stopped hitch stays stopped" "1|0" "$(grep -c '^OK' <<<"$o")|$(grep -c restart /tmp/qa-systemctl.log)"
  setup "pem-file = \"$K/none.pem\"\ntls-protos = TLSv1.0 TLSv1.2\n"; o=$(hitch_harden $C 2>&1)
  eq "settings hitch --test does not accept: left, and not called changed" "0|1" "$(grep -c '^FIX' <<<"$o")|$(grep -c 'REPORT.*does not accept' <<<"$o")"
  setup "pem-file = \"$K/shop.pem\"\ntls-protos = TLSv1.0 TLSv1.2\n"; mkdir -p /etc/qa-broker; echo "keyfile $K/shop.pem" >/etc/qa-broker/broker.conf; o=$(hitch_harden $C 2>&1)
  eq "a key another program names too is only reported" "644|1" "$(stat -c %a $K/shop.pem)|$(grep -c 'REPORT.*broker.conf uses it too' <<<"$o")"
  setup "pem-dir = \"$K/\"\n"; o=$(hitch_harden $C 2>&1)
  eq "... also when hitch names its folder with a slash at the end" "644|1" "$(stat -c %a $K/shop.pem)|$(grep -c 'REPORT.*broker.conf uses it too' <<<"$o")"
  setup "pem-file = \"$K/link.pem\"\n"; ln -s shop.pem $K/link.pem; o=$(hitch_harden $C 2>&1)
  eq "... or a link to it" "644|1" "$(stat -c %a $K/shop.pem)|$(grep -c 'REPORT.*broker.conf uses it too' <<<"$o")"; rm -rf /etc/qa-broker
  old() { echo | OPENSSL_CONF=/dev/null timeout 5 openssl s_client -connect 127.0.0.1:8443 -tls1 -cipher DEFAULT:@SECLEVEL=0 2>/dev/null | grep -c '^New, TLSv1'; }
  export OPENSSL_CONF=/dev/null; setup "pem-file = \"$K/shop.pem\"\nciphers = \"DEFAULT:@SECLEVEL=0\"\ntls = on\n"; systemctl restart hitch; sleep 1; was=$(old); hitch_harden $C >/dev/null 2>&1; sleep 1
  eq "tls = on let in a TLS 1.0 client; none afterwards, the page still comes" "1|0|page page" "$was|$(old)|$(pages)"; unset OPENSSL_CONF
  pkill -x hitch; kill $web 2>/dev/null; rm -rf $K $C /tmp/qa-systemctl.log /tmp/qa-refuse /tmp/qa-user; [[ -f $T/stock.conf ]] && cp -a "$T/stock.conf" $C
else echo "SKIP the real hitch (not installed, not root or not in a container)"; fi
rm -rf "$T"
echo "hitch: $pass passed, $fail failed"; (( fail == 0 ))
