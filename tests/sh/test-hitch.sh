#!/usr/bin/env bash
# lib/common.sh hitch_conf_stream / hitch_harden: TLS 1.2/1.3 only, no weak cipher, prefer-server-ciphers,
# sni-nomatch-abort and syslog on, log-level >= 1, pem files 640. With hitch installed (root, container) the
# stock file is unchanged and hitch --test accepts the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/hitch.conf" <<CONF
frontend = "[*]:8443"
backend = "[127.0.0.1]:8080"
pem-file = "$T/site.pem"
# tls-protos = SSLv3
tls-protos = TLSv1.0 TLSv1.1 TLSv1.2
ciphers = "ALL:!aNULL:RC4-SHA"
prefer-server-ciphers = off
sni-nomatch-abort = off
syslog = off
log-level = 0
workers = 2
CONF
o=$(hitch_conf_stream "$T/hitch.conf")
eq "tls-protos" "tls-protos = TLSv1.2 TLSv1.3" "$(grep '^tls-protos' <<<"$o")"
eq "weak cipher list replaced" 1 "$(grep -c '^ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:' <<<"$o")"
eq "three switches on" 3 "$(grep -cE '^(prefer-server-ciphers|sni-nomatch-abort|syslog) = on$' <<<"$o")"
eq "log-level 1" "log-level = 1" "$(grep '^log-level' <<<"$o")"
eq "frontend, backend, workers and comment kept" 4 "$(grep -cE '^(frontend|backend|workers) = |^# tls-protos = SSLv3' <<<"$o")"
eq "a strong cipher list kept" 'ciphers = "EECDH+AESGCM:EDH+AESGCM"' "$(printf 'ciphers = "EECDH+AESGCM:EDH+AESGCM"\n' >"$T/c.conf"; hitch_conf_stream "$T/c.conf")"
if (( EUID == 0 )) && command -v hitch >/dev/null 2>&1; then
  [[ -f /etc/hitch/hitch.conf ]] && eq "stock hitch.conf unchanged" "" "$(diff <(hitch_conf_stream /etc/hitch/hitch.conf) /etc/hitch/hitch.conf)"
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=qa.test -keyout "$T/k" -out "$T/c" -days 2 >/dev/null 2>&1; cat "$T/k" "$T/c" >"$T/site.pem"; chmod 644 "$T/site.pem"
  hitch_conf_stream "$T/hitch.conf" >"$T/new.conf"
  hitch --test --config="$T/new.conf" >"$T/t.log" 2>&1; eq "hitch --test accepts the result" 0 $?
  export CP_TS=qa CP_STATE_DIR="$T/state" CP_ASSUME_YES=1 FORENSICS_DONE=yes; mkdir -p "$CP_STATE_DIR"
  fix() { shift; "$@"; }; forensics_gate() { return 0; }
  hitch_harden "$T/hitch.conf" >"$T/h.log" 2>&1
  eq "pem file 640 after the run" 640 "$(stat -c %a "$T/site.pem")"
  eq "file rewritten" "tls-protos = TLSv1.2 TLSv1.3" "$(grep '^tls-protos' "$T/hitch.conf")"
fi
rm -rf "$T"
echo "hitch: $pass passed, $fail failed"; (( fail == 0 ))
