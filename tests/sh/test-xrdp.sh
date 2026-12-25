#!/usr/bin/env bash
# 50-services.sh: xrdp.ini / sesman.ini hardening through ini_set_stream; the README's group with XRDP_GROUP.
# Runs as root in a container with xrdp installed (systemctl is a stub, so the restart check passes).
if (( EUID != 0 )); then echo "xrdp: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/xrdp/xrdp.ini && -f /etc/xrdp/sesman.ini ]] || { echo "xrdp: xrdp not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
get() { awk -F= -v sec="$2" -v k="$3" '/^[ \t]*\[/ { c=$0; gsub(/^[ \t]*\[|\][ \t]*$/,"",c); next } c==sec && $1==k { v=$2 } END { print v }' "$1"; }
X=/etc/xrdp/xrdp.ini; M=/etc/xrdp/sesman.ini; cp -a $X $X.qa; cp -a $M $M.qa
# its TLS key, readable by the xrdp account (or root when there is none)
openssl genrsa -out /etc/xrdp/qa-key.pem 2048 2>/dev/null; chmod 644 /etc/xrdp/qa-key.pem
sed -i -E 's|^key_file=.*|key_file=/etc/xrdp/qa-key.pem|' $X; grep -q '^key_file=' $X || sed -i 's|^\[Globals\]|[Globals]\nkey_file=/etc/xrdp/qa-key.pem|' $X
sed -i -E 's/^security_layer=.*/security_layer=rdp/; s/^crypt_level=.*/crypt_level=low/; s/^ssl_protocols=.*/ssl_protocols=TLSv1, TLSv1.1, TLSv1.2/' $X
sed -i -E 's/^AllowRootLogin=.*/AllowRootLogin=true/; s/^MaxLoginRetry=.*/MaxLoginRetry=9/; s/^DisconnectedTimeLimit=.*/DisconnectedTimeLimit=0/' $M
grep -q '^ListenAddress=' $M && sed -i 's/^ListenAddress=.*/ListenAddress=0.0.0.0/' $M
chmod 666 $M; groupadd -f qadesk
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(xrdp)\nXRDP_GROUP="qadesk"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
eq "security_layer" tls "$(get $X Globals security_layer)"
eq "crypt_level" high "$(get $X Globals crypt_level)"
eq "ssl_protocols" "TLSv1.2, TLSv1.3" "$(get $X Globals ssl_protocols)"
eq "AllowRootLogin" false "$(get $M Security AllowRootLogin)"
eq "MaxLoginRetry" 3 "$(get $M Security MaxLoginRetry)"
eq "TerminalServerUsers" qadesk "$(get $M Security TerminalServerUsers)"
eq "AlwaysGroupCheck" true "$(get $M Security AlwaysGroupCheck)"
eq "DisconnectedTimeLimit" 3600 "$(get $M Sessions DisconnectedTimeLimit)"
grep -q '^ListenAddress=' $M.qa && eq "ListenAddress" 127.0.0.1 "$(get $M Globals ListenAddress)"
eq "one TerminalServerUsers line" 1 "$(grep -c '^TerminalServerUsers=' $M)"
eq "sesman.ini not writable by others" 644 "$(stat -c %a $M)"
eq "other keys kept" "$(grep -c '=' $X.qa)" "$(grep -c '=' $X)"
CP_TS=qa2; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "second run changes nothing" 1 "$(grep -c 'xrdp: TLS, high encryption' "$W/out2")"
# a key the xrdp account cannot read: negotiate, not tls (tls would refuse every connection)
if id xrdp >/dev/null 2>&1; then
  sed -i 's/^security_layer=.*/security_layer=rdp/' $X; chmod 600 /etc/xrdp/qa-key.pem; chown root:root /etc/xrdp/qa-key.pem
  CP_TS=qa3; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out3" 2>&1)
  eq "key the xrdp account cannot read: security_layer negotiate" negotiate "$(get $X Globals security_layer)"
  eq "and it says why" 1 "$(grep -c 'cannot read the TLS key' "$W/out3")"
else echo "SKIP unreadable key (no xrdp account)"; fi
# The same weak values as xrdp also reads them: blanks around "=", on, any case.
cp -a $X.qa $X; cp -a $M.qa $M
sed -i -E 's/^security_layer=.*/Security_Layer = RDP/; s/^crypt_level=.*/crypt_level = None/; s/^ssl_protocols=.*/ssl_protocols=SSLv3, TLSv1.2/' $X
sed -i -E 's/^AllowRootLogin=.*/allowrootlogin = on/; s/^MaxLoginRetry=.*/MaxLoginRetry = 9/' $M
CP_TS=qa4; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out4" 2>&1)
eq "other spellings are fixed" "1 1 1 1" "$(grep -ciE '^security_layer=(tls|negotiate)$' $X) $(grep -cx 'crypt_level=high' $X) $(grep -cx 'ssl_protocols=TLSv1.2, TLSv1.3' $X) $(grep -cix 'AllowRootLogin=false' $M)"
eq "one line each" "1 1" "$(grep -ci '^security_layer' $X) $(grep -ci '^allowrootlogin' $M)"
mv $X.qa $X; mv $M.qa $M; rm -f /etc/xrdp/qa-key.pem; groupdel qadesk 2>/dev/null
echo "xrdp: $pass passed, $fail failed"; (( fail == 0 ))
