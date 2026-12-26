#!/usr/bin/env bash
# lib/apps/bsd-media.sh, xrdp: weak xrdp.ini and sesman.ini on the stand-in FreeBSD are repaired, the real xrdp starts with them;
# version 0.10.7 with its own account; a key that account cannot read.
. "$(cd "$(dirname "$0")/.." && pwd)/lib/apps-harness.sh"
apps_need xrdp xrdp openssl
( apps_need original-awk original-awk )   # the awk FreeBSD has; without it the system's own is used
bsd() { apps_env freebsd bsd-media; command -v original-awk >/dev/null && ln -sf "$(command -v original-awk)" "$FAKE/awk"; : >/etc/rc.conf; rm -rf $D; mkdir -p $D; apps_conf 'REQUIRED_SERVICES=(xrdp)'; }
D=/usr/local/etc/xrdp; X=$D/xrdp.ini; S=$D/sesman.ini; id _xrdp >/dev/null 2>&1 || useradd -r _xrdp
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=desk -keyout "$HW/k" -out "$HW/c" -days 2 2>/dev/null
iv() { awk -v k="$2" '!/^[ \t]*[#;]/ { l = $0; n = l; sub(/[ \t]*=.*/, "", n); if (n == k) { sub(/^[^=]*=[ \t]*/, "", l); print l; exit } }' "$1"; }
weak() {
  sed -E "s,^security_layer=.*,security_layer=rdp,; s,^crypt_level=.*,crypt_level=low,; s,^ssl_protocols=.*,ssl_protocols=TLSv1\, TLSv1.1\, TLSv1.2,; s,^certificate=.*,certificate=$D/cert.pem,; s,^key_file=.*,key_file=$D/key.pem,; s,^port=3389,port=13389," /etc/xrdp/xrdp.ini | sed 's,^\[Globals\],&\ntls_pms_log_file=/tmp/pms.log,' >$X
  sed -E 's,^AllowRootLogin=.*,AllowRootLogin=true,; s,^MaxLoginRetry=.*,MaxLoginRetry=9,; s,^ListenAddress=.*,ListenAddress=0.0.0.0,; s,^MaxSessions=.*,MaxSessions=0,; s,^\[Xvnc\],&\nparam=-ac,' /etc/xrdp/sesman.ini >$S
  cp "$HW/k" $D/key.pem; cp "$HW/c" $D/cert.pem; echo '#!/bin/sh' >$D/startwm.sh; chmod 666 $X $S; chmod 777 $D/startwm.sh; chmod 644 $D/key.pem; chown -R root:root $D; }
bsd; weak; svc xrdp-sesman; svc xrdp; svc_hook xrdp "pkill -x xrdp; sleep 1; xrdp --nodaemon --config $X & echo \$! >\$PIDFILE; sleep 1; kill -0 \$!"; "$FAKE/svc-do" restart xrdp; apps_conf 'XRDP_GROUP="desk"'; groupadd -f desk
app_cycle $X $S $D/startwm.sh $D/key.pem
eq "TLS, high, 1.2 and later" "tls high TLSv1.2, TLSv1.3" "$(iv $X security_layer) $(iv $X crypt_level) $(iv $X ssl_protocols)"
eq "no secrets in a file, no open X server" " 0" "$(iv $X tls_pms_log_file) $(grep -c '^param=-ac' $S)"
eq "no root, three tries, a limit, local manager" "false 3 50 127.0.0.1" "$(iv $S AllowRootLogin) $(iv $S MaxLoginRetry) $(iv $S MaxSessions) $(iv $S ListenAddress)"
eq "the README's group" "desk true" "$(iv $S TerminalServerUsers) $(iv $S AlwaysGroupCheck)"
eq "closed" "644 644 755 640" "$(/usr/bin/stat -c %a $X $S $D/startwm.sh $D/key.pem | paste -sd' ')"
eq "xrdp runs with it and listens" "0 1" "$(kill -0 "$(cat "$SD/real/xrdp")"; echo $?) $(ss -Hlnt | grep -c ':13389 ')"
# the account of version 0.10.7, changed to root by somebody
bsd; weak; sed -i 's,^\[Globals\],&\nruntime_user=root\nruntime_group=wheel,' $X; sed -i 's,^\[Security\],&\nSessionSockdirGroup=wheel,' $S; chmod 600 $D/key.pem; svc xrdp-sesman; svc xrdp; app_cycle $X $S $D/key.pem
eq "own account again, it can read its key, TLS" "_xrdp _xrdp _xrdp 640 root:_xrdp tls" "$(iv $X runtime_user) $(iv $X runtime_group) $(iv $S SessionSockdirGroup) $(mode $D/key.pem) $(iv $X security_layer)"
# an account that cannot read the key
bsd; weak; sed -i 's,^\[Globals\],&\nruntime_user=_xrdp,' $X; chmod 600 $D/key.pem; svc xrdp; app_run --apply; eq "no TLS key for the account: negotiate, reported" "negotiate 1" "$(iv $X security_layer) $(has 'cannot read the TLS key')"
bsd; cp /etc/xrdp/xrdp.ini $X; cp /etc/xrdp/sesman.ini $S; cp $X "$HW/x"; cp $S "$HW/s"; svc xrdp; app_run --apply
eq "stock files: xrdp.ini as it was, sesman.ini little" " AllowRootLogin=false MaxLoginRetry=3 DisconnectedTimeLimit=3600" "$(diff "$HW/x" $X) $(diff "$HW/s" $S | grep '^>' | cut -c3- | paste -sd' ')"
# its own account reads the key only because everybody may
bsd; weak; sed -i 's,^\[Globals\],&\nruntime_user=_xrdp\nruntime_group=_xrdp,' $X; svc xrdp; app_cycle $X $D/key.pem; eq "the key is closed, its account still reads it" "tls 640 root:_xrdp" "$(iv $X security_layer) $(mode $D/key.pem)"
bsd; weak; sed -i 's,^\[Globals\],&\nruntime_user=root\nruntime_group=wheel,' $X; svc xrdp; app_run --apply; eq "back from root with a key open to all" "_xrdp 640 root:_xrdp" "$(iv $X runtime_user) $(mode $D/key.pem)"
apps_end
