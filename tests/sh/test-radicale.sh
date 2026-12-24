#!/usr/bin/env bash
# 50-services.sh: Radicale's config through radicale_stream (htpasswd sign-in, per-owner rights, no storage hook,
# masked passwords, no cross-site headers), the users file mode, and the old config put back when Radicale does not
# come back. Runs as root in a container with radicale installed (systemctl is a stub).
if (( EUID != 0 )); then echo "radicale: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v radicale >/dev/null || [[ -d /etc/radicale ]] || { echo "radicale: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
C=/etc/radicale/config; mkdir -p /etc/radicale; [[ -f $C ]] && cp -a $C /root/qa-radicale.config
cat >$C <<'CONF'
[server]
hosts = 0.0.0.0:5232
[auth]
type = none
[rights]
type = authenticated
[storage]
filesystem_folder = /var/lib/radicale/collections
hook = /usr/local/sbin/qa-push %(user)s
[logging]
mask_passwords = False
[headers]
Access-Control-Allow-Origin = *
CONF
printf 'qa:$apr1$x$y\n' >/etc/radicale/users; chmod 644 /etc/radicale/users
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(radicale)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ "$1" = is-active ] && [ -n "$QA_DOWN" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
val() { python3 -I -c 'import configparser,sys; c=configparser.RawConfigParser(); c.read(sys.argv[1]); print(c.get(sys.argv[2], sys.argv[3], fallback=""))' $C "$1" "$2"; }
eq "auth htpasswd" htpasswd "$(val auth type)"
eq "htpasswd file named" /etc/radicale/users "$(val auth htpasswd_filename)"
eq "rights owner_only" owner_only "$(val rights type)"
eq "no storage hook" "" "$(val storage hook)"
eq "passwords masked" True "$(val logging mask_passwords)"
eq "no CORS header" "" "$(val headers Access-Control-Allow-Origin)"
eq "listen address kept" 0.0.0.0:5232 "$(val server hosts)"
eq "users file 640" 640 "$(stat -c %a /etc/radicale/users)"
if command -v radicale >/dev/null; then
  eq "radicale reads the result" 0 "$(timeout 5 radicale --config $C --verify-storage >/dev/null 2>&1; r=$?; (( r == 0 || r == 124 )) && echo 0 || echo $r)"
fi
# The service does not come back: the old config is put back.
printf '[storage]\nhook = /bin/true\n' >$C; cp -a $C $W/before
CP_TS=qa2; (cd "$W" && QA_DOWN=1 yes | QA_DOWN=1 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "config put back when radicale does not start" 1 "$(cmp -s $C $W/before && echo 1)"
[[ -f /root/qa-radicale.config ]] && cp -a /root/qa-radicale.config $C
echo "radicale: $pass passed, $fail failed"; (( fail == 0 ))
