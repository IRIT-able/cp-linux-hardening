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
max_connections = 500
max_content_length = 0
timeout = 900
[auth]
type = none
delay = 0
[rights]
type = authenticated
[storage]
filesystem_folder = /var/lib/radicale/collections
hook = /usr/local/sbin/qa-push %(user)s
[logging]
mask_passwords = False
level = debug
[headers]
Access-Control-Allow-Origin = *
[web]
type = internal
CONF
mkdir -p /var/lib/radicale/collections; chmod 777 /var/lib/radicale/collections
printf 'qa:$apr1$x$y\n' >/etc/radicale/users; chmod 644 /etc/radicale/users
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(radicale)\nRADICALE_MAX_CONTENT_LENGTH="10000000"\nRADICALE_WEB="none"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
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
eq "limits: Radicale's connections and timeout, the README's request size" "8 10000000 30" "$(val server max_connections) $(val server max_content_length) $(val server timeout)"
eq "a wait after a failed login, no debug log" "1 warning" "$(val auth delay) $(val logging level)"
eq "RADICALE_WEB=none: no web page" none "$(val web type)"
eq "the data folder closed to others" 750 "$(stat -c %a /var/lib/radicale/collections)"
if command -v radicale >/dev/null; then
  eq "radicale reads the result" 0 "$(timeout 5 radicale --config $C --verify-storage >/dev/null 2>&1; r=$?; (( r == 0 || r == 124 )) && echo 0 || echo $r)"
fi
# The service does not come back: the old config is put back.
printf '[storage]\nhook = /bin/true\n' >$C; cp -a $C $W/before
CP_TS=qa2; (cd "$W" && QA_DOWN=1 yes | QA_DOWN=1 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "config put back when radicale does not start" 1 "$(cmp -s $C $W/before && echo 1)"
# With the real Radicale: what clients get before and after.
if command -v radicale >/dev/null; then
  export QA_SYS="$W/sys" CP_ASSUME_YES=1; mkdir -p "$QA_SYS"/{on,enabled,masked}; cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"
  [[ -e /lib/systemd/system/radicale.service ]] || printf '[Unit]\nDescription=qa\n' >/lib/systemd/system/radicale.service
  cat >"$QA_SYS/start-radicale" <<'S'
#!/bin/bash
pkill -f 'radicale --config'; sleep 1; setsid runuser -u radicale -- radicale --config /etc/radicale/config >/tmp/qa-rad.log 2>&1 </dev/null & sleep 2
pgrep -f 'radicale --config' >/dev/null
S
  chmod +x "$QA_SYS/start-radicale"; mkdir -p /var/lib/radicale/collections /srv/qa-etc; chown -R radicale /var/lib/radicale
  ask() { python3 - "$@" <<'P'
import base64,sys,urllib.request,urllib.error
h={"Authorization":"Basic "+base64.b64encode(sys.argv[1].encode()).decode()} if sys.argv[1] else {}
r=urllib.request.Request("http://127.0.0.1:5232"+(sys.argv[2] if len(sys.argv)>2 else "/"),method="PROPFIND",headers=h)
try: print(urllib.request.urlopen(r,timeout=5).status)
except urllib.error.HTTPError as e: print(e.code)
except Exception as e: print("down")
P
  }
  go() { systemctl restart radicale; (cd "$W" && CP_TS=$1 bash ./50-services.sh --apply >"$W/out-$1" 2>&1 </dev/null); }
  printf '[server]\nhosts = 127.0.0.1:5232\n[storage]\nfilesystem_folder = /var/lib/radicale/collections\n' >"$W/base"; printf 'alice:Pw-1\nbob:Pw-2\n' >/etc/radicale/users
  { cat "$W/base"; printf 'hook = true &&\n  true\n[auth]\nhtpasswd_filename = /etc/radicale/users\n'; } >/srv/qa-etc/r.conf; ln -sf /srv/qa-etc/r.conf $C
  go r1; eq "no auth type (nobody asked): passwords asked now, a hook over two lines gone" "401 401 207" "$(ask '') $(ask nobody:zzz) $(ask alice:Pw-1)"
  eq "the config is still a symlink" /srv/qa-etc/r.conf "$(readlink $C)"
  { cat "$W/base"; printf '[auth]\ntype: none\nhtpasswd_encryption = bcrypt\n'; } >/srv/qa-etc/r.conf
  go r2; eq "type: none with a colon, and the encryption the file does not have" "401 207" "$(ask nobody:zzz) $(ask alice:Pw-1)"
  printf 'alice:Pw-1\nbob:$2y$05$abcdefghijklmnopqrstuv0123456789012345678901234567890\n' >/etc/radicale/users
  { cat "$W/base"; printf '[auth]\ntype = none\nhtpasswd_encryption = bcrypt\n'; } >/srv/qa-etc/r.conf; cp /srv/qa-etc/r.conf "$W/r3"
  go r3; eq "a users file Radicale cannot read: put back, it answers" "0 207" "$(cmp -s "$W/r3" /srv/qa-etc/r.conf; echo $?) $(ask alice:Pw-1)"
  eq "and that is an error in the log" 1 "$(grep -c 'FAILED: radicale' "$W/out-r3")"
  printf 'alice:Pw-1\nbob:Pw-2\n' >/etc/radicale/users; mkdir -p /var/lib/radicale/collections/collection-root/office/team; chown -R radicale /var/lib/radicale
  { cat "$W/base"; printf '[auth]\ntype = htpasswd\nhtpasswd_filename = /etc/radicale/users\nhtpasswd_encryption = plain\n[rights]\ntype = authenticated\n'; } >/srv/qa-etc/r.conf
  go r4; eq "a shared calendar stays shared" "207 1" "$(ask alice:Pw-1 /office/) $(grep -c 'rights type authenticated stays' "$W/out-r4")"
  { sed 's/127.0.0.1:5232/0.0.0.0:5232/' "$W/base"; printf '[auth]\ntype = http_x_remote_user\n'; } >/srv/qa-etc/r.conf
  go r5; eq "a header anyone can send is not called safe" "1 0" "$(grep -c 'http_x_remote_user believes any sender' "$W/out-r5") $(grep -c 'OK.*radicale: passwords asked' "$W/out-r5")"
  pkill -f 'radicale --config'; rm -rf /srv/qa-etc /var/lib/radicale/collections/collection-root/office; rm -f $C
fi
[[ -f /root/qa-radicale.config ]] && cp -a /root/qa-radicale.config $C
echo "radicale: $pass passed, $fail failed"; (( fail == 0 ))
