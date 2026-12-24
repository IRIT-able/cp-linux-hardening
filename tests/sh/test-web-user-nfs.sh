#!/usr/bin/env bash
# 110-apps-desktop.sh: nginx and Apache workers running as root, NFS exports with no_root_squash. The servers' own programs
# are stand-ins. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "web-user-nfs: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; echo 'REQUIRED_SERVICES=()' >>"$W/config.conf"
mkdir -p "$W/fake" /etc/nginx /etc/apache2 /etc/exports.d
printf '#!/bin/sh\ncase "$1" in is-active) echo inactive; exit 3 ;; esac\nexit 0\n' >"$W/fake/systemctl"
printf '#!/bin/sh\nexit 0\n' >"$W/fake/nginx"; printf '#!/bin/sh\n[ -e %s/refuse ] && exit 1\nexit 0\n' "$W" >"$W/fake/apache2ctl"; chmod 755 "$W"/fake/*
plant() {
  printf 'user root;\nworker_processes 1;\nevents {}\n' >/etc/nginx/nginx.conf
  printf 'export APACHE_RUN_USER=root\nexport APACHE_RUN_GROUP=root\nexport APACHE_LOG_DIR=/var/log/apache2\n' >/etc/apache2/envvars
  printf '# /x *(no_root_squash)\n/srv/a 10.0.0.0/8(rw,no_root_squash,sync)\n/srv/b 10.0.0.5(insecure,ro) 10.0.0.6(ro,insecure)\n/srv/c *(ro,no_all_squash)\n/srv/d 10.1.0.0/16(insecure)\n' >/etc/exports
}
run() { (cd "$W" && PATH="$W/fake:$PATH" bash ./110-apps-desktop.sh "$1" >"$W/$2" 2>&1 </dev/null); }
all() { cat /etc/nginx/nginx.conf /etc/apache2/envvars /etc/exports; }
plant; all >"$W/s"; run --audit audit; eq "audit changes nothing" "" "$(all | diff "$W/s" -)"
run --apply out
eq "nginx" "user www-data;" "$(head -1 /etc/nginx/nginx.conf)"; eq "apache user and group" 2 "$(grep -cE '^export APACHE_RUN_(USER|GROUP)=www-data$' /etc/apache2/envvars)"
eq "exports" '# /x *(no_root_squash)|/srv/a 10.0.0.0/8(rw,root_squash,sync)|/srv/b 10.0.0.5(ro) 10.0.0.6(ro)|/srv/c *(ro,no_all_squash)|/srv/d 10.1.0.0/16()|' "$(tr '\n' '|' </etc/exports)"
eq "share for everyone reported" 1 "$(grep -c 'REPORT.*every address.*/srv/c' "$W/out")"
plant; cp "$W/config.conf" "$W/c1"; echo 'REQUIRED_SERVICES=(nfs-kernel-server)' >>"$W/config.conf"; run --apply out4
eq "required NFS keeps insecure, still root_squash" "2 1 0" "$(grep -c 'insecure' /etc/exports) $(grep -c 'REPORT.*insecure.*stays' "$W/out4" | sed 's/^[1-9].*/1/') $(grep -v '^#' /etc/exports | grep -c no_root_squash)"; cp "$W/c1" "$W/config.conf"; run --apply out1b
all >"$W/s"; run --apply out2; eq "second run changes nothing" "" "$(all | diff "$W/s" -)"
plant; touch "$W/refuse"; run --apply out3; eq "configtest refuses: put back" 2 "$(grep -c '=root$' /etc/apache2/envvars)"
# a server that runs, but answers 403 once its workers lose root: put back
if command -v python3 >/dev/null; then
  plant; rm -f "$W/refuse"
  cat >"$W/srv.py" <<'E'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s): s.send_response(200 if 'user root' in open('/etc/nginx/nginx.conf').read() else 403); s.end_headers()
    def log_message(s, *a): pass
http.server.HTTPServer(('127.0.0.1', 8080), H).serve_forever()
E
  python3 "$W/srv.py" & sp=$!; sleep 1
  printf '#!/bin/sh\ncase "$1" in is-active) [ "$2" = --quiet ] || echo active; exit 0 ;; esac\nexit 0\n' >"$W/fake/systemctl"; printf '#!/bin/sh\necho "LISTEN 0 5 127.0.0.1:8080 0.0.0.0:*"\n' >"$W/fake/ss"; chmod 755 "$W/fake/ss"
  run --apply out5; eq "the site answers differently: put back" "user root;" "$(head -1 /etc/nginx/nginx.conf)"; kill $sp
fi
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" "$W/out3" | cut -c1-200 | head -30
rm -f /etc/nginx/nginx.conf /etc/apache2/envvars /etc/exports
echo "web-user-nfs: $pass passed, $fail failed"; (( fail == 0 ))
