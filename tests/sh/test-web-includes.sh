#!/usr/bin/env bash
# 110-apps-desktop.sh with the real Apache and nginx: an include line that reads settings from no package in a suspicious
# place (a hidden folder, a folder anybody may write) is commented out, one from /srv is only named; the server still
# starts and the site still answers; the server's own includes, an include whose files come from a package and one that
# names no file stay. Needs apache2, nginx and curl (tests/run-tests.sh).
if (( EUID != 0 )); then echo "web-includes: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if ! command -v apache2ctl >/dev/null || ! command -v nginx >/dev/null || ! command -v curl >/dev/null; then echo "web-includes: SKIP (needs apache2, nginx and curl)"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir -p "$W/fake"
conf() { grep -v '^REQUIRED_SERVICES=\|^FORENSICS_DONE=\|^APACHE_HARDEN=\|^NGINX_HARDEN=' "$REPO/config.conf.example" >"$W/config.conf"; printf 'REQUIRED_SERVICES=(%s)\nFORENSICS_DONE="yes"\n%s\n' "$1" "${2:-}" >>"$W/config.conf"; }
# systemctl stand-in: reload goes to the real server, is-active looks at its process; nothing else runs here.
cat >"$W/fake/systemctl" <<'E'
#!/bin/bash
q=""; [[ $2 == --quiet ]] && { q=1; set -- "$1" "$3"; }
case $1 in
  reload|restart) case $2 in apache2) apache2ctl graceful >/dev/null 2>&1 ;; nginx) nginx -s reload 2>/dev/null ;; esac ;;
  is-active) case $2 in apache2|nginx) if pgrep -x "$2" >/dev/null; then [[ -n $q ]] || echo active; exit 0; fi ;; esac; [[ -n $q ]] || echo inactive; exit 3 ;;
  is-enabled) exit 1 ;;
esac
exit 0
E
chmod 755 "$W/fake/systemctl"
run() { (cd "$W" && PATH="$W/fake:$PATH" CP_ASSUME_YES=1 timeout 600 bash ./110-apps-desktop.sh "$1" >"$W/$2" 2>&1 </dev/null); }
site() { sleep 1; curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1/; }
off() { grep -c "^# disabled by cp scripts: .*$1" "$2"; }
twice() { local s; s=$(md5sum "$@"); run --apply "$T.2"; eq "$T: the second run changes nothing" "$s" "$(md5sum "$@")"; }

# ---------- Apache ----------
mkdir -p /var/lib/shop/.vhost-extra /etc/apache2/site-parts
printf 'Alias /odd /var/lib/shop\n' >/var/lib/shop/.vhost-extra/odd.conf
mkdir -p /srv/site /opt/shared; chmod 755 /srv/site; printf '# the shop keeps its site settings here\n' >/srv/site/extra.conf; chmod 644 /srv/site/extra.conf
printf '# a folder anybody may write\n' >/opt/shared/w.conf; chmod 777 /opt/shared
printf 'ServerName shop.lan\nIncludeOptional /var/lib/shop/.vhost-extra/*.conf\nIncludeOptional /var/lib/shop/none/*.conf\nIncludeOptional site-parts/*.conf\nInclude /srv/site/extra.conf\nIncludeOptional /opt/shared/*.conf\n' >/etc/apache2/conf-enabled/zz-shop.conf
printf '# the shop'"'"'s own part\n' >/etc/apache2/site-parts/a.conf
apache2ctl start >/dev/null 2>&1; T=apache
eq "apache answers before" 200 "$(site)"
conf apache2 'APACHE_HARDEN="no"'; run --apply ano
eq "APACHE_HARDEN=no: reported, kept" "1 0" "$(grep -c 'REPORT.*apache2: .*zz-shop.conf line 2 reads settings from /var/lib/shop/.vhost-extra' "$W/ano") $(off vhost-extra /etc/apache2/conf-enabled/zz-shop.conf)"
conf apache2; run --audit aaud; eq "audit: nothing changed" 0 "$(off vhost-extra /etc/apache2/conf-enabled/zz-shop.conf)"
run --apply a
eq "the hidden folder's include is off" 1 "$(off 'IncludeOptional /var/lib/shop/.vhost-extra' /etc/apache2/conf-enabled/zz-shop.conf)"
eq "an include that names no file and the server's own stay" "1 1" "$(grep -c '^IncludeOptional /var/lib/shop/none' /etc/apache2/conf-enabled/zz-shop.conf) $(grep -c '^IncludeOptional site-parts' /etc/apache2/conf-enabled/zz-shop.conf)"
eq "apache: /srv/site/extra.conf (root's, not hidden) stays and is named" "1 1" "$(grep -c '^Include /srv/site/extra.conf' /etc/apache2/conf-enabled/zz-shop.conf) $(grep -c 'REPORT.*zz-shop.conf line 5 reads settings from /srv/site/extra.conf (from no package; left' "$W/a")"
eq "apache: an include from a folder anybody may write is off" 1 "$(off 'IncludeOptional /opt/shared' /etc/apache2/conf-enabled/zz-shop.conf)"
eq "apache still runs and answers" "yes 200" "$(pgrep -x apache2 >/dev/null && echo yes) $(site)"
eq "apache: the stock includes of apache2.conf stay" 0 "$(grep -c '^# disabled by cp scripts' /etc/apache2/apache2.conf)"
twice /etc/apache2/conf-enabled/zz-shop.conf /etc/apache2/apache2.conf
apache2ctl stop >/dev/null 2>&1; sleep 1; rm -rf /etc/apache2/conf-enabled/zz-shop.conf /opt/shared

# ---------- nginx ----------
mkdir -p /var/lib/shop/.nginx-extra
printf 'server_names_hash_bucket_size 64;\n' >/var/lib/shop/.nginx-extra/odd.conf
printf 'client_body_timeout 30s;\n' >/srv/site/nginx-extra.conf
printf 'include /var/lib/shop/.nginx-extra/*.conf;\ninclude /srv/site/nginx-extra.conf;\ninclude /etc/nginx/mime.types;\nserver { listen 127.0.0.1:8099; location / { return 204; } }\n' >/etc/nginx/conf.d/shop.conf
# Places with nothing in them yet: a hidden one still counts, a plain one under /srv is left alone.
# Under /run programs make their own files after they start: an empty folder there is only named, a hidden one counts.
printf 'include /var/lib/shop/.nginx-later/*.conf;\ninclude /srv/site/later/*.conf;\ninclude /run/shop-up/*.conf;\ninclude /run/.shop-hid/*.conf;\n' >/etc/nginx/conf.d/later.conf
nginx; T=nginx
eq "nginx answers before" 200 "$(site)"
conf nginx; run --apply n
eq "nginx: the hidden folder's include is off" 1 "$(off 'include /var/lib/shop/.nginx-extra' /etc/nginx/conf.d/shop.conf)"
eq "nginx: the packaged mime.types include and the server block stay" "1 1" "$(grep -c '^include /etc/nginx/mime.types;' /etc/nginx/conf.d/shop.conf) $(grep -c '^server {' /etc/nginx/conf.d/shop.conf)"
eq "nginx: /srv/site/nginx-extra.conf stays and is named" "1 1" "$(grep -c '^include /srv/site/nginx-extra.conf;' /etc/nginx/conf.d/shop.conf) $(grep -c 'REPORT.*shop.conf line 2 reads settings from /srv/site/nginx-extra.conf (from no package; left' "$W/n")"
eq "nginx: an empty hidden folder's include is off too" 1 "$(off 'include /var/lib/shop/.nginx-later' /etc/nginx/conf.d/later.conf)"
eq "nginx: an empty folder under /srv stays" 1 "$(grep -c '^include /srv/site/later/\*.conf;' /etc/nginx/conf.d/later.conf)"
eq "nginx: an empty folder under /run stays and is named" "1 1" "$(grep -c '^include /run/shop-up/\*.conf;' /etc/nginx/conf.d/later.conf) $(grep -c 'REPORT.*later.conf line 3 reads settings from /run/shop-up/\*.conf (from no package; left' "$W/n")"
eq "nginx: an empty hidden folder under /run is off" 1 "$(off 'include /run/.shop-hid' /etc/nginx/conf.d/later.conf)"
eq "nginx still runs and answers" "yes 200" "$(pgrep -x nginx >/dev/null && echo yes) $(site)"
twice /etc/nginx/conf.d/shop.conf /etc/nginx/nginx.conf
nginx -s stop 2>/dev/null; sleep 1; rm -rf /etc/nginx/conf.d/shop.conf /etc/nginx/conf.d/later.conf /var/lib/shop /srv/site

(( fail )) && grep -hE 'apache2: |nginx: ' "$W/a" "$W/n" | grep -E 'CHANGED|REPORT|ERROR|restoring|failed' | cut -c1-220 | head -20
echo "web-includes: $pass passed, $fail failed"; (( fail == 0 ))
