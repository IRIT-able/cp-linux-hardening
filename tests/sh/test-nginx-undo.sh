#!/bin/bash
# nginx (110-apps-desktop.sh, ngx_harden): when nginx -t refuses the edited settings, every file comes back and no folder
# changes its mode. / itself must stay open to everyone, or no user but root can log in.
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
cd "$(dirname "$0")/../.." || exit 2
pass=0; fail=0; check() { if [[ $2 == "$3" ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $1: got '$2', want '$3'"; fi; }
eval "$(sed -n '/^  ngx_harden() {$/,/^  }$/p' 110-apps-desktop.sh)"
backup_file() { :; }
systemctl() { :; }
nginx() { return "$NGINX_RC"; }
mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
printf 'http {\n\tinclude /etc/nginx/sites-enabled/*;\n}\n' >/etc/nginx/nginx.conf
printf 'server {\n\tautoindex on;\n}\n' >/etc/nginx/sites-available/shop; chmod 640 /etc/nginx/sites-available/shop
ln -sf ../sites-available/shop /etc/nginx/sites-enabled/shop
chmod 755 / /etc /etc/nginx
NGX_FILES=(/etc/nginx/nginx.conf /etc/nginx/sites-enabled/shop /etc/nginx/sites-available/shop)
state() { stat -c '%n %a %U' / /etc /etc/nginx /etc/nginx/sites-available /etc/nginx/nginx.conf /etc/nginx/sites-available/shop; cat /etc/nginx/nginx.conf /etc/nginx/sites-available/shop; readlink /etc/nginx/sites-enabled/shop; }
before=$(state)
NGINX_RC=1; ngx_harden >/dev/null; check "a refused edit is reported" $? 1
check "mode of /" "$(stat -c %a /)" 755
check "files, modes and links as before" "$(state)" "$before"
NGINX_RC=0; ngx_harden >/dev/null; check "an accepted edit" $? 0
check "no directory listing" "$(grep -c 'autoindex off;' /etc/nginx/sites-available/shop)" 1
check "version hidden" "$(grep -c 'server_tokens off;' /etc/nginx/nginx.conf)" 1
check "mode of / after the edit" "$(stat -c %a /)" 755
echo "nginx-undo: $pass passed, $fail failed"; exit $((fail > 0))
