#!/usr/bin/env bash
# 110-apps-desktop.sh: Apache sites enabled through a link, "Options All" and other spellings; nginx settings inside a line, in
# a snippet or a site, and server_tokens set twice. The real servers check and serve the result when they are installed,
# stand-ins do otherwise. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-web: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"; RA=0; RN=0
command -v apache2ctl >/dev/null && RA=1; command -v nginx >/dev/null && RN=1
if (( RA + RN )) && ! command -v curl >/dev/null; then echo "apps-web: curl not installed - skipped"; exit 0; fi
cat >"$W/stub/systemctl" <<'S'
#!/bin/bash
a=(); for x; do [[ $x == -* ]] || a+=("${x%.service}"); done
case "${a[0]} ${a[1]:-}" in "reload apache2") apache2ctl graceful >/dev/null 2>&1; sleep 1 ;; "reload nginx") nginx -s reload 2>/dev/null; sleep 1 ;; esac
exit 0
S
(( RA )) || { printf '#!/bin/sh\nexit 0\n' >"$W/stub/apache2ctl"; printf '#!/bin/sh\nln -sf ../conf-available/security.conf /etc/apache2/conf-enabled/security.conf\n' >"$W/stub/a2enconf"; }
(( RN )) || cat >"$W/stub/nginx" <<'S'
#!/bin/bash
fs=(/etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* /etc/nginx/snippets/listing.conf)
case $1 in -T) for f in "${fs[@]}"; do [[ -f $f ]] && { echo "# configuration file $f:"; cat "$f"; }; done ;;
  -t) grep -qs qa_refuse "${fs[@]}" && exit 1; (( $(cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf 2>/dev/null | grep -Ec '^[[:space:]]*server_tokens') < 2 )) ;; esac
S
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(%s)\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$@" 2>/dev/null; }

# ---- Apache
A=/etc/apache2; mkdir -p $A/{sites,conf}-{available,enabled} /srv/qa-web/files /srv/qa-web/all
echo x >/srv/qa-web/files/a.txt; echo x >/srv/qa-web/all/b.txt; echo home >/srv/qa-web/index.html
(( RA )) || printf 'ServerRoot /etc/apache2\n' >$A/apache2.conf
rm -f $A/sites-enabled/*; cat >$A/sites-available/hall.conf <<'C'
<VirtualHost *:80>
  DocumentRoot /srv/qa-web
  ServerSignature On
  TraceEnable On
  <Directory /srv/qa-web>
    options indexes FollowSymLinks
    Require all granted
  </Directory>
  <Directory /srv/qa-web/all>
    Options All
  </Directory>
</VirtualHost>
C
ln -s ../sites-available/hall.conf $A/sites-enabled/hall.conf
(( RA )) && { apache2ctl start >/dev/null 2>&1; sleep 1; eq "before: listed, TRACE answered" "200 200 200" "$(code http://127.0.0.1/files/) $(code http://127.0.0.1/all/) $(code -X TRACE http://127.0.0.1/)"; }
run q1 apache2; S=$A/sites-available/hall.conf
eq "directives in the linked site" "Off Off" "$(awk '$1 == "ServerSignature" {a=$2} $1 == "TraceEnable" {b=$2} END {print a, b}' $S)"
eq "no Indexes, no All" "0 1 1" "$(grep -ciE 'indexes|options all' $S) $(grep -cx '    options FollowSymLinks' $S) $(grep -c 'Options FollowSymLinks SymLinksIfOwnerMatch Includes ExecCGI' $S)"
(( RA )) && eq "after: no listing, no TRACE, the site is up" "403 403 405 200" "$(code http://127.0.0.1/files/) $(code http://127.0.0.1/all/) $(code -X TRACE http://127.0.0.1/) $(code http://127.0.0.1/)"
s=$(cat $S $A/conf-available/security.conf); run q2 apache2
eq "second run changes nothing" "$s 0" "$(cat $S $A/conf-available/security.conf) $(grep -c 'CHANGED\] apache2' "$W/out")"
if (( RA )); then
  sed -i 's/options FollowSymLinks/Options Indexes/' $S; rm /srv/qa-web/index.html; apache2ctl graceful; sleep 1; run q3 apache2
  eq "a front page that was a listing is named at the end of the run" 1 "$(grep -c 'port 80 was a folder listing' "$W/st/cp-warn-q3.txt")"
  apache2ctl stop >/dev/null 2>&1; sleep 1
fi

# ---- nginx
N=/etc/nginx; mkdir -p $N/{conf.d,snippets,sites-available,sites-enabled} /srv/qa-ngx/{files,docs}; echo x >/srv/qa-ngx/files/a.txt; echo y >/srv/qa-ngx/docs/b.txt; echo home >/srv/qa-ngx/index.html
rm -f $N/sites-enabled/* $N/conf.d/*; chmod 755 /
main() { printf 'worker_processes 1;\nevents { worker_connections 64; }\nhttp\n{\n\tinclude /etc/nginx/conf.d/*.conf;\n\tinclude /etc/nginx/sites-enabled/*;\n%s}\n' "$1" >$N/nginx.conf; }
site() { echo 'autoindex on;' >$N/snippets/listing.conf; cat >$N/sites-available/hall <<'C'
server { listen 8088 default_server; root /srv/qa-ngx; server_tokens on;
  # autoindex on; was tried here
  location /files/ { autoindex on; }
  location /docs/ { include /etc/nginx/snippets/listing.conf; } }
C
}
site; ln -s ../sites-available/hall $N/sites-enabled/hall; main ''; (( RN )) && { nginx; sleep 1; }
run q4 nginx
eq "autoindex inside a line and in a snippet" "1 autoindex off;" "$(grep -c '{ autoindex off; }' $N/sites-available/hall) $(cat $N/snippets/listing.conf)"
eq "server_tokens in the site" 1 "$(grep -c 'server_tokens off;' $N/sites-available/hall)"
eq "server_tokens for the http part, its brace on a line of its own" "{ server_tokens off;" "$(sed -n '4,5p' $N/nginx.conf | tr -d '\t' | paste -sd' ')"
eq "comments left" 1 "$(grep -c '# autoindex on; was tried here' $N/sites-available/hall)"
(( RN )) && eq "nginx: no listing, no version, the site is up" "403 403 200 0" "$(code http://127.0.0.1:8088/files/) $(code http://127.0.0.1:8088/docs/) $(code http://127.0.0.1:8088/) $(curl -sI http://127.0.0.1:8088/ | grep -ci 'nginx/')"
s=$(cat $N/nginx.conf $N/sites-available/hall); run q5 nginx
eq "nginx: second run changes nothing" "$s 1" "$(cat $N/nginx.conf $N/sites-available/hall) $(grep -c 'OK\] nginx: server_tokens off' "$W/out")"
site; main $'\t# server_tokens off;\n'; echo 'server_tokens on;' >$N/conf.d/hall.conf; run q6 nginx
eq "set in conf.d: changed there, not doubled in nginx.conf" "server_tokens off; 0" "$(cat $N/conf.d/hall.conf) $(grep -c '^[^#]*server_tokens' $N/nginx.conf)"
eq "and the site edits stay" 1 "$(grep -c '{ autoindex off; }' $N/sites-available/hall)"
site; main ''; echo 'qa_refuse x;' >$N/conf.d/hall.conf; s=$(cat $N/nginx.conf $N/sites-available/hall); run q7 nginx
eq "settings nginx refuses already are not edited" "$s 1" "$(cat $N/nginx.conf $N/sites-available/hall) $(grep -c 'nginx refuses its settings as they are' "$W/st/cp-warn-q7.txt" 2>/dev/null)"
rm $N/conf.d/hall.conf; echo 'server { listen 8088; root /srv/qa-ngx; }' >$N/sites-available/hall; : >$N/snippets/listing.conf; echo 'server_tokens off;' >$N/snippets/http.conf; main $'\tinclude snippets/http.conf;\n'; s=$(cat $N/nginx.conf); run q8 nginx
eq "server_tokens off in a snippet of the http part is right" "$s 1 0" "$(cat $N/nginx.conf) $(grep -c 'OK\] nginx: server_tokens off' "$W/out") $(grep -c 'FAILED: nginx' "$W/out")"
echo 'server_tokens on;' >$N/snippets/http.conf; (( RN )) || sed -i 's|/etc/nginx/snippets/listing.conf)|/etc/nginx/snippets/http.conf)|' "$W/stub/nginx"; run q9 nginx
eq "and changed there when it is on" "server_tokens off; 0" "$(cat $N/snippets/http.conf) $(grep -c 'FAILED: nginx' "$W/out")"
eq "mode of /" 755 "$(stat -c %a /)"
(( RN )) && { nginx -s stop 2>/dev/null; pkill -x nginx; }
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-web: $pass passed, $fail failed"; (( fail == 0 ))
