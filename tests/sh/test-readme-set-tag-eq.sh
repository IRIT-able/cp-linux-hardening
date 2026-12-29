#!/usr/bin/env bash
# README_SETTINGS in a <Name x> ... </Name> file whose lines are "key = value" or key=value (as some web servers write
# them): the key is found in its block and changed there, no second line is added. Before, key=value was one word and
# "key = value" kept the "=" in its value, so a new line went in next to the old one and the program refused the file.
# An Apache-style file ("Key value") is read as before. Offline. Run: bash tests/sh/test-readme-set-tag-eq.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/lib/apps-edit.sh"; . "$REPO/lib/readme-set.sh" 2>/dev/null
cat >"$T/site.conf" <<'E'
# the site
<server www.example.lan>
    port = 8090
    listen = 0.0.0.0
docroot=/srv/site
dir_listings=true
    <auth>
        dir = /staff
        order = deny,allow
allow=10.9.0.0/24, 0.0.0.0/0
    </auth>
</server>
E
x() { _app_x tag "$@" 2>/dev/null; }
eq "key=value is read" "true" "$(x get "$T/site.conf" '<server www.example.lan>/dir_listings')"
eq "key = value is read without the =" "8090" "$(x get "$T/site.conf" '<server www.example.lan>/port')"
eq "a key in an inner block" "10.9.0.0/24, 0.0.0.0/0" "$(x get "$T/site.conf" '<server www.example.lan>/<auth>/allow')"
x set "$T/site.conf" '<server www.example.lan>/dir_listings' false >"$T/new"
eq "the line is changed in place, none added" "1 1" "$(grep -c 'dir_listings' "$T/new") $(grep -cE '^[[:space:]]*dir_listings[[:space:]]*=[[:space:]]*false' "$T/new")"
x set "$T/site.conf" '<server www.example.lan>/<auth>/allow' 10.9.0.0/24 >"$T/new2"
eq "the inner block's line is changed" "1" "$(grep -cE '^[[:space:]]*allow[[:space:]]*=[[:space:]]*10\.9\.0\.0/24$' "$T/new2")"
x set "$T/site.conf" '<server www.example.lan>/access_log' true >"$T/new3"
eq "a new key is written key = value inside the block" "1" "$(awk '/<server/{s=1} /<\/server>/{s=0} s && /^[[:space:]]*access_log = true$/' "$T/new3" | wc -l)"
cat >"$T/httpd.conf" <<'E'
<Directory /var/www/>
    Options Indexes FollowSymLinks
    AllowOverride None
</Directory>
E
eq "Apache style stays: Key value" "Indexes FollowSymLinks" "$(x get "$T/httpd.conf" '<Directory /var/www/>/Options')"
x set "$T/httpd.conf" '<Directory /var/www/>/Options' -Indexes >"$T/new4"
eq "and is written Key value" "1" "$(grep -cE '^[[:space:]]*Options -Indexes$' "$T/new4")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
