#!/usr/bin/env bash
# gitea_ini_stream and gitea_template_stream (lib/common.sh), used by 50-services.sh and freebsd/110-apps-desktop.sh:
# installation locked, no sign-up, sign-in to view, no git hooks through the web, a minimum password length, no
# migrations from the local networks, no profiler, webhooks only to outside hosts, no outside scripts in templates.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^ini_set_stream() {/,/^}/p;/^gitea_ini_stream() {/,/^}/p;/^gitea_template_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' 'APP_NAME = QA forge' 'RUN_USER = git' '' '[server]' 'HTTP_ADDR = 0.0.0.0' 'HTTP_PORT = 3000' 'ENABLE_PPROF = true' '' \
  '[security]' 'INSTALL_LOCK = false' 'MIN_PASSWORD_LENGTH = 6' '' '[service]' 'DISABLE_REGISTRATION = false' \
  'REQUIRE_SIGNIN_VIEW = false' '' '[webhook]' 'ALLOWED_HOST_LIST = *' >"$T/app.ini"
get() { awk -F= -v s="$1" -v k="$2" '/^[ \t]*\[/ {c=$0; gsub(/[][ \t]/,"",c)} c==s {kk=$1; gsub(/[ \t]/,"",kk); if (kk==k) {v=$2; gsub(/^[ \t]+|[ \t]+$/,"",v); print v}}' "$3" | tail -1; }
PASS_MINLEN=12 gitea_ini_stream "$T/app.ini" >"$T/o"
eq "installation locked" true "$(get security INSTALL_LOCK "$T/o")"
eq "no git hooks through the web" true "$(get security DISABLE_GIT_HOOKS "$T/o")"
eq "minimum password length raised" 12 "$(get security MIN_PASSWORD_LENGTH "$T/o")"
eq "no sign-up" true "$(get service DISABLE_REGISTRATION "$T/o")"
eq "sign-in to view" true "$(get service REQUIRE_SIGNIN_VIEW "$T/o")"
eq "no migrations from the local networks" false "$(get migrations ALLOW_LOCALNETWORKS "$T/o")"
eq "no profiler" false "$(get server ENABLE_PPROF "$T/o")"
eq "webhooks only to outside hosts" external "$(get webhook ALLOWED_HOST_LIST "$T/o")"
eq "HTTP address and port kept" "0.0.0.0 3000" "$(get server HTTP_ADDR "$T/o") $(get server HTTP_PORT "$T/o")"
eq "GITEA_REGISTRATION=yes keeps sign-up" false "$(GITEA_REGISTRATION=yes gitea_ini_stream "$T/app.ini" >"$T/o2"; get service DISABLE_REGISTRATION "$T/o2")"
printf '%s\n' '[security]' 'MIN_PASSWORD_LENGTH = 16' '[webhook]' 'ALLOWED_HOST_LIST = external,10.4.0.9' >"$T/b.ini"
PASS_MINLEN=12 gitea_ini_stream "$T/b.ini" >"$T/o3"
eq "a longer minimum is kept" 16 "$(get security MIN_PASSWORD_LENGTH "$T/o3")"
eq "an outside-only list is kept" "external,10.4.0.9" "$(get webhook ALLOWED_HOST_LIST "$T/o3")"
gitea_ini_stream "$T/o" >"$T/o4"; eq "a hardened file is unchanged" 1 "$(cmp -s "$T/o" "$T/o4" && echo 1)"
printf '%s\n' '<meta name="qa">' '<script src="https://cdn.qa-outside.example/x.js"></script>' '<link rel="stylesheet" href="//fonts.qa.example/f.css">' \
  '<script src="{{AssetUrlPrefix}}/js/local.js"></script>' >"$T/header.tmpl"
eq "outside script and style lines removed, local ones kept" "<meta name=\"qa\">|<script src=\"{{AssetUrlPrefix}}/js/local.js\"></script>" "$(gitea_template_stream "$T/header.tmpl" | paste -sd'|')"
printf '<script async src="https://stats.example.org/s.js"></script>\n' >"$T/one.tmpl"
eq "a template with nothing else is not left empty" 1 "$(gitea_template_stream "$T/one.tmpl" | grep -c 'removed by cp scripts')"
printf '<p>hi</p>\n\n' >"$T/l.tmpl"; eq "a local template is unchanged" "" "$(gitea_template_stream "$T/l.tmpl" | cmp - "$T/l.tmpl" 2>&1)"
echo "gitea: $pass passed, $fail failed"; (( fail == 0 ))
