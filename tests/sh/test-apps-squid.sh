#!/usr/bin/env bash
# 110-apps-desktop.sh, squid: a packaged helper stays, the network keeps the proxy when "allow all" is in another file, every way
# to let all clients through is found, and a refused edit does not undo the other. The real squid checks the files when it is
# installed. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-squid: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st" /etc/squid/conf.d /etc/squid/site; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"
# squid -k parse refuses an acl that needs a login when no auth_param line is left
command -v squid >/dev/null || printf '#!/bin/sh\ncat /etc/squid/squid.conf /etc/squid/conf.d/* 2>/dev/null | awk '"'"'$1 == "auth_param" {a = 1} $3 == "proxy_auth" {p = 1} END {exit (p && !a)}'"'"'\n' >"$W/stub/squid"
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(squid)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
S=/etc/squid/squid.conf; O=/etc/squid/conf.d/office.conf
main() { rm -f /etc/squid/conf.d/* /etc/squid/site/*; echo '# none' | tee /etc/squid/conf.d/00.conf >/etc/squid/site/00.conf; printf '%sacl SSL_ports port 443\nacl Safe_ports port 80\ninclude /etc/squid/conf.d/*.conf\ninclude /etc/squid/site/*.conf\nhttp_access allow localhost\nhttp_access deny all\nhttp_port 3128\n' "$1" >$S; }
N=$'acl localnet src 10.0.0.0/8\n'
main "$N"; H=/usr/bin/env; echo "url_rewrite_program $H" >/etc/squid/conf.d/filter.conf; echo 'http_access allow all' >$O; run q1
eq "a packaged helper stays" "url_rewrite_program $H" "$(cat /etc/squid/conf.d/filter.conf)"
eq "no unknown command in the run" 0 "$(grep -c 'command not found' "$W/out")"
eq "the acl of the main file is used" "http_access allow localnet 1" "$(grep -v '^#' $O | sed 's/ *#.*//') $(grep -c '^# disabled' $O)"
s=$(cat $S /etc/squid/conf.d/*); run q2; eq "second run changes nothing" "$s 0" "$(cat $S /etc/squid/conf.d/*) $(grep -c 'CHANGED\] .*squid' "$W/out")"
main ""; echo 'http_access allow all' >$O; run q3
eq "no localnet acl: the end of the run says so" "0 1" "$(grep -vc '^#' $O) $(grep -c 'no acl localnet' "$W/st/cp-warn-q3.txt")"
printf '#!/bin/sh\ncat\n' >/usr/local/bin/qa-rw; chmod 755 /usr/local/bin/qa-rw
for v in $'acl everyone src 0.0.0.0/0\nhttp_access allow everyone' 'http_access allow Safe_ports' 'http_access allow all all'; do
  main "$N"; echo "$v" >/etc/squid/site/a.conf; run q4; eq "open: ${v##*$'\n'}" 0 "$(grep -v localnet /etc/squid/site/a.conf | grep -c '^http_access allow')"; done
main "$N"; printf 'acl staff src 10.1.0.0/16\nhttp_access allow staff Safe_ports\n' >$O; s=$(cat $O); run q5; eq "a line that names the clients stays" "$s" "$(cat $O)"
main "$N"; echo 'url_rewrite_program /bin/sh /usr/local/bin/qa-rw' >$O; run q6; eq "a script behind a shell" 1 "$(grep -c '^# disabled' $O)"
main "$N"; printf 'auth_param basic program /usr/local/bin/qa-rw\nacl staff proxy_auth REQUIRED\nhttp_access allow staff\nhttp_access allow all\n' >$O; run q7
eq "squid refuses one edit: the other one stays" "1 1" "$(grep -c '^auth_param' $O) $(grep -c '^# disabled by cp scripts: http_access allow all' $O)"
rm -f /usr/local/bin/qa-rw; rm -rf /etc/squid
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-squid: $pass passed, $fail failed"; (( fail == 0 ))
