#!/usr/bin/env bash
# 110-apps-desktop.sh with the real php-fpm: an include= line of php-fpm.conf that reads pools from no package in a hidden
# folder is commented out and php-fpm -t still passes; one that reads pools from /srv is only named; the package's own
# pool.d include stays; one in a protected path stays and is named; PHP_HARDEN="no" leaves them all. Needs php-fpm (tests/run-tests.sh).
if (( EUID != 0 )); then echo "php-fpm-includes: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
F=$(ls /etc/php/*/fpm/php-fpm.conf 2>/dev/null | head -1); B=$(ls /usr/sbin/php-fpm[0-9]* 2>/dev/null | head -1)
if [[ -z $F || -z $B ]]; then echo "php-fpm-includes: SKIP (needs php-fpm)"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; mkdir -p "$W/fake"; U=${B##*/}
conf() { grep -v '^REQUIRED_SERVICES=\|^FORENSICS_DONE=\|^PHP_HARDEN=' "$REPO/config.conf.example" >"$W/config.conf"; printf 'REQUIRED_SERVICES=(%s)\nFORENSICS_DONE="yes"\n%s\n' "$U" "${1:-}" >>"$W/config.conf"; }
printf '#!/bin/bash\nexit 0\n' >"$W/fake/systemctl"; chmod 755 "$W/fake/systemctl"   # no systemd here: php-fpm -t is the check
run() { (cd "$W" && PATH="$W/fake:$PATH" CP_ASSUME_YES=1 timeout 600 bash ./110-apps-desktop.sh "$1" >"$W/$2" 2>&1 </dev/null); }
cp -a "$F" "$W/fpm.orig"; mkdir -p /run/php /var/lib/shop/.fpm-extra /srv/site/fpm /opt/ccsclient/.fpm
pool() { printf '[%s]\nuser = www-data\ngroup = www-data\nlisten = /run/php/%s.sock\npm = static\npm.max_children = 1\n' "$1" "$1"; }
pool hid >/var/lib/shop/.fpm-extra/hid.conf; pool plain >/srv/site/fpm/plain.conf; pool prot >/opt/ccsclient/.fpm/prot.conf
printf 'include=/var/lib/shop/.fpm-extra/*.conf\ninclude=/srv/site/fpm/*.conf\ninclude=/opt/ccsclient/.fpm/*.conf\n' >>"$F"
eq "the planted file passes php-fpm -t" 0 "$("$B" -t >/dev/null 2>&1; echo $?)"
conf 'PHP_HARDEN="no"'; run --apply n0
eq "PHP_HARDEN=no: named, nothing changes" "1 0" "$(grep -c 'php-fpm: those include lines stay (PHP_HARDEN=no)' "$W/n0") $(grep -c '^; disabled by cp scripts: include' "$F")"
conf; run --audit a1
eq "audit names it and changes nothing" "1 0" "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'php-fpm: comment out 1 include line') $(grep -c '^; disabled by cp scripts: include' "$F")"
run --apply o1
eq "the hidden folder's include is off" 1 "$(grep -c '^; disabled by cp scripts: include=/var/lib/shop/.fpm-extra/\*.conf' "$F")"
eq "the /srv include stays and is named" "1 1" "$(grep -c '^include=/srv/site/fpm/\*.conf' "$F") $(grep -c 'REPORT.*reads pools from /srv/site/fpm/\*.conf (from no package; left' "$W/o1")"
eq "a protected path stays and is named once, as a report of its own" "1 1 0" "$(grep -c '^include=/opt/ccsclient/.fpm/\*.conf' "$F") $(grep -c 'REPORT.*php-fpm: .* reads pools from /opt/ccsclient/.fpm/\*.conf (a protected path: left)' "$W/o1") $(grep -c 'line .*REPORT' "$W/o1")"
eq "the package's pool.d include stays" 1 "$(grep -cE '^include=/etc/php/[0-9.]+/fpm/pool.d/\*.conf' "$F")"
eq "php-fpm -t still passes" 0 "$("$B" -t >/dev/null 2>&1; echo $?)"
s=$(md5sum "$F"); run --apply o2; eq "a second run changes nothing" "$s" "$(md5sum "$F")"
cp -a "$W/fpm.orig" "$F"; rm -rf /var/lib/shop /srv/site /opt/ccsclient "$W"
echo "php-fpm-includes: $pass passed, $fail failed"; (( fail == 0 ))
