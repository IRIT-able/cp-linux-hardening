#!/usr/bin/env bash
# 50-services.sh: apt-cacher-ng settings through acng_stream and acng_backends_stream (no tunnels, only its own
# documentation published, Debian mirrors only, security.conf 600), and the old files put back when the service
# does not come back. Runs as root in a container with apt-cacher-ng installed (systemctl is a stub).
if (( EUID != 0 )); then echo "acng: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/apt-cacher-ng/acng.conf ]] || { echo "acng: apt-cacher-ng not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
A=/etc/apt-cacher-ng/acng.conf; K=/etc/apt-cacher-ng/backends_debian; S=/etc/apt-cacher-ng/security.conf
B=/root/qa-acng; mkdir -p $B; cp -a /etc/apt-cacher-ng/. $B/
printf '%s\n' 'PassThroughPattern: .*' 'LocalDirs: acng-doc /usr/share/doc/apt-cacher-ng ; share /srv/qa-share' \
  'Remap-debrep: file:deb_mirror*.gz /debian ; http://pkgs.qa-mirror.example/debian/ file:backends_debian # Debian Archives' >>$A
printf '%s\n' 'http://deb.debian.org/debian/' 'http://pkgs.qa-mirror.example/debian/' >$K
chmod 644 $S; chmod 666 $A
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(apt-cacher-ng)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
eq "no PassThroughPattern" 0 "$(act $A | grep -ci '^PassThroughPattern')"
eq "LocalDirs only its documentation" "LocalDirs: acng-doc /usr/share/doc/apt-cacher-ng" "$(act $A | grep -i '^LocalDirs' | tail -1)"
eq "Remap-debrep without the other mirror" 0 "$(act $A | grep -i '^Remap-debrep' | grep -c 'qa-mirror')"
eq "Remap-debrep keeps the backends file" 1 "$(act $A | grep -i '^Remap-debrep' | tail -1 | grep -c 'file:backends_debian')"
eq "Port kept" "$(act $B/acng.conf | grep -ci '^Port:')" "$(act $A | grep -ci '^Port:')"
eq "backends: Debian mirror kept" 1 "$(act $K | grep -cx 'http://deb.debian.org/debian/')"
eq "backends: other mirror out" 0 "$(act $K | grep -c 'qa-mirror')"
eq "security.conf mode 600" 600 "$(stat -c %a $S)"
eq "apt-cacher-ng starts with the result" 124 "$(timeout 3 /usr/sbin/apt-cacher-ng -c /etc/apt-cacher-ng ForeGround=1 Port=31420 >/dev/null 2>&1; echo $?)"
eq "acng.conf not writable by others" 0 "$(( 8#$(stat -c %a $A) & 8#002 ))"
# The service does not come back: the old files are put back.
cp -a $B/. /etc/apt-cacher-ng/; printf 'PassThroughPattern: .*\n' >>$A; cp -a $A $W/before
CP_TS=qa2; (cd "$W" && QA_DOWN=1 yes | QA_DOWN=1 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when the service does not start" 1 "$(cmp -s $A $W/before && echo 1)"
cp -a $B/. /etc/apt-cacher-ng/
echo "acng: $pass passed, $fail failed"; (( fail == 0 ))
