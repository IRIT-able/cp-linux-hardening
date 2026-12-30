#!/usr/bin/env bash
# 100-persistence.sh: a .socket unit from no package with Accept=yes on a network port, whose template service runs a
# program from no package (or a shell), is stopped and disabled and both units go to the backup folder, also when it is
# not running; the end of the run names them. A socket on a file path, one without Accept=yes, one whose service runs a
# packaged program, a required service's socket and a program of HOOK_KEEP stay. Runs as root in a container
# (stand-in systemctl).
if (( EUID != 0 )); then echo "socket-units: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); U=/etc/systemd/system
trap 'rm -rf "$W"; rm -f $U/office-* $U/sockets.target.wants/office-* /usr/local/sbin/office-relay' EXIT
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/state" $U/sockets.target.wants
ln -s "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export QA_SYS="$W/sys" PATH="$W/stub:$PATH"
printf '#!/bin/sh\nexec /bin/sh -i 2>&1\n' >/usr/local/sbin/office-relay; chmod 755 /usr/local/sbin/office-relay
sock() { # NAME LISTEN ACCEPT SERVICE-FILE EXEC
  printf '[Socket]\nListenStream=%s\nAccept=%s\n[Install]\nWantedBy=sockets.target\n' "$2" "$3" >$U/$1.socket
  printf '[Service]\nExecStart=%s\nStandardInput=socket\n' "$5" >$U/$4; ln -sf $U/$1.socket $U/sockets.target.wants/$1.socket
}
plant() {
  sock office-relay 0.0.0.0:4444 yes office-relay@.service /usr/local/sbin/office-relay
  sock office-shell '[::]:7777' true office-shell@.service '-/bin/bash -i'
  sock office-api /run/office/api.sock yes office-api@.service /usr/local/sbin/office-relay
  sock office-web 8080 no office-web.service /usr/local/sbin/office-relay
  sock office-echo 7007 yes office-echo@.service /bin/cat
}
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$1 CP_ASSUME_YES=1 bash ./100-persistence.sh "${2:---apply}" </dev/null >"$W/out" 2>&1); }
ex() { local r="" x; for x; do [[ -e $U/$x ]] && r+="there " || r+="gone "; done; echo "${r% }"; }
plant; conf; run a1 --audit
eq "audit names both" 2 "$(grep -cE 'REPORT.*office-(relay|shell).socket \(from no package\) hands every connection on' "$W/out")"
eq "audit removes nothing" "there there there there" "$(ex office-relay.socket office-relay@.service office-shell.socket office-shell@.service)"
: >"$QA_SYS/calls"; run p1
eq "a program from no package: both units gone" "gone gone gone" "$(ex office-relay.socket office-relay@.service sockets.target.wants/office-relay.socket)"
eq "a shell behind the socket: both units gone" "gone gone" "$(ex office-shell.socket office-shell@.service)"
eq "the socket was stopped and disabled, then systemd reloaded" "1 1" "$(grep -c '^disable --now office-relay.socket' "$QA_SYS/calls") $(grep -c '^daemon-reload' "$QA_SYS/calls" | awk '{ print ($1 > 0) }')"
eq "copies are kept" 4 "$(ls "$W"/state/cp-backup/*$U/office-{relay,shell}{.socket,@.service} 2>/dev/null | wc -l)"
eq "the end of the run names them" 2 "$(grep -cE 'office-(relay|shell).socket and office-(relay|shell)@.service are gone' "$W/state/cp-warn-p1.txt" 2>/dev/null)"
eq "a file socket, one without Accept=yes and a packaged program stay" "there there there there there there" "$(ex office-api.socket office-api@.service office-web.socket office-web.service office-echo.socket office-echo@.service)"
eq "... the packaged program is reported" 1 "$(grep -c 'REPORT.*office-echo.socket (from no package) hands connections on 7007 to office-echo@.service, which runs a packaged program' "$W/out")"
run p2
eq "second run: nothing to do" 0 "$(grep -c 'CHANGED.*\.socket' "$W/out")"
# The README needs the service, or names its program.
plant; conf 'REQUIRED_SERVICES=(office-relay)'; run k1
eq "REQUIRED_SERVICES: the socket and its service stay" "there there" "$(ex office-relay.socket office-relay@.service)"
eq "... the other one still goes" "gone" "$(ex office-shell.socket)"
plant; conf 'HOOK_KEEP=("/usr/local/sbin/office-relay")'; run k2
eq "HOOK_KEEP: the socket and its service stay" "there there 1" "$(ex office-relay.socket office-relay@.service) $(grep -c 'office-relay.socket hands connections on .* to /usr/local/sbin/office-relay, which the README keeps (HOOK_KEEP)' "$W/out")"
(( fail )) && grep -i 'socket' "$W/out" | head -20
echo "socket-units: $pass passed, $fail failed"; (( fail == 0 ))
