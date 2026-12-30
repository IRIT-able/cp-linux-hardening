#!/usr/bin/env bash
# 50-services.sh and 60-software.sh: rinetd (a port forwarder) that runs and is not in REQUIRED_SERVICES is named,
# stopped and disabled like the other relays, and its package is purged; REQUIRED_SERVICES=(rinetd) keeps it running
# and installed, and an unlisted package of the business stays. Runs as root in a container; the packages are built
# here (nothing is downloaded), systemctl is a stand-in.
if (( EUID != 0 )); then echo "rinetd: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v dpkg-deb >/dev/null || { echo "rinetd: no dpkg - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d)
trap 'dpkg -P rinetd office-tools >/dev/null 2>&1; rm -rf "$W"' EXIT
pkg() { # NAME [UNIT]
  local d="$W/p/$1"; mkdir -p "$d/DEBIAN" "$d/usr/share/doc/$1"; echo x >"$d/usr/share/doc/$1/x"; chmod 755 "$d" "$d/DEBIAN"
  printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: office <office@example.test>\nDescription: office test\n' "$1" >"$d/DEBIAN/control"
  [[ -n ${2:-} ]] && { mkdir -p "$d/lib/systemd/system"; printf '[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' >"$d/lib/systemd/system/$2"; }
  dpkg-deb -b "$d" "$W/$1.deb" >/dev/null && dpkg -i "$W/$1.deb" >/dev/null 2>&1
}
have() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -c ' ok installed'; }
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/state"
ln -s "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export QA_SYS="$W/sys" PATH="$W/stub:$PATH"
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$2 CP_ASSUME_YES=1 bash "./$1" "${3:---apply}" </dev/null >"$W/out" 2>&1); }
start() { pkg rinetd rinetd.service; pkg office-tools; systemctl enable rinetd >/dev/null; systemctl start rinetd; }
on() { echo "$([[ -e $QA_SYS/on/rinetd ]] && echo up || echo down)/$([[ -e $QA_SYS/enabled/rinetd ]] && echo enabled || echo off)"; }
start; conf
eq "rinetd is installed and runs" "1 up/enabled" "$(have rinetd) $(on)"
run 50-services.sh a1 --audit
eq "audit: rinetd is named as not required" 1 "$(grep -c 'REPORT.*rinetd is active/enabled and not required' "$W/out")"
eq "audit: it still runs" up/enabled "$(on)"
run 50-services.sh s1
eq "apply: rinetd stopped and disabled" "1 down/off" "$(grep -c 'CHANGED.*disable and stop rinetd' "$W/out") $(on)"
run 60-software.sh a2 --audit
eq "audit: its package is named" 1 "$(grep -c 'REPORT.*rinetd (TFTP server or port forwarder) is installed' "$W/out")"
run 60-software.sh s2
eq "apply: the package is purged" "0 1" "$(have rinetd) $(grep -c 'CHANGED.*purge rinetd (TFTP server or port forwarder)' "$W/out")"
eq "an unlisted package of the business stays" 1 "$(have office-tools)"
run 60-software.sh s3
eq "second run: nothing more" 0 "$(grep -c 'CHANGED.*rinetd' "$W/out")"
# The README needs the forwarder.
start; conf 'REQUIRED_SERVICES=(rinetd)'
run 50-services.sh k1
eq "REQUIRED_SERVICES=(rinetd): it keeps running" "up/enabled 0" "$(on) $(grep -c 'CHANGED.*rinetd' "$W/out")"
run 60-software.sh k2
eq "... and its package stays" "1 0" "$(have rinetd) $(grep -c 'CHANGED.*rinetd' "$W/out")"
echo "rinetd: $pass passed, $fail failed"; (( fail == 0 ))
