#!/usr/bin/env bash
# 60-software.sh: a TFTP server package (tftpd-hpa, atftpd) that is installed but not required is purged with the other
# unneeded servers, also when its service is already stopped; REQUIRED_SERVICES=(tftpd-hpa) or REQUIRED_PACKAGES keeps
# it, and a TFTP client stays. Runs as root in a container; the packages are built here (nothing is downloaded).
if (( EUID != 0 )); then echo "tftp-remove: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v dpkg-deb >/dev/null || { echo "tftp-remove: no dpkg - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d)
trap 'dpkg -P tftpd-hpa atftpd tftp-hpa >/dev/null 2>&1; rm -rf "$W"' EXIT
pkg() { # NAME [UNIT]
  local d="$W/p/$1"; mkdir -p "$d/DEBIAN" "$d/usr/share/doc/$1"; echo x >"$d/usr/share/doc/$1/x"; chmod 755 "$d" "$d/DEBIAN"
  printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: office <office@example.test>\nDescription: office test\n' "$1" >"$d/DEBIAN/control"
  [[ -n ${2:-} ]] && { mkdir -p "$d/lib/systemd/system"; printf '[Service]\nExecStart=/bin/true\n' >"$d/lib/systemd/system/$2"; }
  dpkg-deb -b "$d" "$W/$1.deb" >/dev/null && dpkg -i "$W/$1.deb" >/dev/null 2>&1
}
have() { local p r=""; for p; do r+="$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -c ' ok installed') "; done; echo "${r% }"; }
cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" "$W/state"
ln -s "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export QA_SYS="$W/sys" PATH="$W/stub:$PATH"
conf() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/r/config.conf"; }
run() { (cd "$W/r" && CP_STATE_DIR="$W/state" CP_TS=$1 CP_ASSUME_YES=1 bash ./60-software.sh "${2:---apply}" </dev/null >"$W/out" 2>&1); }
plant() { pkg tftpd-hpa tftpd-hpa.service; pkg atftpd atftpd.service; pkg tftp-hpa; }   # stopped and disabled: nothing is started
plant; conf
eq "the servers and the client are there" "1 1 1" "$(have tftpd-hpa atftpd tftp-hpa)"
run a1 --audit
eq "audit names both servers" 2 "$(grep -cE 'REPORT.*(tftpd-hpa|atftpd) \(TFTP server or port forwarder\) is installed' "$W/out")"
eq "audit removes nothing" "1 1 1" "$(have tftpd-hpa atftpd tftp-hpa)"
run p1
eq "apply: the stopped servers are purged" "0 0" "$(have tftpd-hpa atftpd)"
eq "the TFTP client stays" 1 "$(have tftp-hpa)"
eq "the run says so" 2 "$(grep -cE 'CHANGED.*purge (tftpd-hpa|atftpd) \(TFTP server or port forwarder\)' "$W/out")"
# The README needs the TFTP server (a required service, or its package named).
plant; conf 'REQUIRED_SERVICES=(tftpd-hpa)' 'REQUIRED_PACKAGES=(atftpd)'; run k1
eq "REQUIRED_SERVICES and REQUIRED_PACKAGES keep them" "1 1 0" "$(have tftpd-hpa atftpd) $(grep -cE 'CHANGED.*purge (tftpd-hpa|atftpd)' "$W/out")"
echo "tftp-remove: $pass passed, $fail failed"; (( fail == 0 ))
