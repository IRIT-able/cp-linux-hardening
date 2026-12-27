#!/usr/bin/env bash
# 60-software.sh: a package on the remove list that a required service needs, directly or through another package, is not
# offered for removal: purging it would take the service with it. It is reported with what it would take; one that nothing
# required needs is still offered. Runs as root in a container; the packages are built here.
if (( EUID != 0 )); then echo "software-revdep: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v dpkg-deb >/dev/null || { echo "software-revdep: no dpkg - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
mk() { # NAME DEPENDS [UNIT]
  local d="$T/$1"; mkdir -p "$d/DEBIAN" "$d/usr/share/$1"; echo x >"$d/usr/share/$1/x"; chmod 755 "$d" "$d/DEBIAN"
  printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: qa <qa@example.test>\nDescription: qa\n%s' "$1" "${2:+Depends: $2
}" >"$d/DEBIAN/control"
  [[ -n ${3:-} ]] && { mkdir -p "$d/lib/systemd/system"; printf '[Service]\nExecStart=/usr/share/%s/x\n' "$1" >"$d/lib/systemd/system/$3"; }
  dpkg-deb -b "$d" "$T/$1.deb" >/dev/null && dpkg -i "$T/$1.deb" >/dev/null 2>&1
}
mk shop-hashlib ""; mk shop-codec shop-hashlib; mk shop-stream shop-codec shop-stream.service; mk shop-spare ""
have() { local p r=""; for p; do r+="$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -c ' ok installed') "; done; echo "${r% }"; }
eq "the packages are there" "1 1 1 1" "$(have shop-hashlib shop-codec shop-stream shop-spare)"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(shop-stream)\nREMOVE_PACKAGES=(shop-hashlib shop-spare)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
(cd "$W" && bash ./60-software.sh --audit >"$W/audit" 2>&1 </dev/null)
eq "audit: the library the service needs is not offered" 0 "$(grep -c 'purge shop-hashlib' "$W/audit")"
eq "audit: it is reported with what it would take" 1 "$(grep -c 'shop-hashlib (listed in REMOVE_PACKAGES) stays: purging it would also remove .*shop-stream' "$W/audit")"
eq "audit: the other one is still offered" 1 "$(grep -c 'purge shop-spare (listed in REMOVE_PACKAGES' "$W/audit")"
(cd "$W" && bash ./60-software.sh --apply >"$W/apply" 2>&1 </dev/null)
eq "apply: the service and what it needs stay, the other one goes" "1 1 1 0" "$(have shop-hashlib shop-codec shop-stream shop-spare)"
eq "apply: no error" 0 "$(grep -cE 'ERROR|refusing' "$W/apply")"
dpkg -P shop-stream shop-codec shop-hashlib shop-spare >/dev/null 2>&1; rm -rf "$T" "$W"
echo "software-revdep: $pass passed, $fail failed"; (( fail == 0 ))
