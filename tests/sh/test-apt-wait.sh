#!/usr/bin/env bash
# Every way the scripts call apt-get waits for the dpkg lock: the function in lib/common.sh and "env ... apt-get", which
# starts the program itself. A lock held for some seconds must not make an install fail. Runs as root in a container.
if (( EUID != 0 )) || ! command -v apt-get >/dev/null; then echo "apt-wait: needs root and apt-get - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
export CP_STATE_DIR="$T/st" CP_TS=qa; mkdir -p "$CP_STATE_DIR"; . "$REPO/lib/common.sh"; set +eu; MODE=apply; : >"$CP_LOG"
eq "the program is told to wait" 'DPkg::Lock::Timeout "300";' "$(env apt-config dump DPkg::Lock::Timeout)"
eq "the image's own settings still count" "$(env -u APT_CONFIG apt-config dump APT::Architecture Dir::Etc)" "$(apt-config dump APT::Architecture Dir::Etc)"
APT_CONFIG=/x bash -c '. "$1/lib/common.sh"; [[ $APT_CONFIG == /x ]]' _ "$REPO"; eq "one that is set already stays" 0 $?
# a package without files or dependencies, installed from disk (no network)
mkdir -p "$T/p/DEBIAN"; printf 'Package: qa-empty\nVersion: 1\nArchitecture: all\nMaintainer: qa <qa@example.com>\nDescription: empty\n' >"$T/p/DEBIAN/control"
if command -v perl >/dev/null && dpkg-deb -b "$T/p" "$T/qa.deb" >/dev/null 2>&1; then
  hold() { perl -MFcntl -e 'open F, ">", "/var/lib/dpkg/lock-frontend"; $l = pack("s s x4 q q i x4", F_WRLCK, 0, 0, 0, 0); fcntl(F, F_SETLK, $l) or die "no lock"; $| = 1; print "held\n"; sleep 6' >"$T/held" & until [[ -s $T/held ]] || ! kill -0 $! 2>/dev/null; do sleep 0.2; done; }
  for how in "env DEBIAN_FRONTEND=noninteractive apt-get" apt-get; do
    hold; eq "a lock is held" held "$(cat "$T/held")"; a=$SECONDS
    # shellcheck disable=SC2086
    fix "install" $how install -y "$T/qa.deb" >/dev/null; eq "installed after the wait: $how" "0 1" "$? $(( SECONDS - a >= 3 ))"
    wait; rm -f "$T/held"; dpkg -P qa-empty >/dev/null 2>&1
  done
else echo "SKIP the held lock: no perl or dpkg-deb"; fi
echo "apt-wait: $pass passed, $fail failed"; (( fail == 0 ))
