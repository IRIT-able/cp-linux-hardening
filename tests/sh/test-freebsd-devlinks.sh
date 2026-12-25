#!/usr/bin/env bash
# freebsd/80-permissions.sh on a stand-in FreeBSD (freebsd/tests/standin.bash): on FreeBSD /dev/bpf0 is a symbolic link to
# /dev/bpf. The device check looks at the device, not at the link's own mode, so a second run reports nothing for it.
if (( EUID != 0 )); then echo "freebsd-devlinks: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-devlinks: only in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin
bsd_accounts "alice:$(bsd_hash plain-17):1001:1001::0:0:Alice:/home/alice:/bin/sh"
bsd_config 'AUTHORIZED_ADMINS=(alice)' 'CURRENT_USER="alice"'
rm -f /dev/bpf /dev/bpf0; : >/dev/bpf; chmod 600 /dev/bpf; ln -s bpf /dev/bpf0

bsd_run 80-permissions apply
eq "no change for the bpf0 link" 0 "$(grep -c 'chmod 600 /dev/bpf0' "$W/out")"
eq "the device stays 600" 600 "$(stat -c %a /dev/bpf)"
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"

chmod 644 /dev/bpf; bsd_run 80-permissions apply
eq "an open device is still fixed" 600 "$(stat -c %a /dev/bpf)"
eq "it is fixed once, by its own name" 1 "$(grep -c 'chmod 600 /dev/bpf ' "$W/out")"

rm -f /dev/bpf /dev/bpf0; rm -rf "$W"
echo "freebsd-devlinks: $pass passed, $fail failed"; (( fail == 0 ))
