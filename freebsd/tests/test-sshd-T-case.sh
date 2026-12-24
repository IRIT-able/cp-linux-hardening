#!/usr/bin/env bash
# FreeBSD's sshd -T prints its keys as written in sshd_config(5) ("Port 22", "LogLevel QUIET"), not in lower case as
# Linux does. effective() in freebsd/30-ssh.sh must still find a value, and no FreeBSD script may compare the first
# field of sshd -T output with a lower-case key without tolower(). A fake sshd prints FreeBSD-style output.
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); R=$HERE/..
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
printf '#!/bin/sh\nprintf "Port 22\\nLogLevel QUIET\\nPermitRootLogin no\\nAuthorizedKeysFile .ssh/authorized_keys\\n"\n' >"$T/sshd"; chmod +x "$T/sshd"
fn=$(grep -m1 '^effective()' "$R/30-ssh.sh")
run() { bash -c "SSHD='$T/sshd'; CFG=/dev/null; $fn; effective $1"; }
eq "effective loglevel" QUIET "$(run loglevel)"
eq "effective PermitRootLogin" no "$(run PermitRootLogin)"
eq "effective port" 22 "$(run port)"
eq "no case-sensitive sshd -T reader left" "" "$(grep -nE "sshd[\" ]*-T[^|]*\| *awk '[^']*\\\$1 *== *\"" "$R"/*.sh | grep -v tolower)"
rm -rf "$T"
echo "sshd-T-case: $pass passed, $fail failed"; (( fail == 0 ))
