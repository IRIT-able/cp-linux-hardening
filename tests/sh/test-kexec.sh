#!/usr/bin/env bash
# 90-sysctl.sh: kernel.kexec_load_disabled is left alone when kexec-tools (or kdump-tools) is installed and the
# README names it as a service; otherwise it is set. Audit mode only. Runs as root in a container.
if (( EUID != 0 )); then echo "kexec: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
dpkg -s kexec-tools >/dev/null 2>&1 || { echo "kexec: kexec-tools not installed - skipped"; exit 0; }
[[ -n $(sysctl -n kernel.kexec_load_disabled 2>/dev/null) ]] || { echo "kexec: no kernel.kexec_load_disabled here - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
run() { local W; W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
        printf 'SYSCTL_EXTRA="yes"\nREQUIRED_SERVICES=(%s)\n' "$1" >>"$W/config.conf"
        (cd "$W" && CP_STATE_DIR="$W" bash ./90-sysctl.sh --audit 2>&1); rm -rf "$W"; }
out=$(run kexec)
eq "named service: left alone" 1 "$(grep -c 'kexec_load_disabled left alone: kexec-tools' <<<"$out")"
eq "named service: not set" 0 "$(grep -c 'kernel.kexec_load_disabled = 1 in' <<<"$out")"
out=$(run cups)
eq "not named: left-alone line absent" 0 "$(grep -c 'kexec_load_disabled left alone' <<<"$out")"
eq "not named: checked" 1 "$(grep -cE 'kernel.kexec_load_disabled( = 1|.*does not exist)' <<<"$out" | awk '{print ($1 > 0)}')"
echo "kexec: $pass passed, $fail failed"; (( fail == 0 ))
