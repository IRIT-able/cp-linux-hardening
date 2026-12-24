#!/usr/bin/env bash
# Offline: show_text (lib/common.sh) prints a short text file or the start of a compressed log for the audit report,
# and skips binary content, private keys, password databases and big files.  Run: bash tests/sh/test-show-text.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=/dev/null
source "$REPO/lib/common.sh"
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
printf 'network={\n  ssid=4d696c6c4c6f636b\n  psk="x"\n}\n' >"$T/wpa.conf"
eq "text file: header and lines" "      == $T/wpa.conf|      |   ssid=4d696c6c4c6f636b" "$(show_text "$T/wpa.conf" | sed -n '1p;3p' | paste -sd'|')"
seq 1 100 >"$T/long.txt"
eq "first N lines and a count of the rest" "      | 5|      | ... (95 more lines)" "$(show_text "$T/long.txt" 5 | tail -2 | paste -sd'|')"
printf 't=2026-02-11T03:12:09Z lvl=info msg="Request" method=POST path=/api/ds/query remote_addr=203.0.113.7 uname=\n' | gzip >"$T/grafana.log.1.gz"
eq "compressed log decompressed" 1 "$(show_text "$T/grafana.log.1.gz" | grep -c 'remote_addr=203.0.113.7')"
if command -v bzip2 >/dev/null; then
  printf 'line\n' | bzip2 >"$T/messages.0.bz2"
  eq "bzip2 log decompressed" "      | line" "$(show_text "$T/messages.0.bz2" | tail -1)"
fi
head -c 2000 /dev/urandom >"$T/blob.bin"; printf '\0' >>"$T/blob.bin"
eq "binary skipped" "1 0" "$(show_text "$T/blob.bin" >/dev/null; echo $? "$(show_text "$T/blob.bin" | wc -l | tr -d ' ')")"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n' >"$T/notes.txt"
eq "private key skipped" 0 "$(show_text "$T/notes.txt" | wc -l | tr -d ' ')"
head -c 70000 /dev/zero | tr '\0' 'a' >"$T/big.txt"
eq "over 64 KB skipped" 0 "$(show_text "$T/big.txt" | wc -l | tr -d ' ')"
printf '%0300d\n' 0 >"$T/wide.txt"
eq "lines cut at 220 characters (8 for the margin, 1 newline)" 229 "$(show_text "$T/wide.txt" | tail -1 | wc -c | tr -d ' ')"
eq "missing file prints nothing" "" "$(show_text "$T/none" 2>&1)"
eq "the toolkit's own files are left out" 0 "$(show_skip "$CP_ROOT/windows/README.md"; echo $?)"
eq "the round's own reports are left out" 0 "$(show_skip /home/student/Desktop/Forensics-Report-20261223-134036.txt; echo $?)"
eq "desktop runtime files are left out" 0 "$(show_skip /home/student/.config/ibus/bus/abc-unix-0; echo $?)"
eq "a service's settings file is shown" 1 "$(show_skip /etc/mumble-server.ini; echo $?)"
eq "a user's dot-file is shown" 1 "$(show_skip /home/oswin/.config/results/settings.json; echo $?)"
rm -rf "$T"
echo "show-text: $pass passed, $fail failed"; (( fail == 0 ))
