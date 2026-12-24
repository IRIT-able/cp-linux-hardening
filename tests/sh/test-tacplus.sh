#!/usr/bin/env bash
# lib/common.sh tacplus_conf_stream / tacplus_harden: "default authentication" off, an unknown before/after
# authorization program off, user blocks that were not set up off (TACPLUS_USERS, or cleartext users not on the
# README lists), conf mode 600, put back when the service does not come back. Runs as root in a container
# (is_pkg_file needs dpkg); with tacacs+ installed the result must parse (tac_plus -P).
if (( EUID != 0 )); then echo "tacplus: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
mkdir -p "$T/opt"; printf '#!/bin/sh\nexit 0\n' >"$T/opt/yes-all"; chmod +x "$T/opt/yes-all"
cat >"$T/tac_plus.conf" <<CONF
key = "sharedsecret"
accounting file = /var/log/tac_plus.acct
default authentication = file /etc/passwd

group = techs {
    default service = permit
}

user = maud {
    login = des abcDEF123
    member = techs
    before authorization "$T/opt/yes-all \$user"
}

user = osric {
    login = des ghiJKL456
    after authorization "/bin/true"
}
user = shade { login = cleartext "Plain!Text9" member = techs }
# user = old { login = cleartext "x" }
CONF
out=$(tacplus_conf_stream "$T/tac_plus.conf" "$T/opt/yes-all" "" "maud osric student")
eq "default authentication off" 1 "$(grep -c '^# disabled by cp scripts (lets every account' <<<"$out")"
eq "unknown before-authorization program off" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package):.*yes-all' <<<"$out")"
eq "packaged after-authorization program kept" 1 "$(grep -c '^    after authorization "/bin/true"' <<<"$out")"
eq "cleartext user not on the lists off" 1 "$(grep -c '^# disabled by cp scripts (tac_plus user not set up): user = shade' <<<"$out")"
eq "listed users kept" 2 "$(grep -cE '^user = (maud|osric) \{' <<<"$out")"
eq "commented example untouched" 1 "$(grep -c '^# user = old' <<<"$out")"
eq "group block untouched" 1 "$(grep -c '^group = techs {' <<<"$out")"
out=$(tacplus_conf_stream "$T/tac_plus.conf" "" "maud" "maud osric student")
eq "TACPLUS_USERS: unlisted multi-line block off, every line" 4 "$(grep -c '^# disabled by cp scripts (tac_plus user not set up):' <<<"$out" | awk '{print $1-1}')"
eq "TACPLUS_USERS: listed kept" 1 "$(grep -c '^user = maud {' <<<"$out")"
# the whole run: mode 600, put back when the service fails
chmod 644 "$T/tac_plus.conf"; cp "$T/tac_plus.conf" "$T/orig"
export CP_TS=qa CP_STATE_DIR="$T/state" CP_ASSUME_YES=1 FORENSICS_DONE=yes; mkdir -p "$CP_STATE_DIR"
fix() { shift; "$@"; }; forensics_gate() { return 0; }
AUTHORIZED_ADMINS=(student); AUTHORIZED_USERS=(maud osric); CURRENT_USER=student; TACPLUS_USERS=()
tacplus_harden "$T/tac_plus.conf" true >"$T/log" 2>&1
eq "mode 600 after the run" 600 "$(stat -c %a "$T/tac_plus.conf")"
eq "file changed" 1 "$(grep -c '^# disabled by cp scripts (tac_plus user not set up): user = shade' "$T/tac_plus.conf")"
cp "$T/orig" "$T/tac_plus.conf"; chmod 644 "$T/tac_plus.conf"
tacplus_harden "$T/tac_plus.conf" false >"$T/log2" 2>&1
eq "service did not come back: file put back" "" "$(diff "$T/orig" "$T/tac_plus.conf")"
if command -v tac_plus >/dev/null 2>&1; then
  tacplus_conf_stream "$T/orig" "$T/opt/yes-all" "" "maud osric student" >"$T/new.conf"
  tac_plus -P -C "$T/new.conf" >/dev/null 2>&1; eq "real tac_plus parses the result" 0 $?
fi
rm -rf "$T"
echo "tacplus: $pass passed, $fail failed"; (( fail == 0 ))
