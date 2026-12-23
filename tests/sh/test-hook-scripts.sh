#!/usr/bin/env bash
# Offline: the hook helpers of 100-persistence.sh (progs_in, unowned_prog, hook_case) on run-parts cron scripts,
# completion files and display-manager settings. The functions are cut out of the module and run with stubs.
# Run: bash tests/sh/test-hook-scripts.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^progs_in\(\)/ {on=1} on {print} on && /^hook_case\(\)/ {h=1} h && /^}/ {exit}' "$REPO/100-persistence.sh")"
LOG=$T/log
owned() { [[ $1 == "$T/pkg/"* ]]; }
report() { echo "REPORT $*" >>"$LOG"; }; would() { echo "WOULD $*" >>"$LOG"; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }
is_apply() { true; }; forensics_gate() { true; }; backup_file() { :; }
HOOK_FIX=yes
mkdir -p "$T/pkg" "$T/opt"; printf '#!/bin/sh\n' >"$T/pkg/tool"; printf '#!/bin/sh\n' >"$T/opt/beacon"
# a run-parts script that only starts an unknown program: the file goes
printf '#!/bin/sh\n%s >/dev/null 2>&1\n' "$T/opt/beacon" >"$T/hourly-index"
hook_case "run-parts cron script" "$T/hourly-index" '/'
eq "whole cron script removed" "no" "$([[ -e $T/hourly-index ]] && echo yes || echo no)"
# a completion file with real completion code and one launcher line: only that line is commented
printf '_quay() { COMPREPLY=(a b); }\ncomplete -F _quay quay\n( %s & ) 2>/dev/null\n%s --list\n' "$T/opt/beacon" "$T/pkg/tool" >"$T/quay-completion"
hook_case "bash completion file" "$T/quay-completion" '/'
eq "launcher line commented" "1" "$(grep -c "^# disabled by cp scripts: ( $T/opt/beacon" "$T/quay-completion")"
eq "packaged program line kept" "1" "$(grep -c "^$T/pkg/tool --list" "$T/quay-completion")"
eq "completion code kept" "1" "$(grep -c '^complete -F _quay quay' "$T/quay-completion")"
# a display-manager file: only the matching key is looked at
printf '[Seat:*]\ngreeter-hide-users=true\nsession-setup-script=%s\nuser-session=%s\n' "$T/opt/beacon" "$T/opt/beacon" >"$T/70-seat.conf"
hook_case "LightDM login script" "$T/70-seat.conf" '^[[:space:]]*(session-setup|session-cleanup|greeter-setup|display-setup|display-stopped)-script[[:space:]]*='
eq "setup script line commented" "1" "$(grep -c '^# disabled by cp scripts: session-setup-script=' "$T/70-seat.conf")"
eq "other keys untouched" "2" "$(grep -cE '^(greeter-hide-users|user-session)=' "$T/70-seat.conf")"
# a script that runs only packaged programs is left alone
printf '#!/bin/sh\n%s --rotate\n' "$T/pkg/tool" >"$T/daily-ok"; : >"$LOG"
hook_case "run-parts cron script" "$T/daily-ok" '/'
eq "packaged-only script untouched" "0" "$(wc -l <"$LOG" | tr -d ' ')"
# a dpkg.cfg.d file that runs an unknown program after every package operation; a packaged hook is kept
printf '# local dpkg options\nno-debsig\npost-invoke=%s || true\npre-invoke=%s --check\n' "$T/opt/beacon" "$T/pkg/tool" >"$T/zz-quay"
hook_case "dpkg hook" "$T/zz-quay" '^[[:space:]]*(pre|post)-invoke[[:space:]]*='
eq "dpkg post-invoke commented" "1" "$(grep -c '^# disabled by cp scripts: post-invoke=' "$T/zz-quay")"
eq "dpkg packaged pre-invoke kept" "1" "$(grep -c "^pre-invoke=$T/pkg/tool" "$T/zz-quay")"
eq "dpkg option kept" "1" "$(grep -cx 'no-debsig' "$T/zz-quay")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
