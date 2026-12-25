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
report() { echo "REPORT $*" >>"$LOG"; }; end_warn() { echo "END $*" >>"$LOG"; }; would() { echo "WOULD $*" >>"$LOG"; }
fix() { local m=$1; shift; echo "FIX $m" >>"$LOG"; "$@"; }
is_protected_path() { false; }; is_ucf_file() { false; }; is_apply() { true; }; forensics_gate() { true; }; backup_file() { :; }; put_back() { cat "$1" >"$2"; rm -f "$1"; }; remove_kept() { rm -f -- "$1"; }
HOOK_FIX=yes
mkdir -p "$T/pkg" "$T/opt"; printf '#!/bin/sh\n' >"$T/pkg/tool"; printf '#!/bin/sh\n' >"$T/opt/beacon"
# a run-parts script that only starts an unknown program: the file goes
printf '#!/bin/sh\n%s >/dev/null 2>&1\n' "$T/opt/beacon" >"$T/hourly-index"
hook_case "run-parts cron script" "$T/hourly-index" '/'
eq "whole cron script removed" "no" "$([[ -e $T/hourly-index ]] && echo yes || echo no)"
eq "and the end of the run names it" 1 "$(grep -c "^END .*hourly-index started $T/opt/beacon" "$LOG")"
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
# shell start-up files: a program from no package in a system folder is found; one in a home folder, a packaged
# one and a commented line are not (fake paths under $T stand for the system folders, via a path rewrite)
mkdir -p "$T/usr/local/lib/tide" "$T/home/wren/bin"; printf '#!/bin/sh\n' >"$T/usr/local/lib/tide/ebb"; printf '#!/bin/sh\n' >"$T/home/wren/bin/mine"
printf '# ~/.bash_logout\n( %s >/dev/null 2>&1 & )\n%s\n%s --tidy\n# %s\n' "$T/usr/local/lib/tide/ebb" "$T/home/wren/bin/mine" "$T/pkg/tool" "$T/usr/local/lib/tide/ebb" >"$T/.bash_logout"
sp=$(sed "s|$T||g" "$T/.bash_logout" >"$T/.bl2"; unowned_prog() { local p; while read -r p; do [[ -f $T$p && $p != /pkg/* ]] && { echo "$p"; return 0; }; done < <(progs_in "$1"); return 1; }; startup_lines "$T/.bl2" | cut -f2)
eq "start-up program from a system folder" "/usr/local/lib/tide/ebb" "$sp"
re=$(startup_progs_re "$T/usr/local/lib/tide/ebb"); cp "$T/.bash_logout" "$T/.bl3"; comment_matching() { local f=$1 re=$2 t; t=$(mktemp); CP_RE=$re awk '$0 !~ /^[[:space:]]*#/ && $0 ~ ENVIRON["CP_RE"] { print "# disabled by cp scripts: " $0; next } { print }' "$f" >"$t" && cat "$t" >"$f"; rm -f "$t"; }
comment_matching "$T/.bl3" "$re"
eq "start-up line commented" "1" "$(grep -c '^# disabled by cp scripts: ( ' "$T/.bl3")"
eq "home and packaged lines kept" "2" "$(grep -cE "^($T/home/wren/bin/mine|$T/pkg/tool --tidy)\$" "$T/.bl3")"
# GDM's Init scripts run as root when the login screen starts: they are looked at like PostLogin
eq "GDM Init folder is checked" 1 "$(grep -c '/etc/gdm3/Init/\*' "$REPO/100-persistence.sh")"
printf '#!/bin/sh\nPATH="/usr/bin:$PATH"\nOLD_IFS=$IFS\n%s &\nexit 0\n' "$T/opt/beacon" >"$T/pkg/Default"
hook_case "GDM login script" "$T/pkg/Default" '.'
eq "GDM Init: the unknown program's line commented" 1 "$(grep -c "^# disabled by cp scripts: $T/opt/beacon &" "$T/pkg/Default")"
eq "GDM Init: the stock lines stay" 1 "$(grep -c '^OLD_IFS=\$IFS' "$T/pkg/Default")"

echo "$pass passed, $fail failed"; (( fail == 0 ))
