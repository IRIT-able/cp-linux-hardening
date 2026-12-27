#!/usr/bin/env bash
# freebsd/tests/test-doas-admins.sh - the doas.conf editor of 10-users.sh: when every rule that let wheel or an administrator
# do everything as root goes, "permit :wheel" (password asked, no keepenv) is added, so the administrators keep doas.
# A rule still there for them, a file without rules, or DOAS_ADMIN_RULE="no" adds nothing. Usage: bash freebsd/tests/test-doas-admins.sh
HERE=$(cd "$(dirname "$0")" && pwd); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^doas_edit_stream() {/,/^}/p' "$HERE/../10-users.sh")"
rules() { grep -v '^#' <<<"$1" | paste -sd'|' -; }
printf 'permit keepenv alice\npermit nopass :staff\n' >"$T/a"
eq "only rules for others: wheel gets one that asks" "permit :wheel" "$(rules "$(doas_edit_stream "$T/a" "wren")")"
printf 'permit nopass bob\npermit persist wren\n' >"$T/b"
eq "an administrator's rule stays: nothing added" "permit persist wren" "$(rules "$(doas_edit_stream "$T/b" "wren")")"
printf 'permit nopass bob\npermit wren cmd /sbin/reboot\n' >"$T/c"
eq "an administrator with one command only: wheel gets a rule" "permit wren cmd /sbin/reboot|permit :wheel" "$(rules "$(doas_edit_stream "$T/c" "wren")")"
printf '# nothing here\n' >"$T/d"
eq "no rules at all: nothing added" "" "$(rules "$(doas_edit_stream "$T/d" "wren")")"
eq "DOAS_ADMIN_RULE=no: nothing added" "" "$(DOAS_ADMIN_RULE=no; rules "$(doas_edit_stream "$T/a" "wren")")"
o=$(doas_edit_stream "$T/a" "wren"); printf '%s\n' "$o" >"$T/a2"
eq "a second run changes nothing" "$o" "$(doas_edit_stream "$T/a2" "wren")"
echo "doas-admins: $pass passed, $fail failed"; (( fail == 0 ))
