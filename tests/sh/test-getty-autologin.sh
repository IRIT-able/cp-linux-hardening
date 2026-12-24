#!/usr/bin/env bash
# Offline: console auto-login (agetty --autologin / -a) in getty units and drop-ins, 110-apps-desktop.sh.
# Run: bash tests/sh/test-getty-autologin.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for fn in getty_al_user getty_al_fix; do
  eval "$(awk -v f="$fn" '$0 ~ "^"f"\\(\\) \\{" {on=1} on {print} on && (/^}$/ || /; }$/) {exit}' "$REPO/110-apps-desktop.sh")"
  declare -F $fn >/dev/null || { echo "FAIL $fn not found"; exit 1; }
done
eval "$(sed -n '/^put_back() {/,/^}/p; /^nl_end() {/p' "$REPO/lib/common.sh")"
backup_file() { :; }; systemctl() { :; }
. <(sed -n '/^safe_sed() {/,/^}/p' "$REPO/lib/common.sh")
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %%I $TERM\n' >"$T/a.conf"
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty -a operator -L 115200 %%I vt102\n' >"$T/b.conf"
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin=guest --noclear %%I\nDescription=--autologin kept in text\n' >"$T/c.conf"
eq "user from --autologin" root "$(getty_al_user "$T/a.conf")"
eq "user from -a" operator "$(getty_al_user "$T/b.conf")"
eq "user from --autologin=" guest "$(getty_al_user "$T/c.conf")"
getty_al_fix "$T/a.conf"; getty_al_fix "$T/b.conf"; getty_al_fix "$T/c.conf"
eq "root option removed" 'ExecStart=-/sbin/agetty --noclear %I $TERM' "$(sed -n 3p "$T/a.conf")"
eq "-a option removed" 'ExecStart=-/sbin/agetty -L 115200 %I vt102' "$(sed -n 3p "$T/b.conf")"
eq "--autologin= removed" 'ExecStart=-/sbin/agetty --noclear %I' "$(sed -n 3p "$T/c.conf")"
eq "empty ExecStart= kept" 'ExecStart=' "$(sed -n 2p "$T/a.conf")"
eq "non-ExecStart line untouched" 'Description=--autologin kept in text' "$(sed -n 4p "$T/c.conf")"
echo "getty-autologin: $pass passed, $fail failed"; (( fail == 0 ))
