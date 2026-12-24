#!/usr/bin/env bash
# Offline: autologin_other (110-apps-desktop.sh) and the sed that comments out a LightDM auto-login for an account
# other than the README's own. Run: bash tests/sh/test-autologin.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(grep -E '^autologin_other\(\)' "$REPO/110-apps-desktop.sh")"
eval "$(awk '/^safe_sed\(\)/ {on=1} on {print} on && /^}/ {exit}' "$REPO/lib/common.sh")"
eval "$(sed -n '/^put_back() {/,/^}/p; /^nl_end() {/p' "$REPO/lib/common.sh")"
backup_file() { :; }
CURRENT_USER=perry
autologin_other perry; eq "own account kept" 1 $?
autologin_other quill; eq "other account flagged" 0 $?
autologin_other ""; eq "no account" 1 $?
AUTOLOGIN_OTHERS_FIX=NO autologin_other quill; eq "option off" 1 $?
CURRENT_USER="" autologin_other quill; eq "no CURRENT_USER: left alone" 1 $?
SED=$(grep -oE "safe_sed \"\\\$f\" true '[^']+'" "$REPO/110-apps-desktop.sh" | head -1 | sed -E "s/^safe_sed \"\\\$f\" true '//; s/'$//")
printf '[Seat:*]\nautologin-guest=false\nautologin-user=quill\nautologin-user-timeout=0\n' >"$T/lightdm.conf"
safe_sed "$T/lightdm.conf" true "$SED"
eq "autologin-user commented" 1 "$(grep -c '^# disabled by cp scripts: autologin-user=quill' "$T/lightdm.conf")"
eq "timeout and guest keys untouched" 2 "$(grep -cE '^autologin-(guest|user-timeout)=' "$T/lightdm.conf")"
GSED=$(grep -oE "safe_sed \"\\\$G\" true '[^']+'" "$REPO/110-apps-desktop.sh" | head -1 | sed -E "s/^safe_sed \"\\\$G\" true '//; s/'$//")
printf '[daemon]\nAutomaticLoginEnable = True\nAutomaticLogin = quill\n' >"$T/custom.conf"
safe_sed "$T/custom.conf" true "$GSED"
eq "GDM auto-login off" 1 "$(grep -cx 'AutomaticLoginEnable=false' "$T/custom.conf")"
# FreeBSD: the stream that comments out a LightDM auto-login (plain sed -E, so BSD sed takes it too)
eval "$(grep -E '^autologin_off_stream\(\)' "$REPO/freebsd/lib/common.sh")"
printf '[Seat:*]\n  autologin-user = quill\nautologin-user-timeout=0\n' >"$T/bsd-lightdm.conf"
out=$(autologin_off_stream "$T/bsd-lightdm.conf")
eq "FreeBSD autologin-user commented" 1 "$(grep -c '^# disabled by cp scripts:   autologin-user = quill' <<<"$out")"
eq "FreeBSD timeout kept" 1 "$(grep -cx 'autologin-user-timeout=0' <<<"$out")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
