#!/usr/bin/env bash
# Lua settings (Prosody) the scripts write: the note stands on a line of its own above the setting, never behind the
# value, so a reader or checker that takes the rest of the line as the value sees the value alone. prosody_stream
# (lib/common.sh, Linux and FreeBSD) and prosody_more (lib/apps/bsd-media.sh); the semicolon follows the file's style.
#   bash tests/sh/test-lua-notes.sh    (prosodyctl, when installed, must load the results)
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s: want %q got %q\n' "$1" "$2" "$3"; fi; }
# shellcheck source=/dev/null
source "$REPO/lib/common.sh"
eval "$(sed -n '/^prosody_more() {/,/^}$/p' "$REPO/lib/apps/bsd-media.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# what a checker that reads "key = rest of the line" sees
val() { sed -nE "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" <<<"$2" | sed -E 's/;$//'; }
# active lines (not comments) with a note behind the value
tail_notes() { grep -vE '^[[:space:]]*--' <<<"$1" | grep -cE '(;|[^-])[[:space:]]*--'; }

# ---------- prosody_stream: a file that writes semicolons ----------
cat >"$T/semi.lua" <<'LUA'
admins = { };
allow_registration = true;
c2s_require_encryption = false; -- older tablets
VirtualHost "chat.example.lan"
	allow_unencrypted_plain_auth = true;
LUA
out=$(prosody_stream "$T/semi.lua" main)
eq "semi: no note behind a value" 0 "$(tail_notes "$out")"
eq "semi: the value alone" "false|true|false" "$(val allow_registration "$out")|$(val c2s_require_encryption "$out")|$(val '	allow_unencrypted_plain_auth' "$out")"
eq "semi: the note on the line above, with the old value" "-- cp scripts: was true|allow_registration = false;" "$(grep -B1 '^allow_registration' <<<"$out" | paste -sd'|')"
eq "semi: indentation of note and setting" $'\t-- cp scripts: was true|\tallow_unencrypted_plain_auth = false;' "$(grep -B1 'allow_unencrypted_plain_auth' <<<"$out" | paste -sd'|')"
eq "semi: added lines get a semicolon, one note above them" "-- cp scripts: added|s2s_require_encryption = true;" "$(grep -B1 '^s2s_require_encryption' <<<"$out" | paste -sd'|')"
eq "semi: a second run changes nothing" "" "$(diff <(prosody_stream <(echo "$out") main) <(echo "$out"))"

# ---------- prosody_stream: a file without semicolons ----------
cat >"$T/bare.lua" <<'LUA'
admins = { }
allow_registration = true
s2s_require_encryption = false
c2s_require_encryption = true
LUA
out=$(prosody_stream "$T/bare.lua" main)
eq "bare: no note behind a value" 0 "$(tail_notes "$out")"
eq "bare: no semicolon where the file has none" "allow_registration = false|s2s_require_encryption = true|allow_unencrypted_plain_auth = false" "$(grep -E '^(allow_registration|s2s_require_encryption|allow_unencrypted_plain_auth) =' <<<"$out" | paste -sd'|')"

# ---------- prosody_more (FreeBSD): logging, the rate limit ----------
cat >"$T/more.lua" <<'LUA'
modules_enabled = {
	"roster";
}
log = nil;
VirtualHost "chat.example.lan"
LUA
out=$(prosody_more "$T/more.lua" main no yes no)
eq "more: no note behind a value" 0 "$(tail_notes "$out")"
eq "more: logging back on, the note above" '-- cp scripts: logging was off|log = "*syslog";' "$(grep -B1 '^log =' <<<"$out" | paste -sd'|')"
eq "more: the limits module, the note above it" $'\t\t-- cp scripts: added|\t\t"limits";' "$(grep -B1 '"limits";' <<<"$out" | paste -sd'|')"
eq "more: the limits, the note above" '-- cp scripts: added|limits = { c2s = { rate = "10kb/s"; }; s2sin = { rate = "30kb/s"; }; }' "$(grep -B1 '^limits =' <<<"$out" | paste -sd'|')"
printf 'log = {\n}\n' >"$T/log.lua"
out=$(prosody_more "$T/log.lua" main no no no)
eq "more: an empty log table, the note above the new line" $'log = {|\t-- cp scripts: logging was off|\tinfo = "*syslog";|}' "$(paste -sd'|' <<<"$out")"
printf 'admins = { }\nVirtualHost "chat.example.lan"\n' >"$T/nolog.lua"
out=$(prosody_more "$T/nolog.lua" main no no yes)
eq "more: an added log line, the note above, before the VirtualHost" $'admins = { }|-- cp scripts: added|log = "*syslog";|VirtualHost "chat.example.lan"' "$(paste -sd'|' <<<"$out")"

# ---------- Prosody reads every result ----------
if command -v prosodyctl >/dev/null; then
  for f in semi bare; do prosody_stream "$T/$f.lua" main >"$T/$f.out.cfg.lua"
    eq "prosodyctl loads the $f result" 0 "$(prosodyctl --config "$T/$f.out.cfg.lua" check config 2>&1 | grep -ciE "couldn't load|syntax error|unexpected symbol|error loading|expected near")"; done
  prosody_more "$T/more.lua" main no yes yes >"$T/more.out.cfg.lua"
  eq "prosodyctl loads the prosody_more result" 0 "$(prosodyctl --config "$T/more.out.cfg.lua" check config 2>&1 | grep -ciE "couldn't load|syntax error|unexpected symbol|error loading|expected near")"
else echo "(prosodyctl not installed: the load checks are left out)"; fi
echo "lua-notes: $pass passed, $fail failed"; (( fail == 0 ))
