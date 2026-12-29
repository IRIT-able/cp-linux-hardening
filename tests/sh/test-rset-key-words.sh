#!/usr/bin/env bash
# README_SETTINGS, a program's own config test (rset_test): a warning word that is part of a key's own name
# (ignore_unknown_nameservers, invalid_user_hook, ignoring_*) is no warning. Programs such as squid -k parse echo every
# line they read ("Processing: ignore_unknown_nameservers off"); that echo used to count as "refused", so the test of the
# unchanged settings "already failed" and no setting of that program was made. A real warning about the key still counts.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/echoer" <<'S'
#!/bin/sh
# reads its file and says each line, as squid -k parse does; a line "bad KEY" makes it warn about KEY as squid would
while IFS= read -r l; do
  case $l in
    bad\ *) echo "2026/12/29 04:57:50| WARNING: unknown value for ${l#bad }" ;;
    *) echo "2026/12/29 04:57:50| Processing: $l" ;;
  esac
done <"$1"
exit 0
S
chmod 755 "$T/echoer"
r=$( export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; . "$REPO/lib/readme-set.sh" 2>/dev/null; set +eu
  RSET_CUR=(0 1 2); RSET_ACT=(set set set); RSET_KEY=(ignore_unknown_nameservers forwarded_for '[main]invalid_user_hook')
  printf 'ignore_unknown_nameservers on\nforwarded_for delete\ninvalid_user_hook none\n' >"$T/good.conf"
  rset_test "$T/echoer" "$T/good.conf" >/dev/null; echo "echo=$?"
  printf 'ignore_unknown_nameservers on\nbad ignore_unknown_nameservers\n' >"$T/bad.conf"
  rset_test "$T/echoer" "$T/bad.conf" >/dev/null; echo "warn=$?"
  printf 'forwarded_for delete\nbad forwarded_for\n' >"$T/bad2.conf"
  rset_test "$T/echoer" "$T/bad2.conf" >/dev/null; echo "plain=$?"
  printf '%s\n' "x| Processing: ignore_unknown_nameservers off" | rset_warn_words ignore_unknown_nameservers >/dev/null; echo "words-echo=$?"
  printf '%s\n' "x| ignore_unknown_nameservers: invalid value 'maybe'" | rset_warn_words ignore_unknown_nameservers >/dev/null; echo "words-real=$?"
  printf '%s\n' "x| Processing: forwarded_for delete" | rset_warn_words forwarded_for >/dev/null; echo "words-none=$?"
)
eq "a key with 'unknown' in its name, only echoed back: the test passes" "echo=0" "$(grep '^echo=' <<<"$r")"
eq "a real warning about that key still counts as refused" "warn=1" "$(grep '^warn=' <<<"$r")"
eq "a real warning about a plain key still counts" "plain=1" "$(grep '^plain=' <<<"$r")"
eq "rset_warn_words: the echoed line is no warning" "words-echo=1" "$(grep '^words-echo=' <<<"$r")"
eq "rset_warn_words: a warning word outside the name is" "words-real=0" "$(grep '^words-real=' <<<"$r")"
eq "rset_warn_words: a line with no warning word is none" "words-none=1" "$(grep '^words-none=' <<<"$r")"
rm -rf "$T"
echo "rset-key-words: $pass passed, $fail failed"
(( fail == 0 ))
