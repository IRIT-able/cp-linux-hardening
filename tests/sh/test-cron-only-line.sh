#!/usr/bin/env bash
# A cron file that holds nothing but the backdoor line is still cleaned (an empty result of an edit is refused), the other
# lines of a file stay, and a file that cannot be read is left alone.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
backup_file() { :; }; unflag() { :; }; kill() { :; }; pkill() { :; }
fn() { sed -n "/^$2()/,/^}/p" "$REPO/$1"; }
for d in "" freebsd/; do
  eval "$(fn ${d}lib/common.sh cron_install)"; eval "$(fn ${d}100-persistence.sh remove_backdoor)"
  CRON_TABS=$T/none
  printf '#!/bin/sh\n' >"$T/evil.sh"; echo "* * * * * root $T/evil.sh" >"$T/one"; printf '%s\n' "* * * * * root $T/evil.sh" '5 4 * * * root /usr/bin/true' >"$T/two"
  if [[ -z $d ]]; then eval "$(fn 100-persistence.sh drop_lines)"; else . "$REPO/freebsd/lib/persist.sh"; remove_file() { rm -f -- "$1"; }; fi
  remove_backdoor 999999 "$T/evil.sh" "$T/one" "$T/two" >/dev/null 2>&1
  eq "${d:-linux/}remove_backdoor: the only line is gone" 0 "$(grep -c '^\*' "$T/one")"
  eq "${d:-linux/}remove_backdoor: a comment says why" 1 "$(grep -c '^# cp scripts' "$T/one")"
  eq "${d:-linux/}remove_backdoor: the other job stays" '5 4 * * * root /usr/bin/true' "$(cat "$T/two")"
done
eval "$(fn lib/common.sh cron_install)"; eval "$(grep -E '^(NC_CRON=|strip_nc\(\))' "$REPO/100-persistence.sh")"
echo '* * * * * root /bin/nc -lvp 4444 -e /bin/sh' >"$T/one"; printf '%s\n' 'MAILTO=ann' '' '@reboot nc -k -l 7612' '1 1 * * * /srv/x.sh' >"$T/two"
strip_nc "$T/one"; eq "strip_nc: the only line is gone" 0 "$(grep -c 'nc -l' "$T/one")"
strip_nc "$T/two"; eq "strip_nc: the rest is unchanged" "$(printf '%s\n' 'MAILTO=ann' '' '1 1 * * * /srv/x.sh')" "$(cat "$T/two")"
eq "strip_nc: a file that cannot be read fails" 1 "$(strip_nc "$T/nofile" 2>/dev/null; echo $?)"
eq "and is not created" no "$([[ -e $T/nofile ]] && echo yes || echo no)"
echo "cron-only-line: $pass passed, $fail failed"; (( fail == 0 ))
