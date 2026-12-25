#!/usr/bin/env bash
# 60-software.sh (Linux and FreeBSD): packet forging and rewriting tools are in the hacking-tool list, so the audit
# names them and --apply offers to remove them.
REPO=$(cd "$(dirname "$0")/../.." && pwd); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
list() { awk '/^HACKING(\+)?=\(/ { on = 1 } on { print } on && /\)/ { on = 0 }' "$1" | tr -s ' ()=+' '\n' | tr -d "'" ; }
for f in "$REPO/60-software.sh" "$REPO/freebsd/60-software.sh"; do
  l=$(list "$f")
  for p in netsed sendip nemesis packit; do eq "${f#"$REPO"/}: $p listed" 1 "$(grep -cx "$p" <<<"$l")"; done
done
echo "hacking-list: $pass passed, $fail failed"; (( fail == 0 ))
