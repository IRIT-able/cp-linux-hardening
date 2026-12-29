#!/usr/bin/env bash
# tests/sh/test-hunt-checklist.sh - the hand check the deep audits follow is in the repository: docs/hunt-checklist.md has
# the twelve steps (a table line and a part for each, in order), and every script that names the checklist names that
# path. Reads only.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
D=$REPO/docs/hunt-checklist.md; PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS + 1)); echo "ok   $1"; else FAIL=$((FAIL + 1)); printf 'FAIL %s\n       got:  %s\n       want: %s\n' "$1" "$2" "$3"; fi; }
eq "docs/hunt-checklist.md is there" "$([[ -s $D ]] && echo yes)" yes
eq "the table has the twelve steps in order" "$(grep -oE '^\| [0-9]+ \|' "$D" 2>/dev/null | tr -dc '0-9\n' | tr '\n' ' ')" "1 2 3 4 5 6 7 8 9 10 11 12 "
eq "a part for each step, in order" "$(grep -oE '^## [0-9]+\.' "$D" 2>/dev/null | tr -dc '0-9\n' | tr '\n' ' ')" "1 2 3 4 5 6 7 8 9 10 11 12 "
# the scripts that say they follow the steps of the hand check: each names docs/hunt-checklist.md
cd "$REPO" || exit 1
for f in recon.sh lib/audit-steps.sh freebsd/full-audit.sh windows/Full-Audit.ps1; do
  eq "$f names docs/hunt-checklist.md" "$(grep -q 'docs/hunt-checklist\.md' "$f" && echo yes)" yes
done
eq "no script names the checklist by another path" "$(grep -rlE '\((CHECKLIST\.md|hunt/[^)]*)\)|[^/]hunt-checklist\.md' --include='*.sh' --include='*.ps1' --include='*.psm1' . | grep -v '^\./\.git/' | grep -v 'tests/sh/test-hunt-checklist\.sh' | head -n 5)" ""
echo "hunt-checklist: $PASS passed, $FAIL failed"
exit $(( FAIL > 0 ))
