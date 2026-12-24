#!/usr/bin/env bash
# Offline: the faillock.conf and pwquality.conf helpers of 20-passwords-pam.sh (flc_get/flc_set, pwq_get/pwq_set),
# cut out of the module and run on stock-style files.
# Run: bash tests/sh/test-pam-policy.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^put_back() {/,/^}/p; /^nl_end() {/p' "$REPO/lib/common.sh")"
backup_file() { :; }
eval "$(sed -n '/^  flc_get() {/p; /^  flc_set() {/,/fi; }$/p' "$REPO/20-passwords-pam.sh")"
eval "$(sed -n '/^  pwq_get() {/p; /^  pwq_set() {/,/^  }$/p' "$REPO/20-passwords-pam.sh")"
eval "$(sed -n '/^  pwq_root_on() {/p; /^  pwq_root_set() {/p' "$REPO/20-passwords-pam.sh")"
FLC=$T/faillock.conf
printf '# Configuration for locking the user after multiple failed\n# deny = 3\n# unlock_time = 600\n' >"$FLC"
eq "stock file: no deny" "" "$(flc_get deny)"
flc_set deny 4; flc_set unlock_time 900
eq "deny set" "4" "$(flc_get deny)"
eq "unlock set" "900" "$(flc_get unlock_time)"
eq "commented line replaced, not appended" "1" "$(grep -c 'deny' "$FLC")"
printf '# unlock_time = 600\nunlock_time = 120\n' >>"$FLC"; flc_set unlock_time 1800
eq "active line after a commented one is the one changed" "1800" "$(flc_get unlock_time)"
flc_set fail_interval 900
eq "missing key appended" "fail_interval = 900" "$(tail -1 "$FLC")"
PWQ=$T/pwquality.conf
printf '# difok = 1\nminlen = 8\n' >"$PWQ"
pwq_set difok 5
eq "difok" "5" "$(pwq_get difok)"
eq "minlen kept" "8" "$(pwq_get minlen)"
for c in "# enforce_for_root:no" "enforce_for_root = 0:no" "enforce_for_root:no" "enforce_for_root = 1:yes" "enforce_for_root=1:yes" "enforce_for_root\nenforce_for_root = 0:no"; do
  printf "minlen = 8\n${c%:*}\n" >"$PWQ"
  eq "enforce_for_root on? (${c%:*})" "${c##*:}" "$(pwq_root_on && echo yes || echo no)"
done
printf 'minlen = 8\nenforce_for_root = 0\n' >"$PWQ"; pwq_root_set
eq "enforce_for_root = 0 replaced by enforce_for_root = 1" "yes 1 0" "$(pwq_root_on && echo yes) $(grep -c '^enforce_for_root = 1$' "$PWQ") $(grep -c '= *0' "$PWQ")"
printf 'minlen = 8\nenforce_for_root\n' >"$PWQ"; pwq_root_set
eq "a bare flag becomes enforce_for_root = 1" "yes 1 0" "$(pwq_root_on && echo yes) $(grep -c '^enforce_for_root = 1$' "$PWQ") $(grep -c '^enforce_for_root$' "$PWQ")"
# credit_want: "at least N" of a class from PASS_MIN_*; a stronger credit already set counts
eval "$(sed -n '/^credit_want() {/,/^}$/p' "$REPO/20-passwords-pam.sh")"
eq "credit default -1" "-1" "$(credit_want dcredit)"
eq "PASS_MIN_DIGITS=2 gives dcredit -2" "-2" "$(PASS_MIN_DIGITS=2 credit_want dcredit)"
eq "PASS_MIN_OTHER=3 gives ocredit -3" "-3" "$(PASS_MIN_OTHER=3 credit_want ocredit)"
eq "a bad value falls back to 1" "-1" "$(PASS_MIN_UPPER=x credit_want ucredit)"
eq "the module compares with the wanted credit" 2 "$(grep -c '(( cur <= want ))' "$REPO/20-passwords-pam.sh")"

echo "$pass passed, $fail failed"; (( fail == 0 ))
