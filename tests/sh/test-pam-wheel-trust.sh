#!/usr/bin/env bash
# The pam_wheel "trust" rule of 20-passwords-pam.sh: which lines it finds, and what its sed makes of them.
# Run: bash tests/sh/test-pam-wheel-trust.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(grep -m1 '^pwt_ere=' "$REPO/20-passwords-pam.sh")"
eval "$(grep -m1 '^pam_comment_out() {' "$REPO/20-passwords-pam.sh")"
cat >"$T/su" <<'C'
auth       sufficient pam_rootok.so
# auth       sufficient pam_wheel.so trust
auth       sufficient pam_wheel.so trust group=staff
auth  [success=done default=ignore]  pam_wheel.so  trust
-auth      sufficient /lib/security/pam_wheel.so trust
auth       required   pam_wheel.so group=sudo
auth       sufficient pam_wheel.so trusted_users
@include common-auth
C
eq "the three trust lines are found (one with a path and a dash)" 3 "$(grep -cE "$pwt_ere" "$T/su")"
out=$(pam_comment_out "$T/su" "$pwt_ere")
eq "all are commented out" 3 "$(grep -cE '^# disabled by cp scripts: -?auth' <<<"$out")"
eq "pam_rootok, the required pam_wheel group line and the include stay" 3 "$(grep -cE '^(auth +sufficient pam_rootok|auth +required +pam_wheel|@include)' <<<"$out")"
eq "an option that only starts with trust is not touched" 1 "$(grep -c '^auth       sufficient pam_wheel.so trusted_users$' <<<"$out")"
echo "pam-wheel-trust: $pass passed, $fail failed"; (( fail == 0 ))
