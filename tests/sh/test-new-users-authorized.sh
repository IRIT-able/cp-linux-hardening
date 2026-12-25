#!/usr/bin/env bash
# Offline: authorize_new_users (lib/common.sh) - an account in NEW_USERS counts as authorized even when the config
# left it out of AUTHORIZED_USERS / AUTHORIZED_ADMINS. Run: bash tests/sh/test-new-users-authorized.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(grep -E '^in_list\(\)' "$REPO/lib/common.sh")"
config_tidy() { :; }   # tests/sh/test-config-tidy.sh
eval "$(awk '/^authorize_new_users\(\)/ {on=1} on {print} on && /^}/ {exit}' "$REPO/lib/common.sh")"
set -u
AUTHORIZED_ADMINS=(me oriel); AUTHORIZED_USERS=(pell)
NEW_USERS=("tamar:standard" "corwen:admin" "pell:standard" "oriel:admin")
authorize_new_users
eq "standard account added to users" "pell tamar" "${AUTHORIZED_USERS[*]}"
eq "admin account added to admins" "me oriel corwen" "${AUTHORIZED_ADMINS[*]}"
authorize_new_users
eq "running twice adds nothing" "pell tamar|me oriel corwen" "${AUTHORIZED_USERS[*]}|${AUTHORIZED_ADMINS[*]}"
NEW_USERS=(); authorize_new_users
eq "no NEW_USERS" "pell tamar" "${AUTHORIZED_USERS[*]}"
echo "$pass passed, $fail failed"; (( fail == 0 ))
