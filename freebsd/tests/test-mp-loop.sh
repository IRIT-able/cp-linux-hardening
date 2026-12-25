#!/usr/bin/env bash
# freebsd/tests/test-mp-loop.sh - master_passwd_drop and master_passwd_sethash inside a loop that reads master.passwd.
# Offline, on sample files. Usage: bash freebsd/tests/test-mp-loop.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; T=$CP_STATE_DIR
trap 'rm -rf "$T"' EXIT
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
MASTER_PASSWD=$T/mp; backup_accounts() { :; }
pwd_mkdb() { [[ $1 == -C ]] && return 0; mv "$2" "$MASTER_PASSWD"; }   # as pwd_mkdb -p: the new file is renamed into place
printf 'root:*:0:0::0:0:x:/root:/bin/sh\ntoor:$6$a$b:0:0::0:0:x:/root:\nsvcadm:$6$a$b:0:0::0:0:x:/:/bin/sh\nsysop:$6$a$b:0:0::0:0:x:/:/bin/sh\nnetop:$6$a$b:0:0::0:0:x:/:/bin/sh\nanna:*:1001:1001::0:0:x:/home/anna:/bin/sh\n' >"$MASTER_PASSWD"
seen=""
while IFS=: read -r u _ uid _; do
  seen+="$u "
  if [[ $u == toor ]]; then master_passwd_sethash toor '*'; elif [[ $uid == 0 && $u != root ]]; then master_passwd_drop "$u"; fi
done <"$MASTER_PASSWD"
eq "every line is seen whole" "root toor svcadm sysop netop anna " "$seen"
eq "what is left" "root:* toor:* anna:*" "$(cut -d: -f1,2 "$MASTER_PASSWD" | tr '\n' ' ' | sed 's/ $//')"
eq "no copy of the hashes is left" "" "$(ls "$MASTER_PASSWD".cp.* 2>/dev/null)"

printf '\nmp-loop: %d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
