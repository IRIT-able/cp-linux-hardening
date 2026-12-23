#!/usr/bin/env bash
# Offline: the PostgreSQL config helpers (pg_conf_get, pg_conf_set, pg_hba_trust_lines, pg_hba_fix_stream).
# Run: bash tests/sh/test-postgres.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
printf "#listen_addresses = 'localhost'\nlisten_addresses = '*'\t\t# what IP address(es) to listen on;\npassword_encryption = md5\n#log_connections = off\n" > "$T/pg.conf"
eq "listen get" "*" "$(pg_conf_get "$T/pg.conf" listen_addresses)"
eq "encryption get" "md5" "$(pg_conf_get "$T/pg.conf" password_encryption)"
eq "commented key is unset" "" "$(pg_conf_get "$T/pg.conf" log_connections)"
pg_conf_set "$T/pg.conf" listen_addresses "'localhost'"; pg_conf_set "$T/pg.conf" log_connections on
eq "listen set" "localhost" "$(pg_conf_get "$T/pg.conf" listen_addresses)"
eq "comment kept" "1" "$(grep -c "^#listen_addresses" "$T/pg.conf")"
eq "added key" "on" "$(pg_conf_get "$T/pg.conf" log_connections)"
printf 'local   all  postgres  peer\nlocal   all  all       trust\nhost    all  all  127.0.0.1/32  scram-sha-256\nhost    all  all  0.0.0.0/0     trust\n# host all all ::/0 trust\nhostssl appdb all 10.0.0.0/8 trust\n' > "$T/hba"
eq "trust host lines" "2" "$(pg_hba_trust_lines "$T/hba" | wc -l)"
out=$(pg_hba_fix_stream "$T/hba")
eq "host trust replaced" "host    all  all  0.0.0.0/0     scram-sha-256" "$(grep '0.0.0.0/0' <<<"$out")"
eq "local trust kept (README is about network clients)" "local   all  all       trust" "$(grep '^local   all  all' <<<"$out")"
eq "comment untouched" "# host all all ::/0 trust" "$(grep '^#' <<<"$out")"
eq "archive program" "/usr/local/lib/x-sync/wal-copy" "$(pg_cmd_program "archive_command = '/usr/local/lib/x-sync/wal-copy %p'")"
eq "shell-only command has no program" "" "$(pg_cmd_program "archive_command = 'test ! -f x && cp %p x'")"
eq "empty command" "" "$(pg_cmd_program "archive_command = ''")"
printf "archive_mode = on\narchive_command = '/usr/local/lib/x-sync/wal-copy %%p'\nrestore_command = 'cp /mnt/%%f %%p'\n" > "$T/90.conf"
pg_comment_cmd "$T/90.conf" /usr/local/lib/x-sync/wal-copy
eq "unknown archive program commented out" "1" "$(grep -c '^# archive_command' "$T/90.conf")"
eq "other lines kept" "2" "$(grep -cE '^(archive_mode|restore_command)' "$T/90.conf")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
