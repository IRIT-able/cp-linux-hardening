#!/usr/bin/env bash
# backup_file and the editors of lib/common.sh on a file reached through a link: the backup folder holds the text as it
# was, copying it back restores the real file, and the link stays a link. Run: bash tests/sh/test-link-backup.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(cd "$(mktemp -d)" && pwd -P); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
export CP_STATE_DIR="$T/st"; mkdir -p "$CP_STATE_DIR"; . "$REPO/lib/common.sh"; set +eu; MODE=apply; B=$CP_BACKUP
A=$T/etc/available E=$T/etc/enabled; mkdir -p "$A" "$E"
printf 'uid = root\n' >"$A/shop.ini"; chmod 640 "$A/shop.ini"; ln -s ../available/shop.ini "$E/shop.ini"
new() { echo 'uid = www-data'; }
edit_file_with "$E/shop.ini" new
eq "edited through the link" "uid = www-data" "$(cat "$A/shop.ini")"; eq "still a link" 1 "$([[ -L $E/shop.ini ]] && echo 1)"
eq "the backup under the link's name has the text" "uid = root" "$(cat "$B$E/shop.ini")"
eq "... and the one under the real name" "uid = root" "$(cat "$B$A/shop.ini")"
eq "... with its mode" 640 "$(stat -c %a "$B$E/shop.ini")"
cp -a "$B$E/shop.ini" "$E/shop.ini"   # how the modules put a file back
eq "put back: the real file" "uid = root" "$(cat "$A/shop.ini")"; eq "put back: still a link" 1 "$([[ -L $E/shop.ini ]] && echo 1)"
# Edited under its real name first, through the link later: both copies are the text before the run.
printf 'a\n' >"$A/two.ini"; ln -s "$A/two.ini" "$E/two.ini"
backup_file "$A/two.ini"; printf 'b\n' >"$A/two.ini"; backup_file "$E/two.ini"; eq "the first copy counts" "a" "$(cat "$B$E/two.ini")"
printf 'c\n' >"$A/two.ini"; backup_file "$E/two.ini"; eq "and is not replaced" "a" "$(cat "$B$E/two.ini")"
# A link to a folder and a link to nothing are no files to edit.
ln -s "$A" "$E/dir"; ln -s /nowhere "$E/none"; backup_file "$E/dir"; backup_file "$E/none"
eq "a link to a folder is kept as a link" 1 "$([[ -L $B$E/dir ]] && echo 1)"; eq "a dead link is left out" 0 "$([[ -e $B$E/none || -L $B$E/none ]] && echo 1 || echo 0)"
# "key = value" and "key value" editors: /etc/sysctl.d/99-sysctl.conf is a link to ../sysctl.conf.
printf 'kernel.x=1\n#kernel.y=1\n' >"$A/s.conf"; ln -s "$A/s.conf" "$E/s.conf"
kv_eq_set "$E/s.conf" kernel.x 0; kv_eq_set "$E/s.conf" kernel.y 0; kv_space_set "$E/s.conf" Z 5
eq "values in the real file" "kernel.x=0 kernel.y=0 Z	5" "$(paste -sd' ' "$A/s.conf")"; eq "the link stays" 1 "$([[ -L $E/s.conf ]] && echo 1)"
printf 'old\n' >"$A/r"; ln -s "$A/r" "$E/r"; remove_kept "$E/r"; eq "remove_kept takes only the link" "old gone" "$(cat "$A/r") $([[ -e $E/r ]] || echo gone)"
echo "link-backup: $pass passed, $fail failed"; (( fail == 0 ))
