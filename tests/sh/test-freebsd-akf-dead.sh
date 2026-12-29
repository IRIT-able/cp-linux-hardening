#!/usr/bin/env bash
# FreeBSD sshd: a later AuthorizedKeysFile line (dead while the first stands) that names a key store outside .ssh is
# found and commented out; the first line, lines inside Match and later lines with the default stay.
set -u
W=$(cd "$(dirname "$0")/../.." && pwd); pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want $2 got $3"; fi; }
T=$(mktemp -d); trap 'rm -rf -- "${T:?}"' EXIT
fns=$(sed -n '/^# akf_dead FILE/,/^akf_dead_fix() {/p' "$W/freebsd/30-ssh.sh"; sed -n '/^akf_dead_fix() {/,/^}$/p' "$W/freebsd/30-ssh.sh" | tail -n +2)
run() { bash -c 'ssh_edit() { local fn=$1 f=$2; "$fn" "$f" > "$f.new" && mv "$f.new" "$f"; }; eval "$1"; shift; mapfile -t dead < <(akf_dead "$@"); printf "%s\n" "${dead[@]}"; ((${#dead[@]})) && akf_dead_fix' _ "$fns" "$@"; }
m=$T/sshd_config; i=$T/inc.conf
printf 'Port 22\nAuthorizedKeysFile .ssh/authorized_keys\nPasswordAuthentication no\nAuthorizedKeysFile /var/db/.keyring/%%u\nAuthorizedKeysFile .ssh/authorized_keys2\nMatch User x\n AuthorizedKeysFile /srv/k/%%u\n' > "$m"
printf 'AuthorizedKeysFile /tmp/keys/%%u .ssh/authorized_keys\n' > "$i"
eq "the dead lines are named" "$m:4 $i:1" "$(run "$m" "$i" | tr '\n' ' ' | sed 's/ $//')"
eq "line 4 is commented out" "# disabled by cp scripts: AuthorizedKeysFile /var/db/.keyring/%u" "$(sed -n 4p "$m")"
eq "the first line stays" "AuthorizedKeysFile .ssh/authorized_keys" "$(sed -n 2p "$m")"
eq "a later default line stays" "AuthorizedKeysFile .ssh/authorized_keys2" "$(sed -n 5p "$m")"
eq "the Match block stays" " AuthorizedKeysFile /srv/k/%u" "$(sed -n 7p "$m")"
eq "the included file's line is commented out" "# disabled by cp scripts: AuthorizedKeysFile /tmp/keys/%u .ssh/authorized_keys" "$(cat "$i")"
eq "a second run finds nothing" "" "$(run "$m" "$i")"
# with no first line in the main file, the included file's line is the live one (want handles it, not this step)
printf 'Port 22\n' > "$m"; printf 'AuthorizedKeysFile /tmp/keys/%%u\n' > "$i"
eq "the first line read is never dead" "" "$(run "$m" "$i")"
echo "freebsd-akf-dead: $pass passed, $fail failed"; [[ $fail == 0 ]]
