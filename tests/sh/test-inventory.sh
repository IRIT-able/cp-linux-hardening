#!/usr/bin/env bash
# tests/sh/test-inventory.sh - offline tests of lib/inventory.sh (the whole-disk pass of recon.sh --deep).
# Runs the classifiers on made-up find/getcap/getfacl/lsattr output. Usage: bash tests/sh/test-inventory.sh [awk]
# With an argument, that awk is used (mawk is Debian's default, so test both).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n ${1:-} ]]; then D=$(mktemp -d); ln -s "$(command -v "$1")" "$D/awk"; PATH="$D:$PATH"; fi
. "$HERE/../../lib/inventory.sh"
T=$(mktemp -d); trap 'rm -rf "$T" ${D:+"$D"}' EXIT
PASS=0; FAIL=0
has() { if grep -qF -- "$2" <<<"$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  missing: %s\n' "$1" "$2"; fi; }
hasnt() { if grep -qF -- "$2" <<<"$3"; then FAIL=$((FAIL+1)); printf 'FAIL %s\n  unexpected: %s\n' "$1" "$2"; else PASS=$((PASS+1)); fi; }
TAB=$'\t'
printf '%s\n' /usr/bin/passwd /usr/bin/ping /usr/bin/ls /bin/sh /usr/lib/x86_64-linux-gnu/libc.so.6 >"$T/pkg"
INST=1700000000; NEW=$((INST + 7200)); OLD=$((INST - 100))
cat >"$T/inv" <<EOT
$OLD.0${TAB}4755${TAB}root${TAB}root${TAB}f${TAB}1000${TAB}/usr/bin/passwd
$NEW.5${TAB}4755${TAB}root${TAB}root${TAB}f${TAB}1000${TAB}/usr/bin/find
$NEW.5${TAB}4755${TAB}root${TAB}root${TAB}f${TAB}1000${TAB}/usr/local/bin/helper
$NEW.5${TAB}2755${TAB}bob${TAB}bob${TAB}f${TAB}1000${TAB}/home/bob/.x/run
$OLD.0${TAB}755${TAB}root${TAB}root${TAB}f${TAB}1000${TAB}/usr/bin/ls
$NEW.0${TAB}755${TAB}root${TAB}root${TAB}f${TAB}1000${TAB}/usr/sbin/sshd-helper
$NEW.0${TAB}666${TAB}root${TAB}root${TAB}f${TAB}10${TAB}/etc/shadow
$NEW.0${TAB}777${TAB}root${TAB}root${TAB}d${TAB}10${TAB}/etc/cron.d
$NEW.0${TAB}1777${TAB}root${TAB}root${TAB}d${TAB}10${TAB}/tmp
$NEW.0${TAB}755${TAB}root${TAB}root${TAB}f${TAB}100${TAB}/tmp/.hidden-miner
$NEW.0${TAB}644${TAB}1005${TAB}1005${TAB}d${TAB}100${TAB}/opt/orphan
$NEW.0${TAB}644${TAB}1005${TAB}1005${TAB}f${TAB}100${TAB}/opt/orphan/a
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}5000000${TAB}/home/bob/Music/song.mp3
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}5000000${TAB}/srv/data/talk.mp4
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}5000${TAB}/home/bob/Downloads/hydra-9.5.tar.gz
$NEW.0${TAB}755${TAB}bob${TAB}bob${TAB}f${TAB}500${TAB}/home/bob/tools/linpeas.sh
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}500${TAB}/home/bob/Documents/john-notes.txt
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}500${TAB}/home/bob/Downloads/john-1.9.0.tar.xz
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}900000${TAB}/home/bob/Documents/notes.dat
$NEW.0${TAB}644${TAB}bob${TAB}bob${TAB}f${TAB}900000${TAB}/home/bob/.mozilla/firefox/x/cache.bin
$NEW.0${TAB}755${TAB}root${TAB}root${TAB}d${TAB}100${TAB}/backdoor
$NEW.0${TAB}644${TAB}root${TAB}root${TAB}f${TAB}100${TAB}/notes.txt
$OLD.0${TAB}777${TAB}root${TAB}root${TAB}l${TAB}100${TAB}/usr/bin/awk
$OLD.0${TAB}755${TAB}root${TAB}root${TAB}f${TAB}100${TAB}/bin/sh
$OLD.0${TAB}755${TAB}root${TAB}root${TAB}f${TAB}100${TAB}/usr/lib/cups/backend/dnssd
$NEW.0${TAB}644${TAB}root${TAB}root${TAB}f${TAB}11${TAB}/tmp/.X0-lock
EOT
out=$(inv_classify "$T/pkg" "$INST" "/srv/data" <"$T/inv")
has "SUID on a tool" $'1\tSUID on a shell or tool: /usr/bin/find' "$out"
has "SUID from no package" $'1\tSUID file from no package: /usr/local/bin/helper' "$out"
has "SGID in a home" $'1\tSGID file in a user/temp directory: /home/bob/.x/run' "$out"
hasnt "packaged SUID is quiet" "/usr/bin/passwd" "$out"
has "unpackaged program in sbin" $'1\tprogram in a system directory that no package installed: /usr/sbin/sshd-helper (@'"$NEW"')' "$out"
has "install-time unpackaged program is P3" $'3\tprogram in a system directory that no package installed: /usr/lib/cups/backend/dnssd' "$out"
hasnt "packaged program quiet" "/usr/bin/ls" "$out"
hasnt "usrmerge alias /bin/sh -> packaged" "/bin/sh" "$out"
has "world-writable system file" $'1\tworld-writable system file: /etc/shadow' "$out"
has "ww dir without sticky" $'1\tworld-writable system directory without the sticky bit: /etc/cron.d' "$out"
hasnt "sticky /tmp quiet" "directory without the sticky bit: /tmp " "$out"
has "hidden in tmp" $'1\thidden entry in a system or temp directory: /tmp/.hidden-miner' "$out"
has "exec in tmp" $'1\texecutable in a temp/spool directory: /tmp/.hidden-miner' "$out"
has "unowned top only" $'3\tno valid owner/group (1005:1005): /opt/orphan' "$out"
hasnt "unowned child grouped" "): /opt/orphan/a" "$out"
has "media in a home" $'1\tmedia file (5000000 bytes): /home/bob/Music/song.mp3' "$out"
has "media in a kept path is P3" $'3\tmedia in a kept path (5000000 bytes): /srv/data/talk.mp4' "$out"
has "tool archive" $'1\tfile named like a hacking tool: /home/bob/Downloads/hydra-9.5.tar.gz' "$out"
has "tool script" $'1\tfile named like a hacking tool: /home/bob/tools/linpeas.sh' "$out"
hasnt "user name john is not a tool" "john-notes" "$out"
has "john the ripper archive" $'1\tfile named like a hacking tool: /home/bob/Downloads/john-1.9.0.tar.xz' "$out"
has "content-check candidate" $'0\t/home/bob/Documents/notes.dat' "$out"
hasnt "browser noise skipped" "cache.bin" "$out"
has "odd top-level dir" $'2\tunusual top-level directory: /backdoor' "$out"
has "file in /" $'2\tfile in the root directory: /notes.txt' "$out"
has "late file outside R1 dirs" $'3\tchanged after the install, from no package: /notes.txt' "$out"
hasnt "X lock file is not a late file" "/tmp/.X0-lock" "$out"
hasnt "symlink skipped" "/usr/bin/awk" "$out"
out=$(inv_classify /dev/null "$INST" "" <"$T/inv")
has "empty package list still classifies" "SUID file from no package: /usr/bin/passwd" "$out"

out=$(printf '%s\n' '/usr/bin/ping cap_net_raw=ep' '/usr/bin/python3.11 cap_setuid=ep' '/opt/x/agent = cap_net_admin+ep' | inv_caps "$T/pkg")
has "stock cap is P3" $'3\tfile capability: /usr/bin/ping cap_net_raw=ep' "$out"
has "setuid cap" $'1\tfile capability on a program no package installed: /usr/bin/python3.11 cap_setuid=ep' "$out"
has "cap on unpackaged" $'1\tfile capability on a program no package installed: /opt/x/agent cap_net_admin+ep' "$out"
printf '%s\n' /usr/bin/python3.11 >>"$T/pkg"
out=$(printf '%s\n' '/usr/bin/python3.11 cap_setuid=ep' | inv_caps "$T/pkg")
has "dangerous cap on packaged" $'1\tdangerous file capability: /usr/bin/python3.11 cap_setuid=ep' "$out"

out=$(printf '%s\n' '# file: /etc/sudoers.d' '# owner: root' 'user::rwx' 'user:bob:rwx' 'group::r-x' 'mask::rwx' 'other::r-x' '' '# file: /home/ann/share' 'user::rwx' 'group:staff:rwx' '' '# file: /var/log/journal/x' 'group:adm:r-x' | inv_acls)
has "ACL in /etc is P1" $'1\textended ACL on /etc/sudoers.d: user:bob:rwx' "$out"
has "ACL in home is P2" $'2\textended ACL on /home/ann/share: group:staff:rwx' "$out"
hasnt "journal ACL skipped" "journal" "$out"

out=$(printf '%s\n' '----i---------e------- /etc/resolv.conf' '-----a--------e------- /var/log/auth.log' '-----a--------e------- /home/bob/.bash_history' '--------------e------- /etc/hosts' '' '/etc/ssh:' '----i---------e------- /etc/ssh/.' | inv_attrs)
has "immutable /etc" $'1\timmutable file (chattr +i; clear with chattr -i): /etc/resolv.conf' "$out"
has "append-only history" $'2\tappend-only file (chattr +a): /home/bob/.bash_history' "$out"
hasnt "append-only log is normal" "auth.log" "$out"
hasnt "plain file quiet" "/etc/hosts" "$out"
hasnt "dot entries skipped" "/etc/ssh/." "$out"

{ for i in 1 2 3 4 5; do printf '3\tdiffers from package lib%s: /usr/share/x/f%s [??5??????]\n' "$i$i" $i; done
  for i in 1 2 3 4 5; do printf '1\tmedia file (%s bytes): /home/u/v%s.mp4\n' $i $i; done
  printf '2\tprofile.d script from no package: /etc/profile.d/%s.sh\n' a b; } >"$T/flags"
out=$(inv_group "$T/flags")
has "P3 repeats grouped across package names" "P3  5x differs from package X (grouped" "$out"
has "P1 under 6 is listed in full" "P1  media file (5 bytes): /home/u/v5.mp4" "$out"
has "few repeats listed" "profile.d script from no package: /etc/profile.d/b.sh" "$out"
for i in 6; do printf '1\tmedia file (%s bytes): /home/u/v%s.mp4\n' $i $i >>"$T/flags"; done
out=$(inv_group "$T/flags")
has "P1 at 6 grouped with examples" "P1  6x media file (..) (grouped" "$out"
has "P1 group lists every path" "/home/u/v6.mp4" "$out"
printf '1\tprogram in a system directory that no package installed: /usr/lib/x%s\n' 1 2 3 4 5 6 >"$T/flags2"
has "kind keeps 'no package installed'" "6x program in a system directory that no package installed (grouped" "$(inv_group "$T/flags2")"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
