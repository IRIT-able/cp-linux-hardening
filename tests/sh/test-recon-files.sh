#!/usr/bin/env bash
# tests/sh/test-recon-files.sh - the file checks of recon.sh (R1, R5, R13, R17), in a throwaway container: SUID and
# ownership of packaged files, files with an old date, units and drop-ins, jobs, media under another name.
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test adds users and files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /opt/recon-files.XXXXXX); FAIL=0
has() { if grep -qE -- "$2" <<<"$3"; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       missing: %s\n' "$1" "$2"; fi; }
hasnt() { if grep -qE -- "$2" <<<"$3"; then FAIL=1; printf 'FAIL %s\n       unexpected: %s\n' "$1" "$(grep -E -- "$2" <<<"$3" | head -n 2)"; else echo "ok   $1"; fi; }
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       got: %s, want: %s\n' "$1" "$2" "$3"; fi; }
part() { sed -n "/^== $1 /,/^== [RP]/p" "$W/log"; }
# Stand-ins: no checksum pass (not tested here), an install 30 days ago (so the plants are later than it), and one
# local filesystem, /, in place of the container's overlay.
mkdir -p "$W/bin"; printf '#!/bin/sh\n[ "$1" = --verify ] && exit 0\nexec /usr/bin/dpkg "$@"\n' >"$W/bin/dpkg"
printf '#!/bin/sh\n[ "$*" = "-c %%W /" ] && { date -d "30 days ago" +%%s; exit; }\nexec /usr/bin/stat "$@"\n' >"$W/bin/stat"
printf '#!/bin/sh\necho /\n' >"$W/bin/findmnt"
touch -d '31 days ago' /etc/machine-id; rm -rf /var/log/installer
cp -r "$REPO" "$W/repo"; find "$W/repo" -type f -exec touch -d 2021-01-01 {} +   # as an unpacked archive
cd "$W/repo" || exit 1; chmod +x recon.sh
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=(bob)' >config.conf; chmod 600 config.conf
recon() { chmod 755 "$W/bin/"*; rm -f /root/cp-recon-*; PATH="$W/bin:$PATH" ./recon.sh "$@" >"$W/out" 2>&1 </dev/null; cp "$(ls -t /root/cp-recon-*.txt | head -n 1)" "$W/log"; }
for u in alice bob; do useradd -m -s /bin/bash "$u"; done

# ---------- plants: SUID and owners ----------
chmod 4755 /usr/bin/timeout; chmod 2755 /usr/bin/cksum; chown alice /etc/cron.daily/dpkg; chown bob /usr/bin/diff
chgrp bob /usr/sbin/cron; chmod 775 /usr/sbin/cron; chown bob /usr/share/dict 2>/dev/null
cp /bin/true /usr/local/bin/made-up; chgrp staff /usr/local/bin/made-up; chmod 2755 /usr/local/bin/made-up
echo x >/usr/local/share/own-file; chown bob /usr/local/share/own-file
# ---------- plants: old dates, units, jobs ----------
U=/etc/systemd/system; mkdir -p $U/cron.service.d $U/ssh.service.d /home/bob/.config/systemd/user /srv/units
printf '[Unit]\nDescription=x\n[Service]\nExecStart=/opt/listed\n' >$U/listed.service
printf '[Service]\nExecStartPost=/usr/local/bin/made-up\n' >$U/cron.service.d/o.conf
printf '[Service]\nNice=5\n' >$U/ssh.service.d/nice.conf
printf '[Socket]\nListenStream=4444\nAccept=yes\n' >$U/made-up.socket
printf '[Service]\nExecStart=-/bin/bash\nStandardInput=socket\n' >$U/made-up@.service
printf '[Service]\nExecStart=/home/bob/run\n' >/home/bob/.config/systemd/user/own.service
printf '[Service]\nExecStart=/srv/units/run\n' >/srv/units/linked.service; ln -s /srv/units/linked.service $U/linked.service
mkdir -p /srv/units/systemd/system; printf '[Service]\nExecStart=/srv/units/deep-run\n' >/srv/units/systemd/system/deep.service; ln -s /srv/units/systemd/system/deep.service $U/deep.service
mkdir -p $U/multi-user.target.wants; printf '[Path]\nPathExists=/run/x\n' >$U/enabled.path; ln -s $U/enabled.path $U/multi-user.target.wants/enabled.path
printf '[Mount]\nWhat=/var/lib/snapd/snaps/core_1.snap\nWhere=/snap/core/1\n' >$U/snap-core-1.mount
echo 'x = 1' >/etc/made-up.conf; echo 'x = 1' >/etc/fresh.conf
echo '*/5 * * * * root /usr/local/sbin/made-up-job' >>/etc/crontab
echo '17 * * * * root cd / && run-parts --report /etc/cron.hourly; /usr/local/sbin/made-up-tail' >>/etc/crontab
touch -d 2022-02-02 $U/cron.service.d/o.conf $U/ssh.service.d/nice.conf $U/made-up* $U/listed.service /etc/made-up.conf /etc/cron.d/* /etc/hostname 2>/dev/null
echo x >$'/etc/made-up\nname'; echo x >$'/etc/old made-up\nname'; touch -d 2022-02-02 $'/etc/old made-up\nname'
sleep 1.1; mkdir -p /home/bob/unpacked; for i in $(seq 130); do echo x >/home/bob/unpacked/f$i; done; touch -d 2020-01-01 /home/bob/unpacked/*   # later than all the others
cat >"$W/bin/systemctl" <<'EOT'
#!/bin/sh
case "$*" in
  *list-unit-files*) echo "listed.service enabled enabled" ;;
  *"show -p FragmentPath"*listed.service) echo /etc/systemd/system/listed.service ;;
  *) exit 1 ;;
esac
EOT
printf '#!/bin/sh\nprintf "7\\tSun Dec 27 22:17:00 2026 a bob\\n"\n' >"$W/bin/atq"
cat >"$W/bin/at" <<'EOT'
#!/bin/sh
cat <<'EOJ'
#!/bin/sh
# atrun uid=1001 gid=1001
umask 22
HOME=/home/bob; export HOME
cd /home/bob || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
/usr/local/bin/made-up-first
sleep 1
echo b >/dev/null

EOJ
EOT
# ---------- plants: media under another name, in quiet folders, and more late files than the list holds ----------
H=/home/bob; mkdir -p $H/docs $H/.cache/x $H/.local/share/Trash/files $H/.local/share/player $H/.vscode/ext /srv/keep /mnt/late
python3 -I -c "open('$H/docs/plain.dat','wb').write(b'ID3\x03\0\0\0\0\0\0'+(b'\xff\xfb\x90\x64'+b'\0'*413)*200)"
for f in docs/holiday.jpg docs/report.txt "docs/two words.pdf" .cache/x/song.mp3 .local/share/Trash/files/tsong.mp3 .local/share/player/hsong.ogg .vscode/ext/ding.mp3; do cp $H/docs/plain.dat "$H/$f"; done
python3 -I - <<'EOT'
import os, zipfile
big = os.urandom(30000)
for n in ("sheet.docx", "bundle.jpg"):
    with zipfile.ZipFile("/home/bob/docs/" + n, "w") as z: z.writestr("a.bin", big)
open("/home/bob/docs/real.txt", "w").write("a line of text\n" * 3000)
EOT
for i in $(seq 65); do echo x >/mnt/late/f$i; done
# ---------- the run ----------
recon --deep; r1=$(part R1); r5=$(part R5); r13=$(part R13); r17=$(part R17)

# ---------- R13 ----------
has "SUID on a packaged program" 'P1\] SUID on a program .*/usr/bin/timeout' "$r13"
has "SGID on a packaged program outside the usual set" 'P2\] SGID on a packaged program .*/usr/bin/cksum' "$r13"
has "SGID file from no package" 'P1\] SGID file from no package: /usr/local/bin/made-up' "$r13"
hasnt "the usual SUID programs are quiet" 'REPORT.*S[UG]ID.*/(passwd|su|mount|sudo|chage|crontab)( |$)' "$r13"
has "a script root runs that a normal account owns" 'P1\] system file in the hands .*/etc/cron\.daily/dpkg \(alice' "$r13"
has "a program that a normal account owns" 'P1\] system file in the hands .*/usr/bin/diff \(bob' "$r13"
has "a program that a normal account.s group can write" 'P1\] system file in the hands .*/usr/sbin/cron \(root:bob' "$r13"
hasnt "a user's file in /usr/local is not a finding" 'REPORT.*own-file' "$r13"

# ---------- R1: old dates ----------
has "a file with an old date is named" 'P2\] not from any package, older date .*/etc/made-up\.conf' "$r1"
has "with both times" 'dated 2022-02-02, changed 20[0-9-]+ [0-9:]+ +/etc/made-up\.conf' "$r1"
has "an unpacked archive in a home folder is cut" 'SKIPPED: 3[0-9] more files with an older date' "$r1"
hasnt "a line break in a file name stops nothing" 'bad array subscript|line [0-9]+: ' "$(cat "$W/out")"
hasnt "nor what useradd copied from /etc/skel" 'dated .*/home/(alice|bob)/\.(profile|bashrc|bash_logout)$' "$r1"
hasnt "these scripts are not in the list" 'dated .*recon-files.*/repo/' "$r1"
hasnt "a file with a new date is listed once, the usual way" 'older date than its last change: /etc/fresh\.conf' "$r1"
has "(and it is there)" 'changed after the install: /etc/fresh\.conf' "$r1"
hasnt "a packaged file with an old date is not named" 'older date than its last change: /etc/(login\.defs|cron\.daily/dpkg)' "$r1"
# ---------- R5: units ----------
has "a drop-in that runs a program" 'P1\] systemd drop-in .*cron\.service\.d/o\.conf: ExecStartPost=/usr/local/bin/made-up' "$r5"
has "a drop-in that runs nothing is a lesser finding" 'P2\] systemd drop-in .*nice\.conf: Nice=5' "$r5"
has "a socket" 'P2\] systemd unit .*made-up\.socket.*ListenStream=4444' "$r5"
has "a template unit" 'P2\] systemd unit .*made-up@\.service.*ExecStart=-/bin/bash' "$r5"
has "a unit in a user's own folder" 'P2\] systemd unit .*/home/bob/\.config/systemd/user/own\.service' "$r5"
has "a link to a unit elsewhere" 'P2\] systemd unit .*linked\.service.*/srv/units/run' "$r5"
has "a link to a folder that is only named like a unit folder" 'P2\] systemd unit .*deep\.service.*/srv/units/deep-run' "$r5"
check "a unit and the link that enables it are one finding, by the unit's own name" "$(grep 'REPORT.*enabled\.path' <<<"$r5" | grep -c '(/etc/systemd/system/enabled\.path)')/$(grep -c 'REPORT.*enabled\.path' <<<"$r5")" 1/1
hasnt "a snap's mount is not a finding" 'REPORT.*snap-core-1' "$r5"
check "a unit systemctl lists is named once" "$(grep -c 'REPORT.*listed\.service' <<<"$r5")" 1
# ---------- R5: jobs ----------
has "a job in /etc/crontab" 'P2\] job in /etc/crontab: .*made-up-job' "$r5"
has "a stock line with more behind it" 'P2\] job in /etc/crontab: .*made-up-tail' "$r5"
hasnt "the stock lines are not findings" 'job in /etc/crontab: .*(anacron|cron\.hourly$)' "$r5"
has "but shown" '/etc/crontab: .*cron\.hourly$' "$r5"
has "every command of an at job" 'P1\] at job 7 \(bob\): /usr/local/bin/made-up-first; sleep 1; echo b' "$r5"
hasnt "without its environment" 'at job 7.*(HOME=|umask|inaccessible)' "$r5"

# ---------- R17 ----------
has "media named .dat, as before" 'P1\] media content under another name \(audio/mpeg\): /home/bob/docs/plain\.dat' "$r17"
for f in holiday.jpg report.txt 'two words.pdf'; do has "media named $f" "P1\\] media content under another name \\(audio/mpeg\\): /home/bob/docs/$f" "$r17"; done
has "an archive named .jpg" 'P2\] archive content under another name .*bundle\.jpg' "$r17"
hasnt "an office document is no hidden archive, a text is a text" 'another name.*(sheet\.docx|real\.txt)' "$r17"
has "media in a cache folder" 'P1\] media file in a cache folder .*/\.cache/x/song\.mp3' "$r17"
has "media in the Trash" 'P2\] media file in the Trash .*tsong\.mp3' "$r17"
has "media in another hidden folder" 'P2\] media file in a hidden folder .*hsong\.ogg' "$r17"
hasnt "an editor's own sounds are quiet" 'REPORT.*ding\.mp3' "$r17"
has "a cut list of late files is said" 'SKIPPED: [0-9]+ more files changed after the install' "$r17"
check "and the log has the whole list" "$(grep -c 'late: /mnt/late/' "$W/log")" 65

rm -rf "$W"
exit $FAIL
