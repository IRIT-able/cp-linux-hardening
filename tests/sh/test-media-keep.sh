#!/usr/bin/env bash
# 70-media.sh: what the README keeps stays (MEDIA_KEEP_PATHS with a trailing slash or naming one file, folders that
# config.conf, an enabled site or a required server's settings hand out), planted media beside it still goes, and the
# toolkit's own password list and backups are left alone. Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "media-keep: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
there() { eq "$1 stays" yes "$([[ -e $1 ]] && echo yes || echo no)"; }
gone() { eq "$1 goes" no "$([[ -e $1 ]] && echo yes || echo no)"; }
put() { local f; for f; do mkdir -p "$(dirname "$f")"; echo m >"$f"; done; }
W=$(mktemp -d /opt/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
FORENSICS_DONE="yes"
MEDIA_KEEP_PATHS=(/srv /var/www /home/qatrain/ /home/qa1/Music/briefing.mp3 /home/no-such-folder /home/qalink)
REQUIRED_SERVICES=(minidlna vsftpd nginx samba)
MINIDLNA_MEDIA_DIRS=(/home/qamedia)
FTP_ROOT="/home/qaftp"
C
useradd -m qa1 2>/dev/null
K=(/home/qatrain/a.mp4 /home/qatrain/videos/b.mp4 /home/qa1/Music/briefing.mp3 /home/qamedia/f.mkv /home/qaftp/pub/g.ogg
   /usr/share/nginx/html/media/tour.mp4 /home/qasite/public/h.mp4 /home/qashare/i.mp3)
K+=(/usr/local/share/qa-talks/w.mp3); mkdir -p /usr/local/share/qa-talks; ln -s /usr/local/share/qa-talks /home/qalink   # an entry that is a link
G=(/home/qa1/Music/other.mp3 /home/qa1/j.mp3 /usr/share/nginx/html/.h/k.mp3 /home/qa2/l.mp3 /usr/local/share/fonts/.t/m.mp3)
# places where a program may keep its own sounds, and homes outside /home: named, not deleted
useradd -m -d /var/lib/qa3 qa3 2>/dev/null
R=(/home/qa1/.config/.t/n.mp3 /home/qa1/.cache/x/o.mp3 /home/qa1/snap/player/common/p.mp3 /var/games/q.mp3 /qadata/r.mp3 /var/lib/qa3/s.mp3 /usr/lib/tunes/t.mp3)
G+=(/home/qa1/u.aiff /home/qa1/v.vob); put "${K[@]}" "${G[@]}" "${R[@]}"
echo 'export const a = 1;' >/home/qa1/app.ts; { printf G; head -c 187 /dev/zero; printf G; } >/home/qa1/clip.ts; G+=(/home/qa1/clip.ts)
mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/samba
echo 'server { listen 80; root /home/qasite/public; }' >/etc/nginx/sites-available/qa; ln -sf ../sites-available/qa /etc/nginx/sites-enabled/qa
printf '[homes]\n[music]\n path = /home/qashare\n[one]\n path = /home/qa1\n' >/etc/samba/smb.conf
printf 'mail: summer2024\nbank: winter2024\n' | tee /home/qa1/passwords.txt >/home/qatrain/passwords.txt
N=$'/home/qa1/plan\n.mp3'; echo plan >/home/qa1/plan; echo x >"$N"
export CP_STATE_DIR=/root CP_ASSUME_YES=1
mkdir -p /root/cp-state /root/cp-backup/old/etc; printf '2026-01-01_10:00:00 bob:Aa1-xyzxyz\n2026-01-01_10:00:00 ann:Bb2-xyzxyz\n' >/root/cp-state/generated-passwords.txt
cp /etc/login.defs /root/cp-backup/old/etc/login.defs
(cd "$W" && CP_TS=qa bash ./70-media.sh --audit >"$W/audit" 2>&1 </dev/null); for f in "${K[@]}" "${G[@]}"; do there "$f"; done
eq "a keep path that does not exist is named" 1 "$(grep -c 'REPORT.*MEDIA_KEEP_PATHS: /home/no-such-folder' "$W/audit")"
(cd "$W" && CP_TS=qa bash ./70-media.sh --apply >"$W/out" 2>&1 </dev/null)
eq "a line break in a name: neither file deleted, reported" "yes yes 1" "$([[ -e $N ]] && echo yes) $([[ -e ${N%%$'\n'*} ]] && echo yes) $(grep -c 'REPORT.*line break in its name' "$W/out")"
for f in "${R[@]}"; do eq "$f reported" 1 "$(grep -c "REPORT.*media file(s) in ${f%/*} - " "$W/out")"; done
for f in "${K[@]}" "${R[@]}" /home/qa1/app.ts /home/qatrain/passwords.txt /root/cp-state/generated-passwords.txt /root/cp-backup/old/etc/login.defs; do there "$f"; done
for f in "${G[@]}" /home/qa1/passwords.txt; do gone "$f"; done
(( fail )) && grep -E 'REPORT|CHANGED|ERROR' "$W/out" | cut -c1-220
userdel qa3; rm -rf "$W" /home/qa* /qadata /var/games/q.mp3 /var/lib/qa3 /usr/lib/tunes /usr/local/share/qa-talks /usr/local/share/fonts/.t /root/cp-state/generated-passwords.txt /root/cp-backup/old /etc/nginx/sites-*/qa
echo "media-keep: $pass passed, $fail failed"; (( fail == 0 ))
