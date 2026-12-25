#!/usr/bin/env bash
# 50-services.sh: minidlna.conf through minidlna_stream (no wide_links, never root, only MINIDLNA_MEDIA_DIRS) and the
# old file put back when the service does not come back. Runs as root in a container with minidlna installed
# (systemctl is a stub).
if (( EUID != 0 )); then echo "minidlna: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/minidlna.conf ]] || { echo "minidlna: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
M=/etc/minidlna.conf; cp -a $M /root/qa-minidlna.conf
mkdir -p /srv/qa-films /home/qa-alice/Pictures
printf '%s\n' 'media_dir=V,/srv/qa-films/' 'media_dir=P,/home/qa-alice/Pictures' 'media_dir=/' 'wide_links=yes' 'user=root' 'port=8200' >>$M
chmod 666 $M
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(minidlna)\nMINIDLNA_MEDIA_DIRS=(/srv/qa-films)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' $M; }
eq "only the README's media folder" "media_dir=V,/srv/qa-films/" "$(act | grep '^media_dir' | tr '\n' ' ' | sed 's/ $//')"
eq "wide_links off" 1 "$(act | grep -cx 'wide_links=no')"
eq "not root" 1 "$(act | grep -cx 'user=minidlna')"
eq "port kept" 1 "$(act | grep -cx 'port=8200' | awk '{print ($1>=1)}')"
eq "not writable by others" 0 "$(( 8#$(stat -c %a $M) & 8#022 ))"
eq "minidlnad accepts the result" 0 "$(d=$(mktemp -d); chown minidlna "$d" 2>/dev/null; timeout 3 minidlnad -f $M -P "$d/p" -d >"$d/log" 2>&1; r=$?; grep -qi 'error\|unknown option' "$d/log" && echo "bad: $(grep -i 'error\|unknown' "$d/log" | head -1)" || echo 0)"
# The service does not come back: the old file is put back.
cp -a /root/qa-minidlna.conf $M; printf 'wide_links=yes\n' >>$M; cp -a $M $W/before
CP_TS=qa2; (cd "$W" && QA_DOWN=1 yes | QA_DOWN=1 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "file put back when the service does not start" 1 "$(cmp -s $M $W/before && echo 1)"
cp -a /root/qa-minidlna.conf $M
eval "$(sed -n '/^minidlna_stream() {/,/^}/p' "$REPO/lib/common.sh")"; k() { minidlna_stream "$W/m" | grep -c '^media_dir'; }
printf 'media_dir=/srv/qa-films\nmedia_dir=/\n' >"$W/m"; MINIDLNA_MEDIA_DIRS=("/srv/qa-films/"); eq "a trailing slash in the config" 1 "$(k)"
printf 'media_dir=A,/srv/qa-films/music\nmedia_dir=A,/srv/qa-films/pics\nmedia_dir=/srv/qa-films2\n' >"$W/m"; eq "folders below the named one stay" 2 "$(k)"
MINIDLNA_MEDIA_DIRS=("/srv/other place"); eq "none of them named: the library is not emptied" 3 "$(k)"
printf 'media_dir=/srv/other place/a\nmedia_dir=/\n' >"$W/m"; eq "a folder name with a space" 1 "$(k)"
echo "minidlna: $pass passed, $fail failed"; (( fail == 0 ))
