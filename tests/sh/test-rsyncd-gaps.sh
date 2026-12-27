#!/usr/bin/env bash
# 110-apps-desktop.sh, rsync daemon, with a real rsync daemon in a container: an exec program the README keeps
# (RSYNC_EXEC_KEEP) stays; a file that &merge reads cannot turn strict modes off or run a program from no package; incoming
# chmod that lets others write gets o-w behind it; an upload module stores links munged; a drop-in of the unit that turns off
# the unit's own protections loses those lines, unless a module that answered then stops answering. Reported only: a wildcard in auth users, an upload module that lets clients
# delete, no connection limit, a module a later file defines again. A second run changes nothing.
if (( EUID != 0 )); then echo "rsyncd-gaps: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v rsync >/dev/null || { echo "rsyncd-gaps: rsync not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"; F=/etc/rsyncd.conf; [[ -f $F ]] && cp -a $F "$W/orig"
cat >"$W/stub/systemctl" <<'S'
#!/bin/bash
stop() { [[ -f /run/qa-rsyncd.pid ]] && kill "$(cat /run/qa-rsyncd.pid)" 2>/dev/null; sleep 0.5; rm -f /run/qa-rsyncd.pid; }
# with /run/qa-shut, a unit without its ProtectSystem=no line shuts the pub folder off (as a protection would) while it runs
shut() { [[ -f /run/qa-shut ]] && ! grep -q '^ProtectSystem=no' /etc/systemd/system/rsync.service.d/30-shop.conf && chmod 000 /srv/shop/pub || chmod 755 /srv/shop/pub; }
case "$*" in "restart rsync") stop; shut; rsync --daemon --config=/etc/rsyncd.conf ;; "stop rsync") stop ;; "is-active --quiet rsync") [[ -f /run/qa-rsyncd.pid ]] ;; is-active*) exit 3 ;; esac
S
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(rsync)\nRSYNC_EXEC_KEEP=(/usr/local/lib/shop/notify)\n'; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/$1" 2>&1); }
id alice >/dev/null 2>&1 || useradd -m alice
mkdir -p /srv/shop/drop /srv/shop/pub /usr/local/lib/shop /etc/qa-rsd.d /etc/systemd/system/rsync.service.d; echo x >/srv/shop/pub/a.txt; chown alice:alice /srv/shop/drop; chmod 755 /srv/shop/pub
for p in notify check; do printf '#!/bin/sh\nexit 0\n' >/usr/local/lib/shop/$p; chmod 755 /usr/local/lib/shop/$p; done
printf 'alice:Str0ng-Fjord-29\n' >/etc/qa-rsd.secrets; chmod 600 /etc/qa-rsd.secrets
cat >$F <<'C'
uid = nobody
gid = nogroup
port = 8874
pid file = /run/qa-rsyncd.pid
use chroot = yes
&merge /etc/qa-rsd.d
[pub]
  path = /srv/shop/pub
[drop]
  path = /srv/shop/drop
  read only = no
  uid = alice
  gid = alice
  auth users = alice, *
  secrets file = /etc/qa-rsd.secrets
  incoming chmod = D2777,F666
  munge symlinks = no
  refuse options = compress-level
  max connections = 4
  post-xfer exec = /usr/local/lib/shop/notify
&include /etc/qa-rsd.d
C
printf 'strict modes = no\nmax connections = 0\npre-xfer exec = /usr/local/lib/shop/check\n' >/etc/qa-rsd.d/defaults.inc
printf '[drop]\n  exclude = nothing\n  max connections = 9\n' >/etc/qa-rsd.d/80-more.conf
printf '[Service]\nProtectSystem=no\nNoNewPrivileges=false\nNice=5\n' >/etc/systemd/system/rsync.service.d/30-shop.conf
systemctl restart rsync; ls_() { rsync "rsync://127.0.0.1:8874/pub/" 2>&1 | grep -c '\.txt$'; }
eq "the module answers before" 1 "$(ls_)"
run r1
eq "the module answers afterwards" 1 "$(ls_)"
eq "the exec the README keeps stays" 1 "$(grep -c '^  post-xfer exec = /usr/local/lib/shop/notify' $F)"
eq "the merged file: strict modes on, its exec from no package off" "1 1" "$(grep -c '^strict modes = yes' /etc/qa-rsd.d/defaults.inc) $(grep -c '^# disabled by cp scripts.*pre-xfer exec = /usr/local/lib/shop/check' /etc/qa-rsd.d/defaults.inc)"
eq "incoming chmod: others lose write" "  incoming chmod = D2777,F666,o-w" "$(grep 'incoming chmod' $F)"
eq "the upload module stores links munged" "  munge symlinks = yes" "$(grep 'munge symlinks' $F)"
eq "the drop-in loses the lines that turn protections off, the rest stays" "2 1" "$(grep -c '^# disabled by cp scripts (turns off a protection' /etc/systemd/system/rsync.service.d/30-shop.conf) $(grep -c '^Nice=5' /etc/systemd/system/rsync.service.d/30-shop.conf)"
eq "reported: the wildcard, deleting, no limit, the module defined again" "1 1 1 1" "$(grep -c 'auth users has a wildcard' "$W/r1") $(grep -c 'clients may upload and delete' "$W/r1") $(grep -c 'max connections = 0' "$W/r1") $(grep -c 'module \[drop\] is defined again in /etc/qa-rsd.d/80-more.conf: max connections = 9' "$W/r1")"
eq "the upload module still takes a file from its user" 0 "$(echo y >/tmp/qa-up.txt; RSYNC_PASSWORD=Str0ng-Fjord-29 rsync /tmp/qa-up.txt rsync://alice@127.0.0.1:8874/drop/ >/dev/null 2>&1; echo $?)"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/r1")"
s=$(cat $F /etc/qa-rsd.d/* /etc/systemd/system/rsync.service.d/30-shop.conf); run r2
eq "second run changes nothing" "0" "$(diff <(echo "$s") <(cat $F /etc/qa-rsd.d/* /etc/systemd/system/rsync.service.d/30-shop.conf) | grep -c '^[<>]')"
# a module that stops answering once the protections are back: the drop-in goes back as it was
printf '[Service]\nProtectSystem=no\nNoNewPrivileges=false\nNice=5\n' >/etc/systemd/system/rsync.service.d/30-shop.conf; touch /run/qa-shut; systemctl restart rsync; run r3
eq "a module that would stop answering: the drop-in stays, it is said, the module answers" "0 1 1" "$(grep -c '^# disabled by cp scripts (turns off a protection' /etc/systemd/system/rsync.service.d/30-shop.conf) $(grep -c 'module \[pub\] answered before and does not now' "$W/st"/cp-log-r3* 2>/dev/null | tail -n 1) $(ls_)"
rm -f /run/qa-shut
systemctl stop rsync; rm -rf /srv/shop /usr/local/lib/shop /etc/qa-rsd.d /etc/qa-rsd.secrets /etc/systemd/system/rsync.service.d $F; [[ -f $W/orig ]] && mv "$W/orig" $F
(( fail )) && grep -E 'ERROR|command not found' "$W/r1"
echo "rsyncd-gaps: $pass passed, $fail failed"; (( fail == 0 ))
