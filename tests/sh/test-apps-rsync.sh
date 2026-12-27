#!/usr/bin/env bash
# 110-apps-desktop.sh, rsync daemon: a module that ran as root gets an account that can read (and write) its folder, or stays
# as it is and is named. A real rsync daemon answers. Runs as root in a container.
if (( EUID != 0 )); then echo "apps-rsync: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
command -v rsync >/dev/null || { echo "apps-rsync: rsync not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; mkdir -p "$W/stub" "$W/st"; F=/etc/rsyncd.conf; [[ -f $F ]] && cp -a $F "$W/orig"
cat >"$W/stub/systemctl" <<'S'
#!/bin/bash
stop() { [[ -f /run/qa-rsyncd.pid ]] && kill "$(cat /run/qa-rsyncd.pid)" 2>/dev/null; sleep 0.5; rm -f /run/qa-rsyncd.pid; }
case "$*" in "restart rsync") stop; rsync --daemon --config=/etc/rsyncd.conf ;; "stop rsync") stop ;; "is-active --quiet rsync") [[ -f /run/qa-rsyncd.pid ]] ;; is-active*) exit 3 ;; esac
S
chmod 755 "$W"/stub/*; export PATH="$W/stub:$PATH" CP_STATE_DIR="$W/st"
run() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(rsync)\n%s\n' "$2"; } >"$W/config.conf"; chmod 600 "$W/config.conf"
        (cd "$W" && CP_TS=$1 bash ./110-apps-desktop.sh --apply </dev/null >"$W/out" 2>&1); }
ls_() { rsync "rsync://127.0.0.1:8873/$1/" 2>&1 | grep -c '\.txt$'; }
key() { awk -v s="[$1]" -v k="$2" '/^[ \t]*\[/ {on = ($1 == s)} on && $1 == k {print $3}' $F; }
id keeper >/dev/null 2>&1 || useradd -m keeper
mkdir -p /srv/qa/{archive,nightly,open,inbox}; for d in archive nightly open inbox; do echo x >/srv/qa/$d/$d.txt; done
chown -R keeper:keeper /srv/qa/archive; chmod 750 /srv/qa/archive /srv/qa/nightly; chmod 755 /srv/qa /srv/qa/open /srv/qa/inbox
cat >$F <<'C'
uid = root
gid = root
port = 8873
pid file = /run/qa-rsyncd.pid
[archive]
  path = /srv/qa/archive
[nightly]
  uid = root
  gid = root
  path = /srv/qa/nightly
[open]
  path = /srv/qa/open
[inbox]
  path = /srv/qa/inbox
  read only = no
[sysroot]
  path = /
C
systemctl restart rsync; eq "all modules answer before" "1 1 1 1" "$(ls_ archive) $(ls_ nightly) $(ls_ open) $(ls_ inbox)"
run q1 ''
eq "all modules answer afterwards" "1 1 1 1" "$(ls_ archive) $(ls_ nightly) $(ls_ open) $(ls_ inbox)"
eq "the folder's own account" "keeper keeper" "$(key archive uid) $(key archive gid)"
eq "a folder anyone can read: nobody" "nobody nogroup" "$(key open uid) $(key open gid)"
eq "root's private folder and an upload folder of root's stay" "root root" "$(key nightly uid) $(key inbox uid)"
eq "both are named at the end of the run" 2 "$(grep -c 'module \[\(nightly\|inbox\)\] still runs as root' "$W/st/cp-warn-q1.txt")"
eq "nothing runs as root by default" "uid = nobody" "$(head -1 $F)"
eq "the module of / is off" 1 "$(grep -c '^# disabled.*\[sysroot\]' $F)"
s=$(cat $F); run q2 ''; eq "second run changes nothing" "$s 0" "$(cat $F) $(grep -c 'CHANGED\] rsyncd' "$W/out")"
systemctl stop rsync; mkdir -p /etc/qa-rsyncd.d; printf '[more]\n  path = /srv/qa/open\n  use chroot = no\n' >/etc/qa-rsyncd.d/more.conf; cp /etc/qa-rsyncd.d/more.conf "$W/more"
printf 'uid = root\nport = 8873\npid file = /run/qa-rsyncd.pid\n[open]\n  path = /srv/qa/open\n&include /etc/qa-rsyncd.d\n' >$F; run inc ''
eq "an included file gets the same rules (its use chroot = no overrode the main file)" "1 0" "$(grep -c '^  use chroot = yes' /etc/qa-rsyncd.d/more.conf) $(grep -c 'use chroot = no' /etc/qa-rsyncd.d/more.conf)"
rm -rf /etc/qa-rsyncd.d
rm -rf /srv/qa $F; [[ -f $W/orig ]] && mv "$W/orig" $F
(( fail )) && grep -E 'ERROR|command not found' "$W/out"
echo "apps-rsync: $pass passed, $fail failed"; (( fail == 0 ))
