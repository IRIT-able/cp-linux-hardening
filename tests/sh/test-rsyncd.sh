#!/usr/bin/env bash
# rsync daemon settings (110-apps-desktop.sh, RSYNC_HARDEN). Offline: the edit stream only; owners come from a
# temporary folder. Run: bash tests/sh/test-rsyncd.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for fn in rsync_prog_bad rsyncd_stream; do
  eval "$(awk -v f="$fn" '$0 ~ "^"f"\\(\\) \\{" {on=1} on {print} on && (/^}$/ || /; }$/) {exit}' "$REPO/lib/common.sh")"
  declare -F $fn >/dev/null || { echo "FAIL $fn not found"; exit 1; }
done
mkdir -p "$T/srv/ledgers" "$T/bin"; printf '#!/bin/sh\n' >"$T/bin/notify"; printf '#!/bin/sh\n' >"$T/bin/pkgtool"
is_pkg_file() { [[ $1 == "$T/bin/pkgtool" ]]; }
cat >"$T/rsyncd.conf" <<C
uid = nobody
pid file = /run/rsyncd.pid

[ledgers]
    path = $T/srv/ledgers
    read only = no
    uid = root
    use chroot = no
    strict modes = false
    post-xfer exec = $T/bin/notify
    pre-xfer exec = $T/bin/pkgtool check

[whole]
    path = /
    uid = root
    comment = everything

[configs]
    path = /etc
    list = yes
C
RSYNC_MODULES_KEEP=(configs); RSYNC_HOSTS_ALLOW="10.20.0.0/24"
out=$(rsyncd_stream "$T/rsyncd.conf")
has() { grep -qF -- "$2" <<<"$out" && eq "$1" yes yes || eq "$1" "a line '$2'" none; }
cnt() { grep -cF -- "$2" <<<"$out"; }
me=$(id -un); [[ $me == root ]] && me=nobody   # a folder root owns gets nobody (the container runs this as root)
has "root module gets the path's owner" "    uid = $me"
has "chroot on" "    use chroot = yes"
has "strict modes on" "    strict modes = yes"
has "foreign post-xfer disabled" "# disabled by cp scripts (program from no package):     post-xfer exec = $T/bin/notify"
has "packaged pre-xfer kept" "    pre-xfer exec = $T/bin/pkgtool check"
has "whole-disk module disabled" "# disabled by cp scripts (module offers a system folder):     path = /"
has "whole-disk header disabled" "# disabled by cp scripts (module offers a system folder): [whole]"
has "kept module stays" "[configs]"
eq "transfer logging added to both live modules" 2 "$(cnt x '    transfer logging = yes')"
eq "hosts allow added to both live modules" 2 "$(cnt x '    hosts allow = 10.20.0.0/24')"
eq "global uid untouched" 1 "$(grep -c '^uid = nobody' <<<"$out")"
eq "list = no in both live modules" 2 "$(cnt x '    list = no')"
eq "list = yes replaced" 0 "$(cnt x 'list = yes')"
out=$(RSYNC_LIST=yes; rsyncd_stream "$T/rsyncd.conf")
eq "RSYNC_LIST=yes leaves list alone" "0 1" "$(cnt x '    list = no') $(cnt x '    list = yes')"
# BSD stat has no -c: the owner then comes from stat -f %Su / %Sg.
out=$(stat() { if [[ $1 == -c ]]; then return 1; fi; if [[ $1 == -f ]]; then case $2 in %Su) command stat -c %U "$3" ;; %Sg) command stat -c %G "$3" ;; esac; fi; }; rsyncd_stream "$T/rsyncd.conf")
has "owner found with BSD stat" "    uid = $me"
echo "rsyncd: $pass passed, $fail failed"; (( fail == 0 ))
