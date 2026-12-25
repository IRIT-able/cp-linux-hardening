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
# a module with a password or a host list whose folder only root reads keeps uid = root; an open one does not
RSYNC_HOSTS_ALLOW=""
if (( EUID == 0 )); then
  chmod 700 "$T/srv/ledgers"; mkdir -p "$T/srv/pub"; touch "$T/srv/pub/x"; chmod -R a+rX "$T/srv/pub"; mkdir -p "$T/srv/staff"; touch "$T/srv/staff/a" "$T/srv/staff/b"; chown daemon "$T/srv/staff" "$T/srv/staff/a"; chown bin "$T/srv/staff/b"; chmod 600 "$T/srv/staff/"?; mkdir -p "$T/srv/one"; chown daemon "$T/srv/one"
  m() { printf '[%s]\n    path = %s\n    uid = root\n    gid = root\n%s\n' "$1" "$T/srv/$2" "$3"; }
  { m backup ledgers $'    auth users = bak\n    secrets file = /etc/rsyncd.secrets'; m staff staff '    hosts allow = 10.20.0.7'; m one one '    hosts allow = 10.20.0.7'
    m open ledgers ''; m wide ledgers '    hosts allow = 0.0.0.0/0'; m read pub '    hosts allow = 10.20.0.7'; m write pub $'    hosts allow = 10.20.0.7\n    read only = no'; echo '&include /etc/qa-rsyncd.d'; } >"$T/r2.conf"
  out=$(rsyncd_stream "$T/r2.conf")
  u() { awk -v s="[$1]" '$0 == s { on = 1; next } /^\[/ { on = 0 } on && $1 == "uid" { print $3 }' <<<"$out"; }
  eq "uid root: kept, kept (several owners), the owner, nobody, nobody, nobody (anyone may read it), kept (it writes)" "root root daemon nobody nobody nobody root" "$(u backup) $(u staff) $(u one) $(u open) $(u wide) $(u read) $(u write)"
  eq "added lines stand above the &include line" "&include /etc/qa-rsyncd.d" "$(tail -1 <<<"$out")"
  printf 'uid = root\ngid = root\n[backup]\n    path = %s/srv/ledgers\n    hosts allow = 10.20.0.7\n[open]\n    path = %s/srv/pub\n    read only = no\n' "$T" "$T" >"$T/r4.conf"; out=$(rsyncd_stream "$T/r4.conf")
  eq "uid = root above the modules stays for the one that needs it, an open module does not run as root" "uid = root  nobody" "$(head -1 <<<"$out") $(u backup) $(u open)"
  eq "and a second pass changes nothing" "" "$(cat <<<"$out" >"$T/r5.conf"; rsyncd_stream "$T/r5.conf" | diff - "$T/r5.conf")"
  printf 'uid = root\n[one]\n    path = %s/srv/one\n[open]\n    path = %s/srv/pub\n' "$T" "$T" >"$T/r6.conf"; out=$(rsyncd_stream "$T/r6.conf")
  eq "a root above the modules goes: each module gets the account of its folder" "uid = nobody daemon nobody" "$(head -1 <<<"$out") $(u one) $(u open)"
  mkdir -p "$T/d"; printf '&include %s/d\n' "$T" >"$T/r3.conf"; printf '[sys]\npath = /etc\n' >"$T/d/sys.conf"
  eval "$(sed -n '/^rsyncd_files() {/,/^}/p' "$REPO/lib/common.sh")"; eq "included files are named" "r3.conf sys.conf" "$(rsyncd_files "$T/r3.conf" | sed 's,.*/,,' | paste -sd' ' -)"
fi
# BSD stat has no -c: the owner then comes from stat -f %Su / %Sg.
out=$(stat() { if [[ $1 == -c ]]; then return 1; fi; if [[ $1 == -f ]]; then case $2 in %Su) command stat -c %U "$3" ;; %Sg) command stat -c %G "$3" ;; esac; fi; }; rsyncd_stream "$T/rsyncd.conf")
has "owner found with BSD stat" "    uid = $me"
echo "rsyncd: $pass passed, $fail failed"; (( fail == 0 ))
