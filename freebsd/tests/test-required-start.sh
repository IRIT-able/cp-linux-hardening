#!/usr/bin/env bash
# freebsd/tests/test-required-start.sh - required-last.sh from start to end with a stand-in service(8): a service inetd serves is
# not started on its own as well, a stopped inetd is started first, "ftp" means the FTP daemon that is switched on, and
# start_required switches a service on where rc.subr reads it last. Writes /etc/inetd.conf and /etc/rc.conf*: only in a
# container, and puts them back. Usage: bash freebsd/tests/test-required-start.sh (as root)
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if (( EUID != 0 )) || [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "required-start: only as root in a container"; exit 0; fi
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
for f in /etc/inetd.conf /etc/rc.conf /etc/rc.conf.d; do [[ -e $f ]] && { echo "required-start: $f exists here, not run"; exit 0; }; done
T=$(mktemp -d); trap 'rm -rf "$T" /etc/inetd.conf /etc/rc.conf /etc/rc.conf.d' EXIT
cp -r "$HERE/../.." "$T/r"; export T; mkdir -p "$T/run" "$T/st" /etc/rc.conf.d
# the scripts there are, what runs ($T/run), the starts ($T/starts); a port that inetd holds is a failed start
service() {
  [[ " $SVCS " == *" $1 "* ]] || return 1
  local v=${1//-/_}_enable; [[ $1 == nfsd ]] && v=nfs_server_enable
  case $2 in rcvar) echo "$v=\"\"" ;;
    enabled) cat /etc/rc.conf /etc/rc.conf.d/"$1" 2>/dev/null | grep "^$v=" | tail -1 | grep -qi yes ;;
    onestatus|status) [[ " $BLIND " == *" $1 "* ]] && { echo "$1: unknown directive onestatus" >&2; return 1; }; [[ -e $T/run/$1 ]] ;;
    start) echo "$1" >>"$T/starts"; [[ $1 == ftpd && -e $T/run/inetd ]] && return 1; touch "$T/run/$1" ;; esac
}
sysrc() { local f=/etc/rc.conf; [[ $1 == -f ]] && { f=$2; shift 2; }; touch "$f"; grep -v "^${1%%=*}=" "$f" >"$T/rc.n"; echo "${1%%=*}=\"${1#*=}\"" >>"$T/rc.n"; cat "$T/rc.n" >"$f"; }
pkg() { return 1; }; stat() { command stat -c "$([[ $2 == %Su ]] && echo %U || echo %a)" "$3"; }
export -f service sysrc pkg stat; export SVCS="" BLIND=""
last() { # required names... : what is started, one line
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(%s)\n' "$*" >"$T/r/freebsd/config.conf"; : >"$T/starts"
  CP_STATE_DIR=$T/st CP_ALLOW_NON_FREEBSD=1 timeout 60 bash "$T/r/freebsd/required-last.sh" --apply </dev/null >"$T/out" 2>&1; paste -sd' ' - <"$T/starts"; }
SVCS="sshd inetd ftpd rsyncd nfsd proftpd"
printf 'ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -l\n' >/etc/inetd.conf
printf 'inetd_enable="YES"\nsshd_enable="YES"\n' >/etc/rc.conf; touch "$T/run/inetd" "$T/run/sshd"
eq "ftpd is served by the running inetd: nothing is started" "" "$(last sshd ftpd)"
eq "and rc.conf does not switch it on" 0 "$(grep -c ftpd_enable /etc/rc.conf)"
rm "$T/run/inetd"; eq "inetd is down: it is started, not a second ftpd" "inetd" "$(last ftpd sshd)"
rm -f "$T/run/inetd" /etc/inetd.conf; echo 'proftpd_enable="YES"' >>/etc/rc.conf
eq "\"ftp\" is the daemon that is switched on" "proftpd" "$(last ftp)"
echo 'nfs_server_enable="NO"' >/etc/rc.conf.d/nfsd
eq "a switch in rc.conf.d/nfsd wins, so it is set there too" "nfsd 1" "$(last nfs) $(grep -c 'nfs_server_enable="YES"' /etc/rc.conf.d/nfsd)"
BLIND=rsyncd; echo 'rsyncd_enable="YES"' >>/etc/rc.conf; eq "no status command: no second copy" "" "$(last rsyncd)"
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$T/out" | head -2)"
echo "required-start: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
