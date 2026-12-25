#!/usr/bin/env bash
# freebsd/tests/test-inetd.sh - offline tests of freebsd/lib/inetd.sh. Usage: [AWK_BIN=original-awk] bash freebsd/tests/test-inetd.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR
trap 'rm -rf "$CP_STATE_DIR"' EXIT
. "$HERE/../lib/common.sh"
. "$HERE/../lib/inetd.sh"
. "$HERE/../lib/services.sh"
[[ -n ${AWK_BIN:-} ]] && { awk() { command "$AWK_BIN" "$@"; }; echo "awk: $AWK_BIN"; }   # original-awk: the awk FreeBSD ships
T=$CP_STATE_DIR
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
active() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }

printf '%s\n' '# inetd.conf' \
  $'ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -l' \
  $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -w -s /' \
  $'imap4\tstream\ttcp\tnowait\troot\t'"$T"$'/helper\thelper' \
  $'#telnet\tstream\ttcp\tnowait\troot\t/usr/libexec/telnetd\ttelnetd' >"$T/inetd.conf"
: >"$T/helper"; chmod 755 "$T/helper"
is_pkg_file() { [[ $1 != "$T/helper" ]]; }
pkg_files_ready() { return 0; }

eq "unowned program found" " $T/helper " "$(inetd_unowned "$T/inetd.conf")"
INETD_KEEP=(tftp); INETD_TFTP_DIR=$T/tftpboot; TFTP_UPLOADS=no; mkdir "$T/tftpboot"
inetd_rewrite "$T/inetd.conf" "$(inetd_unowned "$T/inetd.conf")" >"$T/out"
eq "only tftp stays, locked and logging" $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -s '"$T/tftpboot -l" "$(active "$T/out")"
eq "unowned program line marked" 1 "$(grep -c '^# disabled by cp scripts (program from no package): imap4' "$T/out")"
eq "comments kept" 1 "$(grep -c '^#telnet' "$T/out")"

INETD_KEEP=()
inetd_rewrite "$T/inetd.conf" "$(inetd_unowned "$T/inetd.conf")" >"$T/out2"
eq "empty INETD_KEEP: ftp stays, helper goes" 2 "$(active "$T/out2" | wc -l | tr -d ' ')"
inetd_rewrite "$T/out" " " >"$T/out3"
eq "second run changes nothing" "" "$(diff "$T/out" "$T/out3")"

INETD_KEEP=(tftp); TFTP_UPLOADS=yes
printf '%s\n' $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -l -w -s /srv/tftp' >"$T/i2"
eq "uploads allowed keep -w and the folder" $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -l -w -s /srv/tftp' "$(inetd_rewrite "$T/i2" " ")"


# INETD_FLAGS: exact options for a kept service
INETD_KEEP=(ftp); INETD_FLAGS=("ftp=-l -l -h"); TFTP_UPLOADS=no
printf '%s\n' $'ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -R -l' $'login\tstream\ttcp\tnowait\troot\t/usr/libexec/rlogind\trlogind' >"$T/i3"
eq "INETD_FLAGS sets the options, other services off" $'ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -l -l -h' "$(inetd_rewrite "$T/i3" " " | grep -v '^#')"
INETD_FLAGS=()

# ftpchroot: a / folder after a name is dropped
printf '%s\n' '# users locked in' '@crew /' 'guest /var/ftp' 'olly' >"$T/ftpchroot"
eq "ftpchroot / dropped, other folders kept" '# users locked in|@crew|guest /var/ftp|olly' "$(ftpchroot_stream "$T/ftpchroot" | paste -sd'|' -)"

# exports: -maproot=root goes; with NFS_EXPORTS only the README's folders stay
printf '%s\n' '# NFS' '/srv/loomdata -ro -mapall=nobody -network 192.0.2.0/25' '/srv/shared -maproot=root' \
  '/usr/home -alldirs -maproot=0 198.51.100.4' '/srv/pub -ro' >"$T/exports"
NFS_EXPORTS=(); NFS_MAPROOT_KEEP=no
eq "exports: maproot root lines go, others stay" \
  '# NFS|/srv/loomdata -ro -mapall=nobody -network 192.0.2.0/25|# disabled by cp scripts (root on the client keeps root rights): /srv/shared -maproot=root|# disabled by cp scripts (root on the client keeps root rights): /usr/home -alldirs -maproot=0 198.51.100.4|/srv/pub -ro' \
  "$(exports_stream "$T/exports" | paste -sd'|' -)"
NFS_EXPORTS=(/srv/loomdata/)
eq "exports: only the README folder stays" \
  '/srv/loomdata -ro -mapall=nobody -network 192.0.2.0/25|# disabled by cp scripts (a folder the README does not export): /srv/pub -ro' \
  "$(exports_stream "$T/exports" | grep -v 'root rights' | grep -v '^# NFS' | paste -sd'|' -)"
NFS_EXPORTS=(/srv/shared /usr/home)
eq "exports: a README share with -maproot=root stays, as -maproot=nobody" 1 "$(exports_stream "$T/exports" | grep -cx '/srv/shared -maproot=nobody')"
eq "exports: -maproot=0 on a README share becomes -maproot=nobody" 1 "$(exports_stream "$T/exports" | grep -cx '/usr/home -alldirs -maproot=nobody 198.51.100.4')"
eq "exports: no README share is commented out" 0 "$(exports_stream "$T/exports" | grep -cE '^# disabled.*(/srv/shared|/usr/home)')"
NFS_EXPORTS=(); NFS_MAPROOT_KEEP=yes
eq "exports: NFS_MAPROOT_KEEP keeps the root line" 1 "$(exports_stream "$T/exports" | grep -c '^/srv/shared -maproot=root$')"
NFS_MAPROOT_KEEP=no

# several folders on one line, joined options, quoted users, -mapall, a value after a blank, a continued line
line() { printf '%s\n' "$1" >"$T/e1"; exports_stream "$T/e1"; }
NFS_EXPORTS=(/srv/data)
eq "exports: the README folder of a shared line stays" '/srv/data -ro -network 10.0.0.0/24' "$(line '/srv/data /srv/tools -ro -network 10.0.0.0/24')"
eq "exports: ... with the other folder first and root mapped" '/srv/data -alldirs,maproot=nobody 192.0.2.5' "$(line '/srv/tools /srv/data -alldirs,maproot=root 192.0.2.5')"
eq "exports: none of the folders is the README's" '# disabled by cp scripts (a folder the README does not export): /srv/a /srv/b -ro' "$(line '/srv/a /srv/b -ro')"
for o in -mapall=root -mapall=0:0 '-maproot="root"' -maproot=root:wheel -root=root '-maproot root'; do
  w=${o#-}; w=${w%%[= ]*}; s='='; [[ $o == *' '* ]] && s=' '
  eq "exports: $o on a README share" "/srv/data -$w${s}nobody 192.0.2.5" "$(line "/srv/data $o 192.0.2.5")"
  NFS_EXPORTS=(); eq "exports: $o elsewhere" 1 "$(line "/srv/x $o 192.0.2.5" | grep -c '^# disabled.*root rights')"; NFS_EXPORTS=(/srv/data)
done
eq "exports: -mapall=nobody, V4 and options with no user stay" '/srv/data -alldirs,quiet,ro -mapall=nobody|V4: /srv -sec=sys -network 192.0.2.0/24' "$(printf '%s\n' '/srv/data -alldirs,quiet,ro -mapall=nobody' 'V4: /srv -sec=sys -network 192.0.2.0/24' >"$T/e2"; exports_stream "$T/e2" | paste -sd'|' -)"
printf '%s\n' '/srv/x -ro \' '  -maproot=root 192.0.2.5' '/srv/data -ro \' '  192.0.2.6' >"$T/e3"
eq "exports: a continued line is one line" 1,2 "$(exports_stream "$T/e3" | grep -c '^# disabled.*maproot=root 192'),$(exports_stream "$T/e3" | tail -2 | grep -cE '^/srv/data -ro .$|^  192.0.2.6$')"
NFS_EXPORTS=()
eq "exports: second run changes nothing" "" "$(exports_stream "$T/e3" >"$T/e4"; exports_stream "$T/e4" | diff "$T/e4" -)"
# folders with a blank, quoted or with a backslash
NFS_EXPORTS=("/srv/team files" /srv/data)
eq "exports: a quoted README folder stays" '"/srv/team files" -ro 192.0.2.5' "$(line '"/srv/team files" -ro 192.0.2.5')"
eq "exports: ... with a backslash, root mapped, another folder" '/srv/team\ files -maproot=nobody 192.0.2.5' "$(line '/srv/team\ files /srv/x -maproot=root 192.0.2.5')"
eq "exports: ... written with \\040" '/srv/team\040files -ro' "$(line '/srv/team\040files -ro')"
printf '%s\n' '/srv/data -ro \  ' '  -maproot=root 192.0.2.5' >"$T/e5"
eq "exports: blanks after the backslash" '/srv/data -ro -maproot=nobody 192.0.2.5' "$(exports_stream "$T/e5")"
eq "exports: a quoted folder that is not the README's" 1 "$(line '"/srv/team" -ro' | grep -c '^# disabled.*does not export')"
# NFS is required and the config names no folder: no share is taken away
NFS_EXPORTS=(); REQUIRED_SERVICES=(nfsd)
eq "exports: required NFS, no folder named" "/srv/x -mapall=nobody 192.0.2.5" "$(line '/srv/x -mapall=root 192.0.2.5')"
printf '%s\n' '# !!! DO NOT EDIT' '/tank/a -mapall=root 192.0.2.5' '/tank/b -ro' >"$T/zfs"
eq "zfs shares mapped to root" '/tank/a -mapall=root 192.0.2.5' "$(exports_root_lines "$T/zfs")"
REQUIRED_SERVICES=()

# tftpd(8) options, read as getopt does
INETD_KEEP=(tftp); INETD_FLAGS=(); TFTP_UPLOADS=no
tf() { printf 'tftp\tdgram\tudp\twait\troot\t%s\ttftpd %s\n' "${2:-/usr/libexec/tftpd}" "$1" >"$T/i4"; inetd_rewrite "$T/i4" " " | sed 's/.*\ttftpd *//'; }
S=$T/tftpboot
eq "tftpd: -c (a folder per client address) stays" "-l -c -s $S" "$(tf "-l -c -s $S")"
eq "tftpd: -lw" "-l -s $S" "$(tf "-lw -s $S")"
eq "tftpd: -W" "-l -s $S" "$(tf "-l -W -s $S")"
eq "tftpd: -u root, -S kept" "-lS -s $S" "$(tf "-lS -w -u root -s $S")"
eq "tftpd: -lws / in one word" "-l -s $S" "$(tf "-lws /")"
eq "tftpd: another user, umask, -s attached" "-l -u nobody -U 027 -s /srv/t" "$(tf "-l -w -u nobody -U027 -s/srv/t")"
eq "tftpd: folders after the options, no -s: not locked elsewhere" "/srv/fw -l" "$(tf "/srv/fw" | awk '{print $2, $1}')"
eq "tftpd: uploads allowed" "-lW -s /srv/t" "$(TFTP_UPLOADS=yes; tf "-lW -s /srv/t")"
eq "in.tftpd has other options: no -l, -c off" "-s /srv/t" "$(tf "-c -s /srv/t" /usr/local/libexec/in.tftpd)"
INETD_TFTP_DIR=$T/none
eq "tftpd: not locked into a folder that does not exist" "-l -s /" "$(tf "-l -w -s /")"
eq "folders of the tftp lines" "/|-|/srv/t" "$(for o in '-l -s /' -l '-ls /srv/t'; do tf "$o" >/dev/null; inetd_tftp_dirs "$T/i4"; done | paste -sd'|' -)"
INETD_TFTP_DIR=$T/tftpboot

# two INETD_FLAGS entries (the awk FreeBSD ships refuses a newline in -v)
INETD_KEEP=(ftp tftp); INETD_FLAGS=("ftp=-l -l -h" "tftp=-l -s /srv/tftp")
printf '%s\n' $'ftp\tstream\ttcp\tnowait\troot\t/usr/libexec/ftpd\tftpd -R' $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -w' $'login\tstream\ttcp\tnowait\troot\t/usr/libexec/rlogind\trlogind' >"$T/i5"
eq "two INETD_FLAGS entries" "ftpd -l -l -h|tftpd -l -s /srv/tftp" "$(inetd_rewrite "$T/i5" " " | grep -v '^#' | cut -f7 | paste -sd'|' -)"
eq "... and the other line goes" 1 "$(inetd_rewrite "$T/i5" " " | grep -c '^# disabled.*login')"
INETD_KEEP=(); INETD_FLAGS=()

# which inetd services a required service means
svc_running() { [[ $1 == sshd ]]; }
printf '%s\n' $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -l' $'ssh\tstream\ttcp\tnowait\troot\t/usr/sbin/sshd\tsshd -i' $'#finger\tstream\ttcp\tnowait\tnobody\t/usr/libexec/fingerd\tfingerd' $'daytime\tstream\ttcp\tnowait\troot\tinternal' >"$T/i6"
for r in tftpd tftp tftpd.service; do REQUIRED_SERVICES=(sshd "$r"); eq "required $r is the tftp line" tftp "$(inetd_required "$T/i6")"; done
REQUIRED_SERVICES=(sshd fingerd); eq "a commented line serves nobody, sshd runs itself" "" "$(inetd_required "$T/i6")"
REQUIRED_SERVICES=()

# "ftp" without vsftpd is the FTP daemon that is on; a daemon inetd stands in for is not started as well
svc_exists() { [[ $1 == ftpd || $1 == inetd ]]; }; svc_enabled() { return 1; }; svc_running() { [[ $1 == ftpd ]]; }
REQUIRED_SERVICES=(ftp); required_expand; eq "required ftp is the running ftpd" ftpd "${REQUIRED_SERVICES[*]}"
svc_running() { [[ $1 == inetd ]]; }; REQUIRED_SERVICES=(ftp); required_expand; eq "... and stays as it is when none is on" ftp "${REQUIRED_SERVICES[*]}"
REQUIRED_SERVICES=()

# syslog pipes: a program name counts where a command starts
for c in '/usr/bin/nc 192.0.2.9 514' '/bin/sh -c "nc 192.0.2.9 514"' '/bin/sh -c "while read l; do /usr/bin/curl -d x http://192.0.2.9/; done"' '/bin/sh -c "cat | telnet 192.0.2.9 25"'; do
  eq "pipe to another machine: $c" "it sends the messages to another machine" "$(syslog_pipe_why "$c")"; done
for c in '/usr/bin/grep -v telnet >>/var/log/other' '/usr/bin/nc 127.0.0.1 514' '/usr/bin/curl -d @- http://[::1]:8080/' '/usr/bin/nc -U /var/run/feed.sock' '/usr/bin/fgrep curl'; do
  eq "pipe that stays: $c" "" "$(syslog_pipe_why "$c")"; done

# another system's root folder: a jail, a base folder jails share, a Linux system; a plain folder is none
for d in jail/etc/rc.d base/libexec lin/etc plain/etc; do mkdir -p "$T/o/$d"; done
for d in jail base lin plain; do mkdir -p "$T/o/$d/bin" "$T/o/$d/usr/bin"; : >"$T/o/$d/bin/sh"; chmod 755 "$T/o/$d/bin/sh"; done
: >"$T/o/base/libexec/ld-elf.so.1"; : >"$T/o/lin/etc/os-release"
eq "other system roots" "jail base lin" "$(for d in jail base lin plain; do other_root "$T/o/$d/usr/bin/su" && echo $d; done | paste -sd' ' -)"

# a base system installed from distribution sets: base files are in no package
is_pkg_file() { return 1; }; is_pkgbase() { return 1; }; BASE_DIRS=("$T/libexec"); mkdir "$T/libexec"
base_ref_mtime() { echo 1700000000; }; file_mtime() { command stat -c %Y "$1" 2>/dev/null || command stat -f %m "$1"; }
touch -d 2023-11-14 "$T/libexec/tftpd"; : >"$T/libexec/new"; : >"$T/x"
printf 'tftp dgram udp wait root %s tftpd -l\nnew stream tcp nowait root %s new\nx stream tcp nowait root %s x\n' "$T/libexec/tftpd" "$T/libexec/new" "$T/x" >"$T/i7"
eq "no base packages: only the program outside the base folders is unowned" " $T/x " "$(inetd_unowned "$T/i7")"
eq "no base packages: a newer file in a base folder is only reported" " $T/libexec/new " "$(inetd_unsure "$T/i7")"
is_pkgbase() { return 0; }
eq "base packages: a file from no package is unowned" 3 "$(inetd_unowned "$T/i7" | wc -w | tr -d ' ')"

echo "inetd: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
