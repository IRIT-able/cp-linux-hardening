#!/usr/bin/env bash
# freebsd/tests/test-inetd.sh - offline tests of freebsd/lib/inetd.sh. Usage: bash freebsd/tests/test-inetd.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR
trap 'rm -rf "$CP_STATE_DIR"' EXIT
. "$HERE/../lib/common.sh"
. "$HERE/../lib/inetd.sh"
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

eq "unowned program found" " $T/helper " "$(inetd_unowned "$T/inetd.conf")"
INETD_KEEP=(tftp); INETD_TFTP_DIR=/tftpboot; TFTP_UPLOADS=no
inetd_rewrite "$T/inetd.conf" "$(inetd_unowned "$T/inetd.conf")" >"$T/out"
eq "only tftp stays, locked and logging" $'tftp\tdgram\tudp\twait\troot\t/usr/libexec/tftpd\ttftpd -s /tftpboot -l' "$(active "$T/out")"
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

echo "inetd: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
