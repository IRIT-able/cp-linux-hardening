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

echo "inetd: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
