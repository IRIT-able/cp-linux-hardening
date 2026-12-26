#!/usr/bin/env bash
# freebsd/50-services.sh, CUPS settings: cupsd.conf and cups-files.conf in /usr/local/etc/cups get the same values as on
# Linux (cups_want); SystemGroup becomes wheel unless another group holds a README administrator; cupsd must come back
# after the restart, or both files are put back. Runs on Linux with the FreeBSD stand-in (root, in a container).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "freebsd-cups: needs root - tests/run-tests.sh runs it in a container"; exit 0; }
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "olaf:$H:1002:1002::0:0:Olaf:/home/olaf:/bin/sh"
grep -q '^printdesk:' /etc/group || echo 'printdesk:*:2001:olaf' >>/etc/group
grep -q '^operator:' /etc/group || echo 'operator:*:5:' >>/etc/group
D=/usr/local/etc/cups; mkdir -p $D /usr/local/etc/rc.d; printf '#!/bin/sh\n' >/usr/local/etc/rc.d/cupsd; chmod 755 /usr/local/etc/rc.d/cupsd
plant() { printf 'LogLevel none\nServerTokens Full\nDefaultEncryption Never\nPort 631\n<Location />\n  Order allow,deny\n</Location>\n' >$D/cupsd.conf
  printf 'SystemGroup wheel %s\nFileDevice Yes\nSandboxing Relaxed\nLogFilePerm 0666\n' "$1" >$D/cups-files.conf; touch "$W/svc/cupsd"; }
conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(olaf)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd cupsd)' "$@"; }
plant operator; conf; bsd_run 50-services apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "cupsd.conf values" "warn ProductOnly IfRequested" "$(awk '$1=="LogLevel"{a=$2} $1=="ServerTokens"{b=$2} $1=="DefaultEncryption"{c=$2} END{print a, b, c}' $D/cupsd.conf)"
eq "the Location block is untouched" 3 "$(grep -cE '^<Location />|^  Order allow,deny|^</Location>' $D/cupsd.conf)"
eq "cups-files.conf values" "wheel No strict 0640" "$(awk '$1=="SystemGroup"{$1=""; a=substr($0,2)} $1=="FileDevice"{b=$2} $1=="Sandboxing"{c=$2} $1=="LogFilePerm"{d=$2} END{print a, b, c, d}' $D/cups-files.conf)"
eq "restarted, still running" "yes yes" "$(grep -q 'service cupsd restart' "$W/calls" && echo yes) $([[ -e $W/svc/cupsd ]] && echo yes)"
s=$(cat $D/cupsd.conf $D/cups-files.conf); bsd_run 50-services apply; eq "a second run changes nothing" "$s" "$(cat $D/cupsd.conf $D/cups-files.conf)"
# a group that holds one of the README's administrators stays, and is reported
plant printdesk; conf 'AUTHORIZED_ADMINS=(anna olaf)' 'AUTHORIZED_USERS=()'; bsd_run 50-services apply
eq "a group holding an admin stays" "SystemGroup wheel printdesk" "$(grep '^SystemGroup' $D/cups-files.conf)"
eq "... and is reported" 1 "$(grep -c 'SystemGroup keeps printdesk' "$W/out")"
# cupsd does not come back: both files are put back
plant operator; conf; s=$(cat $D/cupsd.conf $D/cups-files.conf); touch "$W/norestart"; bsd_run 50-services apply; rm -f "$W/norestart"
eq "cupsd down after the edit: the old files are back" "$s" "$(cat $D/cupsd.conf $D/cups-files.conf)"
rm -rf "$W" $D /usr/local/etc/rc.d/cupsd
echo "freebsd-cups: $pass passed, $fail failed"; (( fail == 0 ))
