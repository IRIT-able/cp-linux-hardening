#!/usr/bin/env bash
# freebsd/tests/test-ssh-forwarding.sh - the forwarding part and the certificate part of freebsd/30-ssh.sh, with sshd's values as
# stand-ins. Offline. Usage: bash freebsd/tests/test-ssh-forwarding.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; M="$HERE/../30-ssh.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; export CP_STATE_DIR=$T
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
FW=$(awk '/^if \[\[ \$\{SSH_FORWARDING:-no\}/ {p=1} p {print} p && /^fi$/ {exit}' "$M")
on() { [[ ${!1,,} != no ]]; }; service() { return 1; }; pkg_installed() { [[ $INST == "$1" ]]; }
fw() { # -> the settings that are wanted off (or on), and the number of warnings
  OUT=""; W=0; want() { OUT+="$1 "; }; info() { :; }; end_warn() { W=$((W+1)); }
  effective() { case $1 in x11forwarding) echo "$X11" ;; allowtcpforwarding) echo "$TCP" ;; *) echo no ;; esac; }
  eval "$FW"; echo "$(tr ' ' '\n' <<<"$OUT" | grep -E 'Tcp|Open|Listen|Disable' | sort | paste -sd, -) $W"; }
INST="" X11=no TCP=yes REQUIRED_SERVICES=(sshd) REQUIRED_PACKAGES=() INSTALL_PACKAGES=()
eq "all forwarding off" "AllowTcpForwarding,DisableForwarding,PermitListen,PermitOpen 0" "$(fw)"
eq "SSH_EXTRA=no with X11 on: no DisableForwarding" "AllowTcpForwarding,PermitListen,PermitOpen 0" "$(SSH_EXTRA=no X11=yes fw)"
eq "a required X2Go keeps its ports" " 1" "$(REQUIRED_SERVICES=(sshd x2goserver); fw)"
eq "... and a server that has them off already is named" " 2" "$(REQUIRED_PACKAGES=(x2goserver); TCP=no fw)"
eq "X2Go that is only installed is named" "AllowTcpForwarding,DisableForwarding,PermitListen,PermitOpen 1" "$(INST=x2goserver fw)"
eq "SSH_FORWARDING=yes leaves everything" " 0" "$(SSH_FORWARDING=yes fw)"

CE=$(awk '/^section "Certificates and forced commands/ {p=1} /^section "Other values in effect/ {exit} p {print}' "$M"); eval "$(grep '^ssh_active_lines()' "$M")"
printf '# TrustedUserCAKeys /x\nTrustedUserCAKeys /etc/ssh/ca.pub\r\nAuthorizedPrincipalsFile none\nMatch User files\n  ForceCommand internal-sftp\nMatch User x\n  forcecommand=/usr/local/bin/menu\n' >"$T/c"
R=""; SSHF=("$T/c"); section() { :; }; ok() { R+="ok"; }; report() { R+="R:$*|"; }; end_warn() { R+="W:$*|"; }
eval "$CE"; eq "the CA and the program are named, internal-sftp is not" "1 1 2" "$(grep -o 'W:[^|]*ca.pub' <<<"$R" | wc -l | tr -d ' ') $(grep -o 'R:[^|]*local/bin/menu' <<<"$R" | wc -l | tr -d ' ') $(tr -cd '|' <<<"$R" | wc -c | tr -d ' ')"
echo 'Port 22' >"$T/c"; R=""; eval "$CE"; eq "nothing there" ok "$R"
echo "ssh-forwarding: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
