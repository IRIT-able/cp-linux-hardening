#!/usr/bin/env bash
# freebsd/tests/test-bsd-gaps-2.sh - periodic reports mailed off the machine go back to root (PERIODIC_MAIL_KEEP
# keeps them), login.conf's nologin goes back to /var/run/nologin, net.inet.ip.portrange.randomized and the 32-bit PIE
# ASLR loader tunable are wanted, and HostbasedUsesNameFromPacketOnly no is set on FreeBSD and Linux (sshd -t accepts it
# when an sshd is installed).
# Usage: bash freebsd/tests/test-bsd-gaps-2.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; B=$HERE/..
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
eq "portrange.randomized wanted 1" 1 "$(grep -cE '^[[:space:]]*want net\.inet\.ip\.portrange\.randomized 1 ' "$B/90-sysctl.sh")"
eq "32-bit PIE ASLR in the loader weak-value list" 1 "$(grep -c 'kern.elf32.aslr.pie_enable=1' "$B/90-sysctl.sh")"
eq "HostbasedUsesNameFromPacketOnly no on FreeBSD" 1 "$(grep -cE '^[[:space:]]*want HostbasedUsesNameFromPacketOnly no ' "$B/30-ssh.sh")"
eq "HostbasedUsesNameFromPacketOnly no on Linux" 1 "$(grep -cE '^[[:space:]]*want HostbasedUsesNameFromPacketOnly no ' "$B/../30-ssh.sh")"
# periodic: the loop body of 120-updates.sh, with periodic_get / periodic_set stubbed
LOOP=$(awk '/^for k in daily_output daily_status_security_output weekly_output monthly_output; do$/ {p=1} p {print} p && /^done$/ {exit}' "$B/120-updates.sh")
per() { # $1 daily_output value -> what was set
  V=$1 SET=""
  periodic_get() { [[ $1 == daily_output ]] && echo "$V"; }; periodic_set() { SET+="$1=$2;"; }; sh_get() { return 1; }
  info() { :; }; report() { :; }; fix() { shift; "$@"; }
  eval "$LOOP"; echo "$SET"
}
eq "an outside address goes back to root" "daily_output=root;" "$(per daily@reports.example)"
eq "root is left" "" "$(per root)"
eq "a file path is left" "" "$(per /var/log/daily.log)"
eq "PERIODIC_MAIL_KEEP=yes keeps it" "" "$(PERIODIC_MAIL_KEEP=yes per daily@reports.example)"
# login.conf nologin: the lines of 20-passwords-pam.sh, with logincap_get / logincap_set stubbed
NL=$(awk '/^  cur=\$\(logincap_get "\$LC" default nologin\)$/ {p=1} p {print} p && /^  else report "login.conf nologin/ {exit}' "$B/20-passwords-pam.sh")
nl() { CUR=$1 SET=""; logincap_get() { echo "$CUR"; }; logincap_set() { SET="$3=$4"; }; on() { [[ ${!1:-yes} != no ]]; }
  ok() { :; }; report() { SET=report; }; fix() { shift; "$@"; }; LC=/x; eval "$NL"; echo "$SET"; }
eq "a moved nologin file goes back" "nologin=/var/run/nologin" "$(nl /var/tmp/.qa-nologin)"
eq "the stock path is left" "" "$(nl /var/run/nologin)"
eq "unset is left" "" "$(nl "")"
eq "LOGIN_CONF_FIX=no only reports" report "$(LOGIN_CONF_FIX=no nl /var/tmp/.qa-nologin)"
if SSHD=$(command -v sshd) && { [[ -d /run/sshd ]] || mkdir -p /run/sshd 2>/dev/null; }; then
  T=$(mktemp -d); ssh-keygen -q -t ed25519 -N '' -f "$T/h" </dev/null
  printf 'HostKey %s\nHostbasedUsesNameFromPacketOnly no\n' "$T/h" >"$T/c"
  eq "sshd accepts HostbasedUsesNameFromPacketOnly no" 0 "$("$SSHD" -t -f "$T/c" >/dev/null 2>&1; echo $?)"; rm -rf "$T"
fi
echo "bsd-gaps-2: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
