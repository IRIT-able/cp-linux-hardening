#!/usr/bin/env bash
# freebsd/tests/test-sysctl-more.sh - freebsd/90-sysctl.sh: net.inet.ip.check_interface is wanted at 1, and the boot
# loader's hw.mds_disable is raised to 3 when it is 0 or unset while a value of 1-3 is kept.
# Usage: bash freebsd/tests/test-sysctl-more.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; M=$HERE/../90-sysctl.sh
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
eq "check_interface wanted 1" 1 "$(grep -cE '^[[:space:]]*want net\.inet\.ip\.check_interface 1 ' "$M")"
eval "$(sed -n '/^lwant() {/,/^}/p' "$M")"
MDS=$(grep -E '^\[\[ \$\(ldr_get hw\.mds_disable\)' "$M")
eq "the mds line is there" 1 "$([[ -n $MDS ]] && echo 1)"
mds() { # $1 loader value ("" for unset) -> prints what was set, or "kept"
  CUR=$1 SET=kept LOADER_FIX=yes
  ldr_get() { [[ $1 == hw.mds_disable ]] && echo "$CUR"; }; ldr_set() { SET="$1=$2"; }
  ok() { :; }; report() { SET="report"; }; fix() { shift; "$@"; }
  eval "$MDS"; echo "$SET"
}
eq "unset is raised to 3" "hw.mds_disable=3" "$(mds "")"
eq "0 is raised to 3" "hw.mds_disable=3" "$(mds 0)"
eq "1 is kept" kept "$(mds 1)"
eq "3 is kept" kept "$(mds 3)"
eq "LOADER_FIX=no only reports" report "$(CUR=0; LOADER_FIX=no; ldr_get() { echo 0; }; report() { echo report; }; ok() { :; }; fix() { echo fixed; }; eval "$MDS")"
PTI=$(grep -E '^\[\[ \$\(ldr_get vm\.pmap\.pti\)' "$M")
pti() { CUR=$1 SET=kept LOADER_FIX=yes; ldr_get() { [[ $1 == vm.pmap.pti ]] && echo "$CUR"; }; ldr_set() { SET="$1=$2"; }
  ok() { :; }; report() { SET=report; }; fix() { shift; "$@"; }; eval "$PTI"; echo "$SET"; }
eq "the pti line is there" 1 "$([[ -n $PTI ]] && echo 1)"
eq "pti 0 is turned on" "vm.pmap.pti=1" "$(pti 0)"
eq "pti unset stays unset (the kernel decides)" kept "$(pti "")"
eq "pti 1 is kept" kept "$(pti 1)"
# IP forwarding: a required VPN server or jails keep it, a planted one goes
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; export CP_STATE_DIR=$T CP_LOCALETC=$T/etc; mkdir -p "$T/etc/openvpn"
. "$HERE/../lib/common.sh"; . "$HERE/../lib/services.sh"; . "$HERE/../lib/kernel.sh"
FW=$(awk '/^  if \[\[ \$\{ALLOW_IP_FORWARD,,\} == yes/ {p=1} p {print} p && /^  fi$/ {exit}' "$M")
fwd() { # required service, forwarding now, ALLOW_IP_FORWARD -> what is wanted off, warnings
  ( REQUIRED_SERVICES=(sshd $1); REQUIRED_PACKAGES=(); ON=$2 ALLOW_IP_FORWARD=$3 O="" W=0 RC_HARDEN=yes; sysctl() { [[ $2 == net.inet.ip.forwarding ]] && echo "$ON"; }
    rc_get() { [[ $1 == pf_rules ]] && echo "$T/pf.conf"; }; rc_get_for() { :; }; want() { [[ $1 == net.inet.ip.forwarding ]] && O+="off"; }; skip() { O+=skip; }; end_warn() { W=$((W+1)); }; eval "$FW"; echo "$O $W" ); }
: >"$T/pf.conf"
eq "a router nobody asked for" "off 0" "$(fwd nginx 1 no)"; eq "jails" " 1" "$(fwd jail 1 no)"; eq "jails, forwarding is off" "off 0" "$(fwd jail 0 no)"
eq "\"off\" switches it off all the same" "off 0" "$(fwd jail 1 off)"; eq "\"yes\"" "skip 0" "$(fwd nginx 1 yes)"
echo 'client' >"$T/etc/openvpn/a.conf"; eq "an OpenVPN client" "off 0" "$(fwd openvpn 1 no)"; echo 'server 10.8.0.0 255.255.255.0' >"$T/etc/openvpn/a.conf"; eq "an OpenVPN server" " 1" "$(fwd openvpn 1 no)"
echo 'nat on em0 from 10.0.0.0/24 to any -> (em0)' >"$T/pf.conf"; eq "translation in pf.conf is named" "off 1" "$(fwd nginx 1 no)"
# rc.conf's log_in_vain: set to 1 unless it is 1 or 2; RC_HARDEN=no only reports
LIV=$(awk '/^  liv=\$\(rc_get log_in_vain\)/ {p=1} p {print} p && /^  fi$/ {exit}' "$M")
eq "the log_in_vain block is there" 1 "$([[ -n $LIV ]] && echo 1)"
liv() { ( CUR=$1 RC_HARDEN=$2 O=kept; rc_get() { [[ $1 == log_in_vain ]] && echo "$CUR"; }; rc_set() { O="$1=$2"; }
  fix() { shift; "$@"; }; report() { O=report; }; eval "$LIV"; echo "$O" ); }
eq "unset is set to 1" "log_in_vain=1" "$(liv "" yes)"; eq "0 is set to 1" "log_in_vain=1" "$(liv 0 yes)"
eq "1 is kept" kept "$(liv 1 yes)"; eq "2 is kept" kept "$(liv 2 yes)"; eq "RC_HARDEN=no only reports" report "$(liv 0 no)"
echo "sysctl-more: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
