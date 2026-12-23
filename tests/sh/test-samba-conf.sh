#!/usr/bin/env bash
# Offline: smb_fix_stream of 110-apps-desktop.sh (SMB1, guests, masks, programs from no package, wide links, LanMan,
# NTLMv1, restrict anonymous, server signing). Run: bash tests/sh/test-samba-conf.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^  smb_bad_progs\(\) \{/ {on=1} on {print} on && /^  }$/ {exit}' "$REPO/110-apps-desktop.sh")"
eval "$(awk '/^  smb_fix_stream\(\) \{/ {on=1} on {print} on && /^  }$/ {exit}' "$REPO/110-apps-desktop.sh")"
declare -F smb_fix_stream >/dev/null || { echo "FAIL smb_fix_stream not found"; exit 1; }
mkdir -p "$T/bin"; printf '#!/bin/sh\n' >"$T/bin/stamp"; printf '#!/bin/sh\n' >"$T/bin/packaged"
is_pkg_file() { [[ $1 == "$T/bin/packaged" ]]; }
cat >"$T/smb.conf" <<C
[global]
   workgroup = HALL
   map to guest = bad user
   lanman auth = yes
   ntlm auth = yes
   server signing = disabled
   username map script = $T/bin/stamp %u
   add user script = $T/bin/packaged %u
[ledgers]
   path = /srv/ledgers
   root preexec = $T/bin/stamp ledger
   preexec = /no/such/program
   wide links = yes
   create mask = 0666
[drop]
   path = /srv/drop
   guest ok = yes
C
SAMBA_GUEST_SHARES=(); SAMBA_SIGNING="mandatory"
out=$(smb_fix_stream "$T/smb.conf")
has() { grep -qF -- "$2" <<<"$out" && eq "$1" yes yes || eq "$1" "a line '$2'" "none"; }
hasnt() { grep -qF -- "$2" <<<"$out" && eq "$1" "no line '$2'" "found" || eq "$1" yes yes; }
has "username map script from no package disabled" "# disabled by cp scripts (program from no package):    username map script"
has "root preexec from no package disabled" "# disabled by cp scripts (program from no package):    root preexec"
has "packaged add user script kept" "   add user script = $T/bin/packaged %u"
has "missing program left alone" "   preexec = /no/such/program"
has "wide links off" "   wide links = no"
has "lanman off" "   lanman auth = no"
has "ntlmv1 off" "   ntlm auth = ntlmv2-only"
has "signing as the README says" "   server signing = mandatory"
has "restrict anonymous added to global" "   restrict anonymous = 2"
has "guest share closed" "   guest ok = no"
has "create mask without others-write" "   create mask = 0664"
eq "restrict anonymous lands in [global]" "[global]" "$(awk '/^\[/ {s=$0} /restrict anonymous = 2/ {print s}' <<<"$out")"
SAMBA_GUEST_SHARES=(drop); SAMBA_SIGNING=""
out=$(smb_fix_stream "$T/smb.conf")
hasnt "with a guest share, no restrict anonymous" "restrict anonymous"
has "signing left alone when SAMBA_SIGNING is empty" "   server signing = disabled"
has "README guest share keeps guests" "   guest ok = yes"
echo "samba-conf: $pass passed, $fail failed"; (( fail == 0 ))
