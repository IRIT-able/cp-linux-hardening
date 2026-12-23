#!/usr/bin/env bash
# Offline: smb_fix_stream (110-apps-desktop.sh), taken out of the module. Run: bash tests/sh/test-samba.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
sed -n '/^  smb_bad_progs() {/,/^  }/p; /^  smb_is_dc() {/,/^  }/p; /^  smb_fix_stream() {/,/^  }/p' "$REPO/110-apps-desktop.sh" > "$T/f.sh"; . "$T/f.sh"
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
printf '[global]\n   server min protocol = NT1\n   usershare allow guests = yes\n   map to guest = bad user\n[vet]\n   path = /srv/x\n   guest ok = yes\n   read only = no\n[drop]\n   guest ok = yes\n' > "$T/smb.conf"
SAMBA_GUEST_SHARES=(); out=$(smb_fix_stream "$T/smb.conf")
eq "SMB1 off" "server min protocol = SMB2" "$(grep -o 'server min protocol.*' <<<"$out")"
eq "usershare guests off" "usershare allow guests = no" "$(grep -o 'usershare allow guests.*' <<<"$out")"
eq "map to guest never" "map to guest = never" "$(grep -o 'map to guest.*' <<<"$out")"
eq "share guest off" "2" "$(grep -c 'guest ok = no' <<<"$out")"
eq "read only kept" "read only = no" "$(grep -o 'read only.*' <<<"$out")"
SAMBA_GUEST_SHARES=(drop); out=$(smb_fix_stream "$T/smb.conf")
eq "guest share kept" "1" "$(grep -c 'guest ok = yes' <<<"$out")"
eq "usershare guests kept with a guest share" "usershare allow guests = yes" "$(grep -o 'usershare allow guests.*' <<<"$out")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
