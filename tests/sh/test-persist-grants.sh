#!/usr/bin/env bash
# 100-persistence.sh: a tmpfiles.d rule from no package that opens a mode to other accounts at every boot ("z /etc/shadow
# 0644", a root-run script 0777) loses those lines, while a sticky shared folder, a mode only the owner group gets and a
# folder in /tmp stay; a polkit .pkla from no package that gives an account that is no authorized administrator (or a
# plain group) actions without a password is removed, one for an administrator or the sudo group stays. HOOK_FIX=no only
# reports. A second run changes nothing. Root in a container.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) || { echo "persist-grants: needs root (container), skipped"; exit 0; }
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "persist-grants: only in a container"; exit 0; }
for u in qaboss qabob; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf '%s\n' 'FORENSICS_DONE="yes"' 'TROJAN_FIX="no"' 'AUTHORIZED_ADMINS=(qaboss)' 'AUTHORIZED_USERS=(qabob)' 'CURRENT_USER="qaboss"' "$@"; } >"$W/config.conf"; }
TF=/etc/tmpfiles.d/qa-open.conf; PK=/etc/polkit-1/localauthority/50-local.d
plant() {
  mkdir -p /etc/tmpfiles.d "$PK"
  printf 'z /etc/shadow 0644 root shadow -\nz /usr/local/sbin/qa-job 0777 root root -\nd /srv/qa-drop 1777 root root -\nd /srv/qa-share 0770 root qabob -\nd /tmp/qa-x 0777 root root -\n' >"$TF"
  printf '[qa kiosk]\nIdentity=unix-user:qabob\nAction=*\nResultAny=no\nResultInactive=no\nResultActive=yes\n' >"$PK/46-qa-kiosk.pkla"
  printf '[qa group]\nIdentity=unix-group:qastaff\nAction=org.freedesktop.login1.*\nResultActive=yes\n' >"$PK/47-qa-staff.pkla"
  printf '[qa admin]\nIdentity=unix-user:qaboss;unix-group:sudo\nAction=org.freedesktop.packagekit.*\nResultActive=yes\n' >"$PK/48-qa-admin.pkla"
}
run() { (cd "$W" && CP_ASSUME_YES=1 bash ./100-persistence.sh "$1" >"$W/out" 2>&1 </dev/null); }
plant; cfg 'HOOK_FIX="no"'; run --apply
eq "with HOOK_FIX=no the files stay and are named" "5|3|1|2" "$(grep -vc '^#' "$TF")|$(ls "$PK" | wc -l)|$(grep -c 'opens a file to other accounts at every boot' "$W/out")|$(grep -cE 'polkit rule .*(qabob|group qastaff) do' "$W/out")"
cfg; run --audit; eq "audit changes nothing" "0|3" "$(grep -c '^# disabled' "$TF")|$(ls "$PK" | wc -l)"
run --apply
eq "the lines that open shadow and a root-run script are commented out" 2 "$(grep -c '^# disabled by cp scripts (opens a mode to others): z /' "$TF")"
eq "a sticky folder, a group-only folder and /tmp stay" 3 "$(grep -cE '^d /(srv/qa-drop 1777|srv/qa-share 0770|tmp/qa-x 0777) ' "$TF")"
eq "the grants to a plain account and a plain group are gone" "0|0" "$(ls "$PK"/46-qa-kiosk.pkla 2>/dev/null | wc -l)|$(ls "$PK"/47-qa-staff.pkla 2>/dev/null | wc -l)"
eq "the administrators' grant stays" 1 "$(ls "$PK"/48-qa-admin.pkla 2>/dev/null | wc -l)"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/out")"
cp -p "$TF" "$W/tf1"; run --apply; eq "a second run changes nothing" "|1" "$(diff "$W/tf1" "$TF")|$(ls "$PK" | wc -l)"
# a rule the README names (HOOK_KEEP) stays, the others still go
rm -f "$PK"/4[678]-qa-*.pkla; plant; cfg "HOOK_KEEP=($PK/47-qa-staff.pkla $TF)"; run --apply
eq "HOOK_KEEP keeps the files it names, the other grant goes" "0|0|1|1" "$(grep -c '^# disabled' "$TF")|$(ls "$PK"/46-qa-kiosk.pkla 2>/dev/null | wc -l)|$(ls "$PK"/47-qa-staff.pkla 2>/dev/null | wc -l)|$(grep -c '47-qa-staff.pkla .*kept, the README names it' "$W/out")"
rm -f "$TF" "$PK"/4[678]-qa-*.pkla; rm -rf "$W"
echo "persist-grants: $pass passed, $fail failed"; (( fail == 0 ))
