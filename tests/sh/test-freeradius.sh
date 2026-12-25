#!/usr/bin/env bash
# 50-services.sh: FreeRADIUS - auth_badpass/auth_goodpass no, auth yes, reject_delay 0 -> 1, max_attributes 0 -> 200,
# eap tls_min_version 1.0 -> 1.2, DEFAULT Auth-Type := Accept commented out with its reply lines, clients.conf 640,
# freeradius -C accepting the result, the old files back when it does not. Runs as root with freeradius installed.
if (( EUID != 0 )); then echo "freeradius: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v freeradius >/dev/null || { echo "freeradius: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
RD=/etc/freeradius/3.0; cp -a $RD /root/qa-radius
sed -i -E 's/^([[:space:]]*)auth_badpass = no/\1auth_badpass = yes/; s/^([[:space:]]*)auth_goodpass = no/\1auth_goodpass = yes/; s/^([[:space:]]*)reject_delay = 1/\1reject_delay = 0/; s/^([[:space:]]*)max_attributes = 200/\1max_attributes = 0/' $RD/radiusd.conf
sed -i -E 's/^([[:space:]]*)tls_min_version = "1.2"/\1tls_min_version = "1.0"/' $RD/mods-available/eap
U=$(readlink -f $RD/users); printf 'DEFAULT\tAuth-Type := Accept\n\tReply-Message = "hi"\n\nqa-user\tCleartext-Password := "Qa-Secret-77"\n' >>"$U"
chmod 644 $RD/clients.conf
eq "freeradius -C accepts the planted set-up" 0 "$(freeradius -C >/dev/null 2>&1; echo $?)"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
v() { act $RD/radiusd.conf | awk -v k="$1" '$1 == k && $2 == "=" { print $3 }' | tail -1; }
eq "auth_badpass no" no "$(v auth_badpass)"
eq "auth_goodpass no" no "$(v auth_goodpass)"
eq "reject_delay 1" 1 "$(v reject_delay)"
eq "max_attributes 200" 200 "$(v max_attributes)"
eq "eap TLS 1.2" 1 "$(act $RD/mods-available/eap | grep -c 'tls_min_version = "1.2"')"
eq "DEFAULT Accept commented" 0 "$(act "$U" | grep -c 'Auth-Type := Accept')"
eq "its reply line commented" 0 "$(act "$U" | grep -c 'Reply-Message = "hi"')"
eq "a real account stays" 1 "$(act "$U" | grep -c '^qa-user')"
eq "the account is reported" 1 "$(grep -c 'qa-user.*(hidden)' "$W/out")"
eq "the password is not printed" 0 "$(grep -c 'Qa-Secret-77' "$W/out")"
eq "clients.conf 640" 640 "$(stat -c %a $RD/clients.conf)"
eq "freeradius -C accepts the result" 0 "$(freeradius -C >/dev/null 2>&1; echo $?)"
eq "second run: nothing left" 1 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'FreeRADIUS: no passwords logged')"
# An entry for one device stays; "=" and an included file count; eap linked in from elsewhere is changed there.
U=$(readlink -f $RD/users); mkdir -p /srv/qa-radius; cat >>"$U" <<'C'
DEFAULT Calling-Station-Id == "00-11-22-33-44-55", Auth-Type := Accept
	Reply-Message = "printer"

$INCLUDE qa-staff
C
printf 'DEFAULT Auth-Type = Accept # helpdesk\n\tReply-Message = "all"\n' >"$(dirname "$U")/qa-staff"; chown freerad: "$(dirname "$U")/qa-staff"
sed -E 's/^([[:space:]]*)tls_min_version = .*/\1tls_min_version = "1.0"/' $RD/mods-available/eap >/srv/qa-radius/eap.conf; chown -R freerad: /srv/qa-radius; ln -sfn /srv/qa-radius/eap.conf $RD/mods-enabled/eap
eq "freeradius -C accepts it" 0 "$(freeradius -C >/dev/null 2>&1; echo $?)"
(cd "$W" && CP_TS=qa3 yes | bash ./50-services.sh --apply >"$W/out3" 2>&1)
eq "the device entry stays and is reported" "1 1" "$(act "$U" | grep -c '^DEFAULT Calling-Station-Id') $(grep -c 'without a password: DEFAULT Calling-Station-Id' "$W/out3")"
eq "the included entry goes, with its reply line" 0 "$(act "$(dirname "$U")/qa-staff" | wc -l)"
eq "eap outside the folder: TLS 1.2, still a link" "1 /srv/qa-radius/eap.conf" "$(grep -c '^[[:space:]]*tls_min_version = "1.2"' /srv/qa-radius/eap.conf) $(readlink $RD/mods-enabled/eap)"
printf '\tauth = no\n\tbogus_qa {\n' >>$RD/radiusd.conf; cp -a $RD/radiusd.conf $W/before
(cd "$W" && CP_TS=qa2 yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when freeradius -C refuses" 1 "$(cmp -s $RD/radiusd.conf $W/before && echo 1)"
rm -rf /srv/qa-radius $RD; cp -a /root/qa-radius $RD
echo "freeradius: $pass passed, $fail failed"; (( fail == 0 ))
