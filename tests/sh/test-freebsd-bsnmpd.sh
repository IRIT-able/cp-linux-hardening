#!/usr/bin/env bash
# freebsd/110-apps-desktop.sh, bsnmpd (/etc/snmpd.config): the write community line and a module from no package are
# commented out, the file gets mode 600, "public" and an outside trap host are only reported; bsnmpd must still run after
# the restart, or the old file comes back. A bsnmpd nobody enabled is left alone.
# Runs on Linux with the FreeBSD stand-in (root, in a container: tests/run-tests.sh).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "freebsd-bsnmpd: needs root - tests/run-tests.sh runs it in a container"; exit 0; }
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh"
SC=/etc/snmpd.config; mkdir -p /usr/local/lib/qa /etc/rc.d
printf '#!/bin/sh\n' >/etc/rc.d/bsnmpd; chmod 755 /etc/rc.d/bsnmpd
printf 'ELF stand-in\n' >/usr/local/lib/qa/snmp_extra.so
plant() { cat >$SC <<'C'
location := "Rack A"
traphost := 203.0.113.40
trapport := 162
read := "public"
write := "rewrite-me"
begemotSnmpdCommunityString.0.1 = $(read)
begemotSnmpdCommunityString.0.2 = $(write)
#begemotSnmpdCommunityString.0.3 = $(write)
begemotSnmpdPortStatus.0.0.0.0.161 = 1
begemotSnmpdModulePath."mibII" = "/usr/lib/snmp_mibII.so"
begemotSnmpdModulePath."extra" = "/usr/local/lib/qa/snmp_extra.so"
C
chmod 644 $SC; touch "$W/svc/bsnmpd"; }
conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=()' 'CURRENT_USER="anna"' "$@"; }
plant; conf 'REQUIRED_SERVICES=(sshd bsnmpd)'; bsd_run 110-apps-desktop apply; c=$(grep -v '^#' $SC)
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "write community off" 0 "$(grep -c 'CommunityString.0.2' <<<"$c")"
eq "the read community stays" 1 "$(grep -c 'CommunityString.0.1' <<<"$c")"
eq "module from no package off, the base one stays" "0 1" "$(grep -c 'snmp_extra' <<<"$c") $(grep -c 'snmp_mibII' <<<"$c")"
eq "public and the outside trap host reported" 2 "$(grep -cE 'everybody tries first|outside machine' "$W/out")"
eq "the read community and trap host are not changed" 2 "$(grep -cE '^(read := "public"|traphost := 203.0.113.40)$' $SC)"
eq "mode 600" 600 "$(stat -c %a $SC)"
eq "restarted, still running" "yes yes" "$(grep -q 'service bsnmpd restart' "$W/calls" && echo yes) $([[ -e $W/svc/bsnmpd ]] && echo yes)"
s=$(cat $SC); bsd_run 110-apps-desktop apply; eq "a second run changes nothing" "$s" "$(cat $SC)"
plant; conf 'REQUIRED_SERVICES=(sshd bsnmpd)' 'SNMP_WRITE="yes"'; bsd_run 110-apps-desktop apply
eq "SNMP_WRITE=yes keeps the write community" 1 "$(grep -c '^begemotSnmpdCommunityString.0.2' $SC)"
plant; conf 'REQUIRED_SERVICES=(sshd bsnmpd)'; s=$(cat $SC); touch "$W/norestart"; bsd_run 110-apps-desktop apply; rm -f "$W/norestart"
eq "bsnmpd down after the edit: the old file is back" "$s" "$(cat $SC)"
plant; rm -f "$W/svc/bsnmpd"; conf 'REQUIRED_SERVICES=(sshd)'; s=$(cat $SC); bsd_run 110-apps-desktop apply
eq "a bsnmpd nobody enabled is left alone" "$s" "$(cat $SC)"
rm -rf "$W" /usr/local/lib/qa; rm -f $SC /etc/rc.d/bsnmpd
echo "freebsd-bsnmpd: $pass passed, $fail failed"; (( fail == 0 ))
