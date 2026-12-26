#!/usr/bin/env bash
# freebsd/lib/services.sh, start_required: a required lpd that does not run gets the spool folders that /etc/printcap
# names and that are missing ("chkprintcap -d"), before it is started; what was made, or could not be, is reported.
# Runs on Linux with the FreeBSD stand-in (root, in a container).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
(( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "freebsd-lpd-spool: needs root - tests/run-tests.sh runs it in a container"; exit 0; }
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh"
printf '#!/bin/sh\n' >/etc/rc.d/lpd; chmod 755 /etc/rc.d/lpd
printf '# old:sd=/var/spool/sample-old\nlp|local:\\\n\t:sd=/var/spool/sample-lp:\\\n\t:lp=/dev/lpt0:\nrack|Rack A:\\\n\t:rm=printer.example.org:sd=/var/spool/sample-rack:\n' >/etc/printcap
mk() { bsd_sh chkprintcap "echo chkprintcap \"\$@\" >>$W/calls; $1"; }
conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'CURRENT_USER="anna"' 'REQUIRED_SERVICES=(sshd lpd)' "$@"; }
rm -rf /var/spool/sample-*; mkdir -p /var/spool/sample-lp; rm -f "$W/svc/lpd"
mk 'mkdir -p /var/spool/sample-rack'; conf; bsd_run 50-services apply
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "chkprintcap -d ran before lpd started" "yes" "$(awk '/^chkprintcap -d/{c=NR} /service lpd start/{s=NR} END{print (c && s && c < s) ? "yes" : "no"}' "$W/calls")"
eq "the missing folder is made and reported" 1 "$(grep -c 'made the missing spool folder /var/spool/sample-rack' "$W/out")"
eq "a folder that was there is not reported" 0 "$(grep -c 'sample-lp' "$W/out")"
eq "a commented entry is not read" 0 "$(grep -c 'sample-old' "$W/out")"
# chkprintcap cannot make it: reported as such
rm -rf /var/spool/sample-rack; rm -f "$W/svc/lpd"; : >"$W/calls"; mk 'true'; conf; bsd_run 50-services apply
eq "a folder it could not make is reported" 1 "$(grep -c 'sample-rack of a queue in /etc/printcap is missing, and chkprintcap -d did not make it' "$W/out")"
# lpd runs: chkprintcap is not called
mkdir -p /var/spool/sample-rack; rmdir /var/spool/sample-rack; touch "$W/svc/lpd"; : >"$W/calls"; conf; bsd_run 50-services apply
eq "a running lpd is left alone" 0 "$(grep -c '^chkprintcap' "$W/calls")"
echo "freebsd-lpd-spool: $pass passed, $fail failed"; (( fail == 0 ))
