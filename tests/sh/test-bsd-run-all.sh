#!/usr/bin/env bash
# freebsd/run-all.sh from start to end on a stand-in FreeBSD: what it says about FORENSICS_DONE before the APPLY question,
# the last start of a required service whose first start failed, the end summary, and a module that dies.
# Also 10-users.sh with two UID 0 accounts on neighbouring lines. Runs as root in a container.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=fake-freebsd.inc
. "$REPO/tests/sh/fake-freebsd.inc"
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/r"; cd "$W/r/freebsd" || exit 1
useradd -m anna; useradd -m bob 2>/dev/null
conf() { { printf 'AUTHORIZED_ADMINS=(anna)\nAUTHORIZED_USERS=(bob)\nCURRENT_USER="anna"\nFREEBSD_UPDATE="no"\nPKG_UPGRADE="no"\n'; printf '%s\n' "$@"; } >config.conf; }
rm -f 60-software.sh 70-media.sh 110-apps-desktop.sh 120-updates.sh; rcd sshd syslogd ntpd
echo 'sshd_enable="YES"' >/etc/rc.conf

# ---------- the promise before the question ----------
says() { conf "$1"; echo no | bash ./run-all.sh --apply 2>&1 | grep -oE 'WILL be removed|will NOT be removed'; }
for v in 'FORENSICS_DONE="yes"' 'FORENSICS_DONE=yes' "FORENSICS_DONE='yes'" 'FORENSICS_DONE="YES"  # done' 'export FORENSICS_DONE=yes' $'FORENSICS_DONE="no"\nFORENSICS_DONE="yes"'; do
  eq "the gate is open: $v" "WILL be removed" "$(says "$v")"; done
for v in 'FORENSICS_DONE="no"' '# FORENSICS_DONE="yes"' 'X=1' $'FORENSICS_DONE="yes"\nFORENSICS_DONE="no"' 'FORENSICS_DONE="yes, all"'; do
  eq "the gate is shut: $v" "will NOT be removed" "$(says "$v")"; done

# ---------- a service whose first start fails ----------
conf 'FORENSICS_DONE="yes"' 'REQUIRED_SERVICES=(sshd)'
echo key >/etc/ssh/ssh_host_rsa_key; chmod 666 /etc/ssh/ssh_host_rsa_key
printf '#!/usr/bin/env bash\nexit 3\n' >115-dies.sh
H='$6$aa$bbbbbbbbbbbbbbbbbbbbbbbbbbbb'
{ printf "root:$H:0:0::0:0:C:/root:/bin/sh\ntoor:*:0:0::0:0:B:/root:\n"; for u in svcadm sysop netop; do echo "$u:$H:0:0::0:0:x:/nonexistent:/bin/sh"; done; printf 'anna:*:1000:1000::0:0:A:/home/anna:/bin/sh\nbob:*:1001:1001::0:0:B:/home/bob:/bin/sh\n'; } >/etc/master.passwd
echo APPLY | CP_ASSUME_YES=1 CP_TS=run timeout 100 bash ./run-all.sh --apply >"$W/out" 2>&1
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "module 50 could not start sshd" 1 "$(grep -c 'FAILED: enable and start required service sshd' "$W/out")"
eq "sshd runs at the end" yes "$([[ -e /tmp/.svc/sshd ]] && echo yes || echo no)"
eq "a module that dies is an [ERROR] in the log" 1 "$(grep -c '\[RUN-ALL\] \[ERROR\] module 115-dies.sh exited with status 3' /root/cp-log-run.txt)"
eq "every extra UID 0 account went in one run" "root toor " "$(awk -F: '$3==0{printf $1" "}' /etc/master.passwd)"
rm -f 115-dies.sh /tmp/.svc/sshd; touch /tmp/.nostart.sshd
echo APPLY | CP_ASSUME_YES=1 CP_TS=run2 timeout 100 bash ./run-all.sh --apply >"$W/out2" 2>&1
eq "a service that stays down is in the end summary" 1 "$(sed -n '/Check these against the README/,$p' "$W/out2" | grep -c 'required service sshd is not running')"
rm -f /tmp/.nostart.sshd; touch /tmp/.svc/sshd
bash ./required-last.sh --apply >"$W/out3" 2>&1
eq "nothing to do when all run" "1 0" "$(grep -c 'every required service is enabled and running' "$W/out3") $(grep -c CHANGED "$W/out3")"
rm -f /tmp/.svc/sshd; bash ./required-last.sh --audit >"$W/out4" 2>&1
eq "an audit starts nothing" "no" "$([[ -e /tmp/.svc/sshd ]] && echo yes || echo no)"
touch /tmp/.nostatus.sshd; : >/tmp/.starts; bash ./required-last.sh --apply >"$W/out7" 2>&1
eq "a script without a status command is not started again" "0 1 0" "$(grep -c . /tmp/.starts) $(grep -c 'no status command' "$W/out7") $(grep -c 'enabled and running' "$W/out7")"
rm -f /tmp/.nostatus.sshd

# ---------- the package's sshd ----------
mkdir -p /usr/local/sbin /usr/local/etc/ssh; touch /usr/local/etc/ssh/sshd_config; printf '#!/bin/sh\n' | tee /usr/local/sbin/sshd /usr/local/etc/rc.d/openssh >/dev/null; chmod 755 /usr/local/sbin/sshd /usr/local/etc/rc.d/openssh
printf 'openssh_enable="YES"\n' >/etc/rc.conf; rm -f /tmp/.svc/*
bash ./required-last.sh --apply >"$W/out5" 2>&1
eq "the package's sshd is started, not the base one" "openssh" "$(ls /tmp/.svc)"
CP_ASSUME_YES=1 bash ./50-services.sh --apply >"$W/out6" 2>&1
eq "50-services.sh leaves the base sshd off" "0 no" "$(grep -c '^sshd_enable' /etc/rc.conf) $([[ -e /tmp/.svc/sshd ]] && echo yes || echo no)"

echo "bsd-run-all: $pass passed, $fail failed"
(( fail == 0 ))
