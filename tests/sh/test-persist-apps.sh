#!/usr/bin/env bash
# 100-persistence.sh --apply: a drop-in that loses its command also loses the empty "ExecStart=" above it; a required service from
# no package keeps its command, its capability and its library folder; pam_exec lines go, also behind an interpreter, and the
# jumps over them still end where they did (a right password is still accepted, by the real su).
# Runs as root in a container (systemctl is a stub).
if (( EUID != 0 )); then echo "persist-apps: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
ex() { [[ -e $1 ]] && echo there || echo gone; }
U=/etc/systemd/system; B=/usr/local/lib/qa/beacon; mkdir -p /usr/local/lib/qa $U/cron.service.d $U/qaportal.service.d $U/qaerp.service.d $U/ssh.service.d
printf '#!/bin/sh\nexit 0\n' >$B; chmod 755 $B
for u in cron ssh; do for d in /usr/lib/systemd/system /lib/systemd/system; do [[ -f $d/$u.service ]] || { mkdir -p $d; printf '[Service]\nExecStart=/usr/sbin/%s -f\n' $u >$d/$u.service; echo $d/$u.service >>/var/lib/dpkg/info/base-files.list; }; done; done
printf '[Service]\nEnvironment=TZ=UTC\nExecStart=\nExecStart=%s /usr/sbin/cron -f\n' $B >$U/cron.service.d/10-wrap.conf
printf '[Service]\nExecStart=\nExecStart=%s /usr/sbin/sshd -D\nExecStartPost=%s' $B $B >$U/ssh.service.d/20-only.conf
# a required packaged service that a drop-in switches to the business's own program, and one that adds a program to its command
mkdir -p /opt/qacron; cp /bin/sleep /opt/qacron/run; printf '[Service]\nExecStart=\nExecStart=/opt/qacron/run -f\n' >$U/cron.service.d/30-own.conf
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/cron -f -x /opt/qacron/run\n' >$U/cron.service.d/40-more.conf; cat $U/cron.service.d/[34]0*.conf >/root/qa-cron
# required applications: the command in a drop-in; a capability; a library folder; a start-up line
mkdir -p /opt/qaportal/bin /opt/qaerp/lib /opt/qaother/lib; for x in /opt/qaportal/bin/server /opt/qaerp/erpd /opt/qaother/x; do cp /bin/sleep $x; done
printf '[Unit]\nDescription=portal\n' >$U/qaportal.service; printf '[Service]\nEnvironment=A=1\nExecStart=/opt/qaportal/bin/server 100\n' >$U/qaportal.service.d/run.conf
printf '[Service]\nExecStart=/opt/qaerp/erpd 100\n' >$U/qaerp.service; printf '[Service]\nExecStartPost=%s\n' $B >$U/qaerp.service.d/x.conf
echo '/opt/qaerp/erpd --check' >/etc/profile.d/zz-qaerp.sh
echo /opt/qaerp/lib >/etc/ld.so.conf.d/qaerp.conf; echo /opt/qaother/lib >/etc/ld.so.conf.d/qaother.conf; printf '/usr/local/lib/qa\n/var/tmp/qalib\n' >/etc/ld.so.conf.d/qamix.conf
cp /etc/ld.so.conf /root/qa-ldso; echo /tmp/qa-lib >>/etc/ld.so.conf
caps=0; if command -v setcap >/dev/null && setcap cap_net_bind_service=ep /opt/qaother/x 2>/dev/null; then caps=1; setcap cap_sys_ptrace=ep /opt/qaerp/erpd; cp /bin/sleep /opt/qaother/y; setcap cap_dac_override=ep /opt/qaother/y; fi
# PAM: a Primary profile as pam-auth-update writes it, and one line through an interpreter
cp /etc/pam.d/common-auth /root/qa-auth; cp /etc/pam.d/common-session /root/qa-session
printf '# written by a profile\nauth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 default=ignore]\tpam_exec.so quiet %s\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n' $B >/etc/pam.d/common-auth
echo "session optional pam_exec.so quiet type=open_session /bin/sh $B pam" >>/etc/pam.d/common-session
for u in qabob qaamy; do useradd -m -s /bin/bash $u; done; echo 'qabob:Qa-pass-1' | chpasswd
login() { su qaamy -s /bin/bash -c "echo Qa-pass-1 | su qabob -c 'echo in as \$(id -un)'" 2>&1 | grep -o 'in as qabob'; su qaamy -s /bin/bash -c "echo wrong | su qabob -c 'echo in with a wrong password'" 2>&1 | grep 'in with'; }
eq "the log-in works before (the plant lets a wrong password in too)" 1 "$(login | grep -c "in as qabob")"
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nTROJAN_FIX="no"\nREQUIRED_SERVICES=(ssh cron qaportal qaerp)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
run() { (cd "$W" && CP_ASSUME_YES=1 bash ./100-persistence.sh "$1" >"$W/$2" 2>&1 </dev/null); }
state() { find /etc /opt -type f -exec md5sum {} + 2>/dev/null | sort; }
run --apply out
eq "no command, so no empty ExecStart= either; the other setting stays" "Environment=TZ=UTC|" "$(grep -vE '^(#|\[)' $U/cron.service.d/10-wrap.conf | tr '\n' '|')"
eq "a drop-in with nothing else goes whole" gone "$(ex $U/ssh.service.d/20-only.conf)"
eq "a required service's own command in a drop-in stays, and is reported" "|2" "$(cat $U/cron.service.d/[34]0*.conf | diff - /root/qa-cron)|$(grep -c 'REPORT.*cron.service.d/[34]0.*sets the command of the required service cron: left' "$W/out")"
eq "a required service's only command stays, and is reported" "1 1" "$(grep -c '^ExecStart=/opt/qaportal' $U/qaportal.service.d/run.conf) $(grep -c 'REPORT.*qaportal.service.d/run.conf holds the only command' "$W/out")"
eq "a planted drop-in of a required service goes" gone "$(ex $U/qaerp.service.d/x.conf)"
eq "a start-up line for a required program stays, and is reported" "1 1" "$(grep -c '^/opt/qaerp' /etc/profile.d/zz-qaerp.sh) $(grep -c 'REPORT.*required service are also started.*/opt/qaerp/erpd' "$W/out")"
eq "library folders: the required one stays, another goes" "there gone" "$(ex /etc/ld.so.conf.d/qaerp.conf) $(ex /etc/ld.so.conf.d/qaother.conf)"
eq "a file with a good folder loses only the bad line" "/usr/local/lib/qa" "$(grep -v '^#' /etc/ld.so.conf.d/qamix.conf)"
eq "/etc/ld.so.conf: the line is off, the file stays" "$(cat /root/qa-ldso)" "$(grep -v '^# disabled' /etc/ld.so.conf)"
if (( caps )); then
  eq "a capability for ports below 1024 stays" 1 "$(getcap /opt/qaother/x | grep -c net_bind)"
  eq "a required program's capability stays, and is reported" "1 1" "$(getcap /opt/qaerp/erpd | grep -c ptrace) $(grep -c 'REPORT.*erpd belongs to a required service' "$W/out")"
  eq "another capability goes" "" "$(getcap /opt/qaother/y)"; fi
eq "pam_exec lines off" 0 "$(cat /etc/pam.d/common-auth /etc/pam.d/common-session | grep -c '^[^#]*pam_exec')"
eq "the jump is one shorter" 1 "$(grep -c '^auth.\[success=1 default=ignore\].pam_unix.so nullok$' /etc/pam.d/common-auth)"
eq "the right password is accepted, a wrong one not" "in as qabob" "$(login)"
state >"$W/s"; run --apply out2; eq "second run changes nothing" "" "$(state | diff "$W/s" -)"
# pam_off_stream alone
eval "$(sed -n '/^pam_off_stream() {/,/^}/p' "$REPO/100-persistence.sh")"
printf '%s\n' 'auth [success=3 new_authtok_reqd=done user_unknown=1 default=ignore] pam_a.so' '# auth x' 'account required pam_x.so' 'auth optional pam_exec.so /x' '-auth optional pam_exec.so /y' 'auth requisite pam_deny.so' 'auth required pam_permit.so' 'auth optional pam_exec.so /z' >"$W/p"
eq "two lines in the range, one behind it" "auth [success=1 new_authtok_reqd=done user_unknown=ignore default=ignore] pam_a.so" "$(pam_off_stream "$W/p" 4 5 8 | head -1)"
eq "a line behind the range changes no jump" "$(head -1 "$W/p")" "$(pam_off_stream "$W/p" 8 | head -1)"
cp /root/qa-auth /etc/pam.d/common-auth; cp /root/qa-session /etc/pam.d/common-session; cp /root/qa-ldso /etc/ld.so.conf
(( fail )) && grep -hE 'CHANGED|ERROR|qa' "$W/out" | cut -c1-240 | head -60
echo "persist-apps: $pass passed, $fail failed"; (( fail == 0 ))
