#!/usr/bin/env bash
# 100-persistence.sh: a cron line with exec -a "[...]" and a unit with ExecStart=@PROGRAM [name] run a program under a kernel
# thread's name, which hides it in ps. A program from no package: the cron line is commented out and the unit stopped,
# disabled and masked, each named in a red line, a copy kept; a packaged program is only reported, and a package's own
# entry stays. Runs as root in a container (stand-in systemctl).
if (( EUID != 0 )); then echo "kthread-names: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]] || { echo "run it in a container"; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/r"; mkdir -p "$W/stub" /etc/systemd/system /etc/cron.d
ln -s "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export QA_SYS="$W/sys" PATH="$W/stub:$PATH"
id office2 >/dev/null 2>&1 || useradd -m office2
printf '#!/bin/sh\nsleep 600\n' >/usr/local/sbin/.shopd; chmod 755 /usr/local/sbin/.shopd
printf '#!/bin/sh\nsleep 600\n' >/opt/office-agent; chmod 755 /opt/office-agent
cat >/etc/cron.d/office <<'E'
SHELL=/bin/bash
@reboot root exec -a "[kworker/0:1-events]" /usr/local/sbin/.shopd >/dev/null 2>&1
*/5 * * * * root /usr/bin/true
E
printf '%s\n' "@reboot bash -c 'exec -a [kthreadd] /usr/bin/sleep 600'" '15 3 * * * /usr/bin/true' | crontab -u office2 -
printf '[Unit]\nDescription=office sync\n[Service]\nExecStart=@/opt/office-agent [kworker/1:2-mm_percpu_wq]\n' >/etc/systemd/system/office-sync.service
printf '[Service]\nExecStart=@/usr/bin/sleep [kswapd0] 600\n' >/etc/systemd/system/office-wait.service
printf '#!/bin/sh\nsleep 600\n' >/usr/local/lib/office-journal; chmod 755 /usr/local/lib/office-journal
printf '[Service]\nExecStart=/bin/bash -c '"'"'exec -a "[kworker/2:1-events]" /usr/local/lib/office-journal'"'"'\n' >/etc/systemd/system/office-journal.service
systemctl enable office-sync.service office-wait.service office-journal.service >/dev/null; systemctl start office-sync.service
cp "$REPO/config.conf.example" "$W/r/config.conf"; printf 'FORENSICS_DONE="yes"\n' >>"$W/r/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
(cd "$W/r" && CP_ASSUME_YES=1 bash ./100-persistence.sh --apply </dev/null >"$W/out" 2>&1)
eq "cron line from no package commented out" 1 "$(grep -c '^# disabled by cp scripts: @reboot root exec -a "\[kworker/0:1-events\]" /usr/local/sbin/.shopd' /etc/cron.d/office)"
eq "the other cron lines stay" 2 "$(grep -cxE 'SHELL=/bin/bash|\*/5 \* \* \* \* root /usr/bin/true' /etc/cron.d/office)"
eq "a copy of the cron file is kept" 1 "$(ls "$CP_STATE_DIR"/cp-backup/*/etc/cron.d/office 2>/dev/null | wc -l)"
eq "a packaged program under such a name: the user's crontab only reported" 1 "$(crontab -u office2 -l 2>/dev/null | grep -c '^@reboot bash -c .exec -a \[kthreadd\] /usr/bin/sleep 600.$')"
eq "... in a REPORT line" 1 "$(grep -cE 'REPORT.*office2: line [0-9]+ runs the packaged /usr/bin/sleep under the kernel thread name \[kthreadd\]' "$W/out")"
eq "unit of a program from no package: gone, masked" "no yes" "$([[ -e /etc/systemd/system/office-sync.service && ! -L /etc/systemd/system/office-sync.service ]] && echo yes || echo no) $(ls "$QA_SYS"/masked/office-sync* >/dev/null 2>&1 && echo yes || echo no)"
eq "... and stopped" no "$([[ -e $QA_SYS/on/office-sync ]] && echo yes || echo no)"
eq "... a copy of the unit kept" 1 "$(ls "$CP_STATE_DIR"/cp-backup/*/etc/systemd/system/office-sync.service 2>/dev/null | wc -l)"
eq "unit whose shell runs exec -a [name] on a program from no package: gone, masked" "no 1" "$([[ -e /etc/systemd/system/office-journal.service && ! -L /etc/systemd/system/office-journal.service ]] && echo yes || echo no) $(compgen -G "$QA_SYS/masked/office-journal*" | wc -l)"
eq "unit of a packaged program: kept, only reported" "1 1" "$(ls /etc/systemd/system/office-wait.service | wc -l) $(grep -c 'REPORT.*office-wait.service runs the packaged /usr/bin/sleep' "$W/out")"
eq "one red line for each entry that went" 3 "$(grep -c 'disguised as a kernel worker so that ps hides it' "$W/out")"
(cd "$W/r" && CP_TS=qa2 CP_ASSUME_YES=1 bash ./100-persistence.sh --apply </dev/null >"$W/out2" 2>&1)
eq "second run: nothing more to take out" 0 "$(grep -cE 'CHANGED.*(line\(s\) that start|stop, disable and mask)' "$W/out2")"
(( fail )) && grep -A12 "as a kernel worker ==" "$W/out"
rm -f /etc/cron.d/office /usr/local/sbin/.shopd /opt/office-agent /usr/local/lib/office-journal /etc/systemd/system/office-*.service; crontab -u office2 -r 2>/dev/null
echo "kthread-names: $pass passed, $fail failed"; (( fail == 0 ))
