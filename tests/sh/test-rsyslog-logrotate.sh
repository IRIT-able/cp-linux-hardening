#!/usr/bin/env bash
# 50-services.sh: rsyslog create modes, control-character escaping and RSYSLOG_ALLOWED_SENDERS (rsyslogd -N1 checks the
# result); 100-persistence.sh: a packaged logrotate file's postrotate command that runs a program from no package.
# Runs as root in a container with rsyslog and logrotate installed.
if (( EUID != 0 )); then echo "rsyslog-logrotate: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v rsyslogd >/dev/null && [[ -f /etc/logrotate.d/rsyslog ]] || { echo "rsyslog-logrotate: rsyslog/logrotate not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
R=/etc/rsyslog.d/40-qa.conf
printf '%s\n' '$ModLoad imtcp' '$InputTCPServerRun 5514' '$AllowedSender TCP, 0.0.0.0/0' '$EscapeControlCharactersOnReceive off' \
  '$FileCreateMode 0666' '$DirCreateMode 0777' 'action(type="omfile" file="/var/log/qa/all.log" fileCreateMode="0644" dirCreateMode="0775")' >$R
H=/opt/qa-hook; mkdir -p $H; printf '#!/bin/sh\nexit 0\n' >$H/sync; chmod +x $H/sync
L=/etc/logrotate.d/rsyslog; B=/root/qa-logrotate-rsyslog; cp -a $L $B; sed -i '0,/postrotate/{s|postrotate|postrotate\n\t\t/opt/qa-hook/sync >/dev/null 2>\&1|}' $L
G=/etc/logrotate.d/qa-site; printf '%s\n' '/var/log/qa/*.log {' '  weekly' '  rotate 8' '  postrotate' '    /opt/qa-hook/sync --all' '    /usr/bin/true' '  endscript' '}' >$G
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(rsyslog)\nRSYSLOG_ALLOWED_SENDERS="TCP, 127.0.0.1, 192.0.2.0/25"\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
has() { grep -cxF -- "$2" "$1"; }
eq "AllowedSender set" 1 "$(has $R '$AllowedSender TCP, 127.0.0.1, 192.0.2.0/25')"
eq "escaping on" 1 "$(has $R '$EscapeControlCharactersOnReceive on')"
eq "FileCreateMode 0640" 1 "$(has $R '$FileCreateMode 0640')"
eq "DirCreateMode 0755" 1 "$(has $R '$DirCreateMode 0755')"
eq "action modes" 1 "$(grep -c 'fileCreateMode="0640" dirCreateMode="0755"' $R)"
eq "TCP input kept" 1 "$(has $R '$InputTCPServerRun 5514')"
eq "rsyslogd -N1 accepts the result" 0 "$(rsyslogd -N1 >/dev/null 2>&1; echo $?)"
(cd "$W" && yes | bash ./100-persistence.sh --apply >"$W/out2" 2>&1)
eq "site rsyslog file kept" 1 "$(test -f $R && echo 1)"
eq "site logrotate file kept" 1 "$(test -f $G && echo 1)"
eq "its hook line commented out" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package):.*/opt/qa-hook/sync --all' $G)"
eq "its packaged command kept" 1 "$(grep -cx '    /usr/bin/true' $G)"
eq "its log entry kept" 1 "$(grep -c '^/var/log/qa/\*.log {' $G)"
eq "postrotate hook commented out" 1 "$(grep -c '^# disabled by cp scripts (runs a program from no package):.*/opt/qa-hook/sync' $L)"
eq "stock rotate script kept" "$(grep -c '^[^#]*rsyslog-rotate' $B)" "$(grep -c '^[^#]*rsyslog-rotate' $L)"
eq "log file lines kept" "$(grep -c '^/var/log' $B)" "$(grep -c '^/var/log' $L)"
mv $B $L; rm -f -- $R $G $H/sync; rmdir -- $H
echo "rsyslog-logrotate: $pass passed, $fail failed"; (( fail == 0 ))
