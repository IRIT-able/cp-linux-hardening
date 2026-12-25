#!/usr/bin/env bash
# auditd: auditd_conf_stream (lib/common.sh) puts back the settings that let records be lost (write_logs, flush,
# num_logs, max_log_file_action, the IGNORE actions, log_group, plugin_dir), keeps log_file and stricter values, and
# leaves Debian's stock auditd.conf alone. As root with auditd installed, 50-services.sh edits the real file and turns
# off a plugins.d entry whose program is from no package, while the package's plugin files stay byte for byte.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null
T=$(mktemp)
printf '%s\n' 'log_file = /var/log/audit/audit.log' 'write_logs = no' 'log_group = users' 'flush = NONE' 'num_logs = 1' \
  'max_log_file_action = IGNORE' 'space_left_action = IGNORE' 'admin_space_left_action = IGNORE' 'disk_full_action = IGNORE' \
  'disk_error_action = IGNORE' 'local_events = no' 'log_format = NOLOG' 'plugin_dir = /var/tmp/.p' '# write_logs = no' >"$T"
v() { auditd_conf_stream "$T" | awk -F' *= *' -v k="$1" '$1 == k {print $2}'; }
eq "write_logs" yes "$(v write_logs)"; eq "flush" INCREMENTAL_ASYNC "$(v flush)"; eq "num_logs" 5 "$(v num_logs)"
eq "max_log_file_action" ROTATE "$(v max_log_file_action)"; eq "space_left_action" SYSLOG "$(v space_left_action)"
eq "admin_space_left_action" SUSPEND "$(v admin_space_left_action)"; eq "disk_full_action" SUSPEND "$(v disk_full_action)"
eq "disk_error_action" SUSPEND "$(v disk_error_action)"; eq "log_group" adm "$(v log_group)"; eq "plugin_dir" /etc/audit/plugins.d "$(v plugin_dir)"
eq "local_events" yes "$(v local_events)"; eq "log_format" ENRICHED "$(v log_format)"
eq "log_file kept" /var/log/audit/audit.log "$(v log_file)"
eq "comment kept" 1 "$(auditd_conf_stream "$T" | grep -cx '# write_logs = no')"
printf '%s\n' 'num_logs = 10' 'max_log_file_action = KEEP_LOGS' 'disk_full_action = HALT' 'space_left_action = EMAIL' 'log_group = root' 'flush = SYNC' >"$T"
eq "stricter values kept" 0 "$(cmp -s <(auditd_conf_stream "$T") "$T"; echo $?)"
printf '%s\n' 'log_format = RAW' 'admin_space_left_action = SYSLOG' 'disk_full_action = ROTATE' 'disk_error_action = SYSLOG' >"$T"
eq "actions that go on writing are kept" "" "$(diff <(auditd_conf_stream "$T") "$T")"
rm -f "$T"
if (( EUID == 0 )) && [[ -f /etc/audit/auditd.conf ]]; then
  C=/etc/audit/auditd.conf
  eq "Debian's stock file unchanged" 0 "$(cmp -s <(auditd_conf_stream "$C") "$C"; echo $?)"
  cp -a $C /root/qa-auditd.conf; cp -a /etc/audit/plugins.d/syslog.conf /root/qa-syslog.conf
  sed -i -E 's/^write_logs = .*/write_logs = no/; s/^flush = .*/flush = NONE/; s/^num_logs = .*/num_logs = 0/; s/^disk_full_action = .*/disk_full_action = IGNORE/' $C
  mkdir -p /usr/local/sbin; printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/sbin/qa-tap; chmod 755 /usr/local/sbin/qa-tap
  printf 'active = yes\ndirection = out\npath = /usr/local/sbin/qa-tap\ntype = always\nformat = string\n' >/etc/audit/plugins.d/qa-tap.conf
  # A program of the scoring engine is never touched.
  mkdir -p /opt/CyberPatriot; cp /usr/local/sbin/qa-tap /opt/CyberPatriot/qa-tap
  sed 's|^path = .*|path = /opt/CyberPatriot/qa-tap|' /etc/audit/plugins.d/qa-tap.conf >/etc/audit/plugins.d/qa-score.conf
  sed -i 's/^local_events = .*/local_events = no/; s/^log_format = .*/log_format = NOLOG/' $C
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | timeout 900 bash ./50-services.sh --apply >"$W/out50" 2>&1)
  eq "real file back to Debian's values" 0 "$(cmp -s $C /root/qa-auditd.conf; echo $?)"
  eq "plugin from no package off" 1 "$(grep -cx 'active = no' /etc/audit/plugins.d/qa-tap.conf)"
  eq "the scoring engine's plugin untouched" 1 "$(grep -cx 'active = yes' /etc/audit/plugins.d/qa-score.conf)"
  rm -rf /etc/audit/plugins.d/qa-score.conf /opt/CyberPatriot
  eq "the package's syslog plugin untouched" 0 "$(cmp -s /etc/audit/plugins.d/syslog.conf /root/qa-syslog.conf; echo $?)"
  cp -a /root/qa-auditd.conf $C; rm -f /etc/audit/plugins.d/qa-tap.conf /usr/local/sbin/qa-tap
fi
echo "auditd-conf: $pass passed, $fail failed"; (( fail == 0 ))
