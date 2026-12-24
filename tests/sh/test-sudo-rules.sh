#!/usr/bin/env bash
# Offline: sudo_rule_escape, sudo_weak_default, sudo_drop_default_stream (10-users.sh sudoers checks).
# Run: bash tests/sh/test-sudo-rules.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eq "pager for everyone" "/usr/bin/less" "$(sudo_rule_escape 'ALL ALL=(root) NOPASSWD: /usr/bin/less /var/log/tides/*')"
eq "editor for a group, second command" "/usr/bin/vim" "$(sudo_rule_escape '%quayside ALL=(ALL) /usr/bin/systemctl-status, /usr/bin/vim /etc/quay.conf')"
eq "interpreter with a version" "/usr/bin/python3.11" "$(sudo_rule_escape '%crew ALL=(root) /usr/bin/python3.11 /opt/x.py')"
eq "safe command for everyone" "" "$(sudo_rule_escape 'ALL ALL=(root) /usr/sbin/service-report')"
eq "log rotation for a group (its scripts run as root)" "/usr/sbin/logrotate" "$(sudo_rule_escape '%rota ALL=(root) /usr/sbin/logrotate -f /etc/logrotate.conf')"
eq "packet capture for everyone (-z runs a command)" "/usr/bin/tcpdump" "$(sudo_rule_escape 'ALL ALL=(root) NOPASSWD: /usr/bin/tcpdump')"
eq "install for a group" "/usr/bin/install" "$(sudo_rule_escape '%ops ALL=(root) /usr/bin/install')"
eq "a name that only contains one is not matched" "" "$(sudo_rule_escape 'ALL ALL=(root) /usr/local/bin/logrotate-report')"
eq "admin group left alone" "" "$(sudo_rule_escape '%sudo ALL=(ALL:ALL) ALL')"
eq "one user is not this check" "" "$(sudo_rule_escape 'pilot ALL=(root) /usr/bin/less /var/log/syslog')"
eq "Defaults line is not a rule" "" "$(sudo_rule_escape 'Defaults secure_path=/usr/bin')"
eq "env_keep += BASH_ENV" "BASH_ENV" "$(sudo_env_keep_risky 'Defaults env_keep += "BASH_ENV"')"
eq "env_keep list with ENV among safe ones" "ENV" "$(sudo_env_keep_risky 'Defaults:%ops env_keep = "LANG ENV TZ"')"
eq "env_keep NODE_OPTIONS" "NODE_OPTIONS" "$(sudo_env_keep_risky 'Defaults env_keep+=NODE_OPTIONS')"
eq "env_keep of safe names" "" "$(sudo_env_keep_risky 'Defaults env_keep += "LANG LC_ALL COLORTERM ENVIRONMENT_NAME"')"
eq "a rule is not a Defaults line" "" "$(sudo_env_keep_risky 'ops ALL=(root) /usr/bin/env_keep')"
eq "negative timeout" "timestamp_timeout=-1" "$(sudo_weak_default 'Defaults timestamp_timeout=-1')"
eq "visiblepw among others" "visiblepw" "$(sudo_weak_default 'Defaults env_reset,visiblepw')"
eq "positive timeout is fine" "" "$(sudo_weak_default 'Defaults timestamp_timeout=5')"
printf 'Defaults timestamp_timeout=-1\nDefaults env_reset, timestamp_timeout=-5, mail_badpass\nDefaults:pilot visiblepw\n%%sudo ALL=(ALL:ALL) ALL\n' > "$T/s"
out=$(sudo_drop_default_stream "$T/s")
eq "only option: commented" "# disabled by cp scripts: Defaults timestamp_timeout=-1" "$(sed -n 1p <<<"$out")"
eq "option dropped, rest kept" "Defaults env_reset, mail_badpass" "$(sed -n 2p <<<"$out")"
eq "per-user Defaults with only visiblepw" "# disabled by cp scripts: Defaults:pilot visiblepw" "$(sed -n 3p <<<"$out")"
eq "rules untouched" "%sudo ALL=(ALL:ALL) ALL" "$(sed -n 4p <<<"$out")"
for o in rootpw targetpw runaspw '!tty_tickets' 'timestamp_type=global'; do
  eq "weak default $o" "$o" "$(sudo_weak_default "Defaults env_reset, $o")"
done
eq "a stricter rootpw option is fine" "" "$(sudo_weak_default 'Defaults !rootpw')"
eq "a word that only starts like one" "" "$(sudo_weak_default 'Defaults badpass_message="rootpwd"')"
printf 'Defaults rootpw\nDefaults env_reset,targetpw,mail_badpass\nDefaults secure_path="/usr/sbin:/usr/bin", !tty_tickets\nDefaults badpass_message="No, sorry"\n' >"$T/s"
out=$(sudo_drop_default_stream "$T/s")
eq "rootpw line commented" "# disabled by cp scripts: Defaults rootpw" "$(sed -n 1p <<<"$out")"
eq "targetpw dropped" "Defaults env_reset,mail_badpass" "$(sed -n 2p <<<"$out")"
eq "quoted value kept" 'Defaults secure_path="/usr/sbin:/usr/bin"' "$(sed -n 3p <<<"$out")"
eq "comma in a quoted value" 'Defaults badpass_message="No, sorry"' "$(sed -n 4p <<<"$out")"
all() { sudo_rule_all "$1" && echo yes || echo no; }
eq "all commands" yes "$(all '%crew ALL=(ALL:ALL) ALL')"; eq "all commands, no password" yes "$(all '%crew ALL=(ALL) NOPASSWD: ALL')"
eq "all among others" yes "$(all '%crew ALL=(root) /bin/ls, ALL')"; eq "one command" no "$(all '%crew ALL=(root) /usr/bin/ALLOW')"
eq "!syslog is weak" "!syslog" "$(sudo_weak_default 'Defaults !syslog')"
eq "!use_pty among others is weak" "!use_pty" "$(sudo_weak_default 'Defaults:quill env_reset, !use_pty')"
eq "use_pty itself is fine" "" "$(sudo_weak_default 'Defaults use_pty')"
eq "timestamp_type=global is weak" "timestamp_type=global" "$(sudo_weak_default 'Defaults timestamp_type=global')"
eq "timestamp_type=tty is fine" "" "$(sudo_weak_default 'Defaults timestamp_type=tty')"
eq "umask=0000 is weak" "umask=0000" "$(sudo_weak_default 'Defaults umask=0000')"
eq "umask = 0004 is weak (others may write)" "umask = 0004" "$(sudo_weak_default 'Defaults:quill umask = 0004')"
eq "umask=0002 is fine (others may not write)" "" "$(sudo_weak_default 'Defaults umask=0002')"
eq "umask=0022 is fine" "" "$(sudo_weak_default 'Defaults umask=0022')"
eq "closefrom_override is weak" "closefrom_override" "$(sudo_weak_default 'Defaults env_reset, closefrom_override')"
eq "!closefrom_override is fine" "" "$(sudo_weak_default 'Defaults !closefrom_override')"
eq "!sudoedit_checkdir is weak" "!sudoedit_checkdir" "$(sudo_weak_default 'Defaults !sudoedit_checkdir')"
eq "sudoedit_follow is weak" "sudoedit_follow" "$(sudo_weak_default 'Defaults:quill sudoedit_follow')"
eq "sudoedit_checkdir and !sudoedit_follow are fine" "" "$(sudo_weak_default 'Defaults sudoedit_checkdir, !sudoedit_follow')"
eq "umask=077 is fine" "" "$(sudo_weak_default 'Defaults umask=077')"
eq "timestamp_type=global dropped, rest kept" "Defaults env_reset" "$(printf 'Defaults env_reset, timestamp_type = global\n' >"$T/s9"; sudo_drop_default_stream "$T/s9")"
eq "a syslog facility is fine" "" "$(sudo_weak_default 'Defaults syslog=authpriv')"
printf 'Defaults !syslog\nDefaults:quill mail_badpass, !use_pty\n# Defaults !syslog\nDefaults syslog=authpriv\n' > "$T/s2"
out=$(sudo_drop_default_stream "$T/s2")
eq "!syslog alone: commented" "# disabled by cp scripts: Defaults !syslog" "$(sed -n 1p <<<"$out")"
eq "!use_pty dropped, rest kept" "Defaults:quill mail_badpass" "$(sed -n 2p <<<"$out")"
eq "comment and facility untouched" "# Defaults !syslog|Defaults syslog=authpriv" "$(sed -n '3,4p' <<<"$out" | paste -sd'|')"
echo "$pass passed, $fail failed"; (( fail == 0 ))
