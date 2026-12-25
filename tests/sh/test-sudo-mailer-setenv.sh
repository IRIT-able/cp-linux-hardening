#!/usr/bin/env bash
# 10-users.sh: a Defaults mailerpath= that names a program no package installed is commented out (sudo runs its
# mailer as root), a packaged mailer stays; SETENV: tags go, NOSETENV: stays; visudo accepts the result. The helper
# is checked offline; the rest runs as root in a container with sudo installed (tests/run-tests.sh).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); export CP_STATE_DIR="$T/st"
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null; set +eu
eq "mailer in a folder no package owns" "$T/hook" "$(touch "$T/hook"; sudo_mailer_unknown "Defaults mailerpath=$T/hook")"
eq "a missing mailer counts too" "/opt/none/mailer" "$(sudo_mailer_unknown 'Defaults:%ops mailerpath="/opt/none/mailer"')"
eq "a quoted path with a space" "/opt/none/my mailer" "$(sudo_mailer_unknown 'Defaults use_pty, mailerpath="/opt/none/my mailer", mail_badpass')"
eq "... is taken out alone" "Defaults use_pty, mail_badpass" "$(sudo_drop_default_stream <(echo 'Defaults use_pty, mailerpath="/opt/none/my mailer", mail_badpass') "$(sudo_mailer_ere '/opt/none/my mailer')")"
eq "a rule is not a Defaults line" "" "$(sudo_mailer_unknown 'ops ALL=(root) /usr/bin/mailerpath=/x')"
eq "a Defaults line without mailerpath" "" "$(sudo_mailer_unknown 'Defaults mail_badpass')"
if (( EUID == 0 )) && command -v visudo >/dev/null; then
  mkdir -p /usr/local/lib/qa; printf '#!/bin/sh\ncat >/dev/null\n' >/usr/local/lib/qa/mailer; chmod 755 /usr/local/lib/qa/mailer
  sm=$(command -v sendmail || echo /bin/cat)
  printf 'Defaults mailerpath=/usr/local/lib/qa/mailer\nDefaults logfile=/var/log/qa-sudo.log, mailerpath=/usr/local/lib/qa/mailer, mail_badpass\n%%qaops ALL=(root) SETENV: /usr/bin/uptime\n%%qaops ALL=(root) NOSETENV: /usr/bin/id\n%%qaops ALL=(ALL)SETENV:/usr/bin/whoami\nDefaults:root setenv, mailerpath="/opt/none/my mailer"\nDefaults:root visiblepw, mailerpath=/opt/none/m, passwd_tries=2\n' >/etc/sudoers.d/40-qa
  printf 'Defaults mailerpath=%s\n' "$sm" >/etc/sudoers.d/41-qa-ok; chmod 440 /etc/sudoers.d/40-qa /etc/sudoers.d/41-qa-ok
  groupadd -f qaops
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nCURRENT_USER="root"\n' >>"$W/config.conf"
  (cd "$W" && yes | bash ./10-users.sh --apply >"$W/out" 2>&1)
  eq "visudo accepts the result" 0 "$(visudo -cq >/dev/null 2>&1; echo $?)"
  eq "the unknown mailer is commented out" 1 "$(grep -c '^# disabled by cp scripts: Defaults mailerpath=/usr/local/lib/qa/mailer' /etc/sudoers.d/40-qa)"
  eq "SETENV taken out of the rule" 1 "$(grep -cx '%qaops ALL=(root) /usr/bin/uptime' /etc/sudoers.d/40-qa)"
  eq "mailerpath taken out alone: the other options of its line stay" 1 "$(grep -cx 'Defaults logfile=/var/log/qa-sudo.log, mail_badpass' /etc/sudoers.d/40-qa)"
  eq "SETENV right after the runas list is taken out too" 1 "$(grep -cx '%qaops ALL=(ALL)/usr/bin/whoami' /etc/sudoers.d/40-qa)"
  eq "the mailer's line loses its other weak option in the same run" "0|Defaults:root passwd_tries=2" "$(grep -v '^#' /etc/sudoers.d/40-qa | grep -cE 'setenv|visiblepw|mailerpath')|$(grep '^Defaults:root' /etc/sudoers.d/40-qa)"
  eq "NOSETENV kept" 1 "$(grep -cx '%qaops ALL=(root) NOSETENV: /usr/bin/id' /etc/sudoers.d/40-qa)"
  if [[ $sm != /bin/cat ]]; then eq "a packaged mailer stays" 1 "$(grep -cx "Defaults mailerpath=$sm" /etc/sudoers.d/41-qa-ok)"; fi
  rm -f /etc/sudoers.d/40-qa /etc/sudoers.d/41-qa-ok; rm -rf /usr/local/lib/qa; groupdel qaops 2>/dev/null
fi
rm -rf "$T"
echo "sudo-mailer-setenv: $pass passed, $fail failed"; (( fail == 0 ))
