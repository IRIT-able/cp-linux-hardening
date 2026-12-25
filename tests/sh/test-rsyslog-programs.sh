#!/usr/bin/env bash
# 50-services.sh: rsyslog actions that hand messages to a program from no package, in every layout rsyslog takes, are
# taken out and the rest of the rule stays; log-ins reach auth.log again when its line is commented out or a rule
# throws them away first. rsyslogd -N1 accepts each result, and with the real rsyslogd the messages go where they should.
# The streams are checked offline; the rest runs as root in a container with rsyslog installed.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d); export CP_STATE_DIR="$T/st"
. "$REPO/lib/common.sh" 2>/dev/null; set +eu
cat >"$T/p.conf" <<'C'
module(load="omprog")
*.* action(type="omprog" binary="/opt/qa/a.sh")
if $programname == "x" then {
  action(type="omprog"
         template="t (x)"
         binary="/opt/qa/b.sh --quiet")
  stop
}
action(name="n" binary="/usr/bin/python3 /var/tmp/c.py" type="OMPROG")
if $programname == "y" then
  action(type="omprog" binary="/opt/qa/d.sh")
$ActionOMProgBinary /opt/qa/e.sh
*.* :omprog:
*.* ^/opt/qa/f.sh;tmpl
$ActionOMProgBinary /usr/bin/logger
*.info :omprog:
action(type="omfile" file="/var/log/qa.log")
# action(type="omprog" binary="/opt/qa/off.sh")
C
eq "every form is found" "/opt/qa/a.sh /opt/qa/b.sh /var/tmp/c.py /opt/qa/d.sh /opt/qa/e.sh /opt/qa/f.sh /usr/bin/logger" \
  "$(rsyslog_programs "$T/p.conf" | cut -f2 | while IFS= read -r l; do cmd_program "$l"; done | paste -sd' ' -)"
bad=$(rsyslog_programs "$T/p.conf" | cut -f2 | grep -v logger)
rsyslog_programs_off "$T/p.conf" "$bad" >"$T/o.conf"
eq "none of them left active" 0 "$(grep -v '^#' "$T/o.conf" | grep -cE '/opt/qa|c\.py')"
eq "a packaged program, a file action and the rest of a block stay" "1 1 1 1" "$(for x in 'ActionOMProgBinary /usr/bin/logger' '\.info :omprog:' 'type="omfile"' '^  stop$'; do grep -v '^#' "$T/o.conf" | grep -c -- "$x"; done | paste -sd' ' -)"
eq "nothing to take out: the file as it was" "" "$(rsyslog_programs_off "$T/p.conf" "" | diff - "$T/p.conf")"
printf '*.* { action(type="omfile" file="/var/log/k") action(type="omprog" binary="/opt/qa/a.sh") }\nif $msg contains "(" then { action(type="omprog" # a note (\n  binary="/opt/qa/b.sh") stop }\nauth.* /var/log/auth.log\n' >"$T/two.conf"
eq "the second action of a line, and a bracket in a comment" '*.* { action(type="omfile" file="/var/log/k") continue }|if $msg contains "(" then { continue stop }|auth.* /var/log/auth.log' "$(rsyslog_programs_off "$T/two.conf" "$(rsyslog_programs "$T/two.conf" | cut -f2)" | grep -v '^#' | paste -sd'|' -)"
eq "cmd_program: options, a wrapper, a quoted script, none" "/opt/x.sh /opt/y.py /usr/bin/python3" "$(cmd_program '/bin/sh -c "/opt/x.sh %f"') $(cmd_program 'env A=1 python3 -u /opt/y.py') $(cmd_program '/usr/bin/python3 -m http.server')"
lg() { rsyslog_logins | cut -f1,3 | tr '\t' ' ' | paste -sd'|' -; }
f() { awk '{ print "f\t" NR "\t" $0 }' <<<"$1"; }
eq "the stock lines write log-ins" WRITTEN "$(f $'auth,authpriv.*\t/var/log/auth.log\n*.*;auth,authpriv.none\t-/var/log/syslog' | lg)"
eq "without the auth line they do not" "" "$(f $'*.*;auth,authpriv.none\t-/var/log/syslog\n*.emerg :omusrmsg:*' | lg)"
eq "a rule for everything does" WRITTEN "$(f $'*.* @@10.47.0.5' | lg)"
eq "thrown away first" "DROP 1|DROP 2|DROP 3|WRITTEN" "$(f $':programname, isequal, "sshd" stop\nauth,authpriv.* ~\nif $programname == \'sudo\' then stop\nauth,authpriv.* /var/log/auth.log' | lg)"
eq "everything thrown away first; in a rule set for other machines it is no weakness" "DROP 1|WRITTEN WRITTEN" "$(f $'*.* stop\nauth,authpriv.* /var/log/auth.log' | lg) $(f $'$RuleSet remote\n*.* stop\n$RuleSet RSYSLOG_DefaultRuleset\nruleset(name="r") {\n*.* ~\n}\nauth,authpriv.* /var/log/auth.log' | lg)"
eq "kept out of syslog after auth.log has them: no weakness" WRITTEN "$(f $'auth,authpriv.* /var/log/auth.log\nauth,authpriv.* stop' | lg)"
if (( EUID == 0 )) && command -v rsyslogd >/dev/null; then
  cp -a /etc/rsyslog.conf "$T/main.old"; mkdir -p "$T/d.old"; cp -a /etc/rsyslog.d/. "$T/d.old/"
  # one file with the log-in line, as Ubuntu has it, so both systems test the same
  { sed -E '/^[[:space:]]*(auth,|\*\.\*;)/d' /etc/rsyslog.conf; grep -q IncludeConfig /etc/rsyslog.conf || echo '$IncludeConfig /etc/rsyslog.d/*.conf'; } >"$T/m"; cat "$T/m" >/etc/rsyslog.conf
  printf '#auth,authpriv.*\t\t\t/var/log/auth.log\n*.*;auth,authpriv.none\t\t-/var/log/syslog\n' >/etc/rsyslog.d/50-default.conf
  printf ':programname, isequal, "sshd" stop\nauth,authpriv.* ~\n' >/etc/rsyslog.d/00-drop.conf
  mkdir -p /opt/qa/fed; chmod 777 /opt/qa/fed; printf '#!/bin/bash\nwhile read -r l; do echo "$l" >>/opt/qa/fed/log; done\n' >/opt/qa/a.sh; chmod 755 /opt/qa/a.sh
  printf 'module(load="omprog")\nif $programname == "qa" then {\n  action(type="omprog"\n    binary="/opt/qa/a.sh")\n}\n' >/etc/rsyslog.d/06-qa.conf
  rsyslogd -N1 >/dev/null 2>&1; eq "rsyslogd accepts the planted files" 0 $?
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nAUDITD_INSTALL="no"\n' >>"$W/config.conf"
  export QA_SYS="$W/sys" CP_STATE_DIR="$W/state" CP_TS=qa CP_ASSUME_YES=1; mkdir -p "$CP_STATE_DIR" "$W/stub" "$QA_SYS"/{on,enabled,masked}
  cp "$REPO/tests/sh/stand-in-systemctl" "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  printf '#!/bin/bash\npkill -x rsyslogd; sleep 1; rm -f /run/rsyslogd.pid; rsyslogd -i /run/rsyslogd.pid >/dev/null 2>&1; sleep 1; pgrep -x rsyslogd >/dev/null\n' >"$QA_SYS/start-rsyslog"; chmod +x "$QA_SYS/start-rsyslog"
  : >"$QA_SYS/enabled/rsyslog"; systemctl start rsyslog
  say() { local a; a=$1; shift; python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); s.connect("/dev/log"); s.send(("<%s>%s: %s"%(sys.argv[1],sys.argv[2],sys.argv[3])).encode())' "$a" "$@"; sleep 1; }
  : >/opt/qa/fed/log; chmod 666 /opt/qa/fed/log; rm -f /var/log/auth.log; say 14 qa one; say 38 sshd login-one
  for _ in {1..20}; do ! grep -q one /opt/qa/fed/log || break; sleep 0.5; done   # a busy machine: the program needs a moment
  eq "before: fed to the program, no log-in written" "1 0" "$(grep -c one /opt/qa/fed/log) $(cat /var/log/auth.log 2>/dev/null | grep -c login-one)"
  (cd "$W" && bash ./50-services.sh --apply >"$W/out" 2>&1 </dev/null)
  say 14 qa two; say 38 sshd login-two; say 86 sudo login-three
  eq "after: not fed, log-ins written" "0 2" "$(grep -c two /opt/qa/fed/log) $(grep -cE 'login-(two|three)' /var/log/auth.log)"
  rsyslogd -N1 >/dev/null 2>&1; eq "rsyslogd accepts the result" 0 $?
  cat /etc/rsyslog.d/*.conf >"$T/once"; (cd "$W" && CP_TS=qa2 bash ./50-services.sh --apply >"$W/out2" 2>&1 </dev/null)
  eq "a second run changes nothing" " 1 1" "$(cat /etc/rsyslog.d/*.conf | diff - "$T/once") $(grep -c 'OK.*rsyslog writes log-ins' "$W/out2") $(grep -c 'OK.*no rsyslog action feeds' "$W/out2")"
  rm -f /etc/rsyslog.d/00-drop.conf /etc/rsyslog.d/50-default.conf; (cd "$W" && CP_TS=qa3 bash ./50-services.sh --apply >"$W/out3" 2>&1 </dev/null)
  eq "no line to put back: one is added" 1 "$(cat /etc/rsyslog.d/50-cp-logins.conf 2>/dev/null | grep -c '^auth,authpriv')"
  pkill -x rsyslogd; rm -rf /etc/rsyslog.d /opt/qa; cp -a "$T/d.old" /etc/rsyslog.d; cat "$T/main.old" >/etc/rsyslog.conf
fi
rm -rf "$T"
echo "rsyslog-programs: $pass passed, $fail failed"; (( fail == 0 ))
