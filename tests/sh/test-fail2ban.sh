#!/usr/bin/env bash
# lib/common.sh fail2ban_conf_stream / fail2ban_harden: ignoreip without outside networks (or F2B_IGNOREIP),
# bantime/findtime at least 600 s, maxretry at most 5, ignorecommand off, destemail on this machine (or
# F2B_DESTEMAIL), dbfile on disk, the sshd jail on when SSH is required. With fail2ban installed (root, container)
# the stock files are unchanged and fail2ban-client -t accepts the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/jail.local" <<'CONF'
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 10.20.0.0/24 198.51.100.0/24
bantime = 1
findtime = 5m
maxretry = 3
destemail = alerts@mailbox.test
sender = root@localhost
# bantime = 1

[sshd]
enabled = false
maxretry = 1000

[nginx-http-auth]
enabled = false
CONF
printf '[sshd]\nignorecommand = /opt/qa/spare <ip>\n' >"$T/zz.local"
printf '[Definition]\ndbfile = :memory:\nloglevel = INFO\n' >"$T/fail2ban.local"
o=$(fail2ban_conf_stream "$T/jail.local" "" "" yes)
eq "outside network dropped from ignoreip" "ignoreip = 127.0.0.1/8 ::1 10.20.0.0/24" "$(grep '^ignoreip' <<<"$o")"
eq "bantime raised" "bantime = 600" "$(grep '^bantime' <<<"$o")"
eq "findtime 5m raised" "findtime = 600" "$(grep '^findtime' <<<"$o")"
eq "maxretry 3 kept, 1000 lowered" $'maxretry = 3\nmaxretry = 5' "$(grep '^maxretry' <<<"$o")"
eq "outside destemail to root@localhost" "destemail = root@localhost" "$(grep '^destemail' <<<"$o")"
eq "sshd jail back on, other jail untouched" $'enabled = true\nenabled = false' "$(grep '^enabled' <<<"$o")"
eq "comment untouched" 1 "$(grep -cx '# bantime = 1' <<<"$o")"
o=$(fail2ban_conf_stream "$T/jail.local" "127.0.0.1/8 ::1 10.20.0.0/24" "owner@shop.test" no)
eq "F2B_IGNOREIP replaces" "ignoreip = 127.0.0.1/8 ::1 10.20.0.0/24" "$(grep '^ignoreip' <<<"$o")"
eq "F2B_DESTEMAIL replaces" "destemail = owner@shop.test" "$(grep '^destemail' <<<"$o")"
eq "no SSH required: jail left" 2 "$(grep -c '^enabled = false' <<<"$o")"
eq "ignorecommand off" 1 "$(fail2ban_conf_stream "$T/zz.local" "" "" yes | grep -c '^# disabled by cp scripts (a program decides whom to spare): ignorecommand')"
eq "dbfile on disk" "dbfile = /var/lib/fail2ban/fail2ban.sqlite3" "$(fail2ban_conf_stream "$T/fail2ban.local" "" "" yes | grep '^dbfile')"
eq "a 1h bantime kept" "bantime = 1h" "$(printf '[DEFAULT]\nbantime = 1h\n' >"$T/b.local"; fail2ban_conf_stream "$T/b.local" "" "" yes | grep '^bantime')"
if (( EUID == 0 )) && command -v fail2ban-client >/dev/null 2>&1; then
  for f in /etc/fail2ban/jail.d/*.conf /etc/fail2ban/fail2ban.conf; do [[ -f $f ]] || continue
    eq "stock $f unchanged" "" "$(diff <(fail2ban_conf_stream "$f" "" "" yes) "$f")"; done
  fail2ban_conf_stream "$T/jail.local" "" "" yes >/etc/fail2ban/jail.local
  sed -i 's/^\[nginx-http-auth\]/[recidive]/' /etc/fail2ban/jail.local
  fail2ban_conf_stream "$T/fail2ban.local" "" "" yes >/etc/fail2ban/fail2ban.local
  touch /var/log/auth.log; fail2ban-client -t >"$T/t.log" 2>&1; eq "fail2ban-client -t accepts the result" 0 $?
  rm -f /etc/fail2ban/jail.local /etc/fail2ban/fail2ban.local
fi
rm -rf "$T"
echo "fail2ban: $pass passed, $fail failed"; (( fail == 0 ))
