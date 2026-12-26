#!/usr/bin/env bash
# lib/common.sh fail2ban_conf_stream / fail2ban_harden: ignoreip (F2B_IGNOREIP), bantime/findtime at least 600 s, maxretry
# at most 5, destemail (F2B_DESTEMAIL), dbfile on disk, the sshd jail on when SSH is required; "key: value", capitals,
# ";" comments and values over several lines are read as fail2ban reads them. An ignorecommand goes only when its
# program looks like a backdoor. With fail2ban installed (root, container): the real server bans before and after, the
# values in effect are right, one refused change does not drop the others, the files come back when it does not start.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/jail.local" <<'CONF'
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 10.20.0.0/24
   198.51.100.0/24
bantime = 1
findtime = 5m
maxretry = 3
destemail = alerts@mailbox.test
# bantime = 1

[sshd]
enabled = false
maxretry = 1000

[nginx-http-auth]
enabled = false
CONF
o=$(fail2ban_conf_stream "$T/jail.local" "" "" yes)
eq "no F2B_IGNOREIP: ignoreip stays, both lines" 2 "$(grep -cE '^ignoreip = 127|^   198' <<<"$o")"
eq "bantime raised" "bantime = 600" "$(grep '^bantime' <<<"$o")"
eq "findtime 5m raised" "findtime = 600" "$(grep '^findtime' <<<"$o")"
eq "maxretry 3 kept, 1000 lowered" $'maxretry = 3\nmaxretry = 5' "$(grep '^maxretry' <<<"$o")"
eq "no F2B_DESTEMAIL: destemail stays" "destemail = alerts@mailbox.test" "$(grep '^destemail' <<<"$o")"
eq "sshd jail back on, other jail untouched" $'enabled = true\nenabled = false' "$(grep '^enabled' <<<"$o")"
eq "comment untouched" 1 "$(grep -cx '# bantime = 1' <<<"$o")"
o=$(fail2ban_conf_stream "$T/jail.local" "127.0.0.1/8 ::1 10.20.0.0/24" "owner@shop.test" no)
eq "F2B_IGNOREIP replaces the whole value, its second line too" "ignoreip = 127.0.0.1/8 ::1 10.20.0.0/24|0" "$(grep '^ignoreip' <<<"$o")|$(grep -c 198.51 <<<"$o")"
eq "F2B_DESTEMAIL replaces" "destemail = owner@shop.test" "$(grep '^destemail' <<<"$o")"
eq "no SSH required: jail left" 2 "$(grep -c '^enabled = false' <<<"$o")"
printf '[DEFAULT]\nignoreip = 127.0.0.1/8 0.0.0.0/0,\n   10.20.0.0/24 ::/0\n[sshd]\nignoreip = 0.0.0.0/1 128.0.0.0/1\n' >"$T/s.local"
eq "an entry for every address goes: nobody would be blocked" "ignoreip = 127.0.0.1/8 10.20.0.0/24|ignoreip = 127.0.0.1/8 ::1" "$(fail2ban_conf_stream "$T/s.local" "" "" yes | grep -v '^\[' | paste -sd'|')"
printf '[DEFAULT]\nmaxretry: 1000\nBanTime = 1\nfindtime = 5 ; short\n' >"$T/s.local"
eq "colon, capitals and a ; comment are read" "maxretry = 5 bantime = 600 findtime = 600 " "$(fail2ban_conf_stream "$T/s.local" "" "" yes | sed 1d | tr '\n' ' ')"
printf '[DEFAULT]\nbantime = 1h 30m\nfindtime = -1\nmaxretry = 4\n' >"$T/s.local"; eq "long and permanent times stay" "" "$(diff <(fail2ban_conf_stream "$T/s.local" "" "" yes) "$T/s.local")"
printf '[sshd]\nbantime = 1200\nignorecommand = /opt/qa/spare\n   <ip>\n' >"$T/c.local"
eq "ignorecommand stays unless its section is named" "" "$(diff <(fail2ban_conf_stream "$T/c.local" "" "" yes) "$T/c.local")"
eq "... and goes with its second line" "bantime = 1200" "$(fail2ban_conf_stream "$T/c.local" "" "" yes sshd | grep -v '^[[#]')"
printf '[Definition]\ndbfile = None\n' >"$T/d.local"; eq "dbfile on disk" "dbfile = /var/lib/fail2ban/fail2ban.sqlite3" "$(fail2ban_conf_stream "$T/d.local" "" "" yes | grep '^dbfile')"
printf 'asterisk\tmaxretry\t10\n' >"$T/stock"; printf '[asterisk]\nmaxretry = 10\n[shop]\nmaxretry = 10\n' >"$T/a.local"
eq "another jail's own number stays, the package's or not" "maxretry = 10 maxretry = 10 " "$(fail2ban_conf_stream "$T/a.local" "" "" yes "" "$T/stock" | grep maxretry | tr '\n' ' ')"
printf '[shop-ssh]\nfilter = sshd[mode=aggressive]\nmaxretry = 10\n[pages]\nmaxretry = 300\nfindtime = 300\n' >"$T/j.local"
eq "a jail with the sshd filter is an SSH jail" "maxretry = 5 maxretry = 300 findtime = 300 " "$(fail2ban_conf_stream "$T/j.local" "" "" yes "" "" "" "sshd shop-ssh" | grep -E 'maxretry|findtime' | tr '\n' ' ')"

if (( EUID == 0 )) && [[ -n ${CP_TEST_SANDBOX:-} ]] && command -v fail2ban-client >/dev/null 2>&1; then
  D=/etc/fail2ban; LOG=/var/log/qa-auth.log; mkdir -p /run/fail2ban "$T/stub" /opt/qa
  cat >"$T/stub/systemctl" <<'X'
#!/bin/bash
echo "$*" >>/tmp/qa-systemctl.log
case "$*" in
  "is-active --quiet fail2ban") fail2ban-client ping >/dev/null 2>&1 ;;
  "restart fail2ban") fail2ban-client stop >/dev/null 2>&1; sleep 1; [[ -e /tmp/qa-refuse ]] && grep -q 'bantime = 600' /etc/fail2ban/jail.local && exit 1; fail2ban-client start >/dev/null 2>&1 ;;
  *) exit 0 ;;
esac
X
  chmod +x "$T/stub/systemctl"; PATH=$T/stub:$PATH; hash -r
  export CP_BACKUP=$T/backup; MODE=apply; REQUIRED_SERVICES=(openssh-server); F2B_IGNOREIP=(); F2B_DESTEMAIL=""
  fix() { FIXRC=0; echo "FIX $1"; shift; "$@" || { FIXRC=1; echo FAILED; }; return $FIXRC; }; forensics_gate() { return 0; }; report() { echo "REPORT $*"; }; ok() { echo "OK $*"; }
  printf '[Definition]\nactionstart =\nactionstop =\nactioncheck =\nactionban = echo <ip> >>/tmp/qa-bans\nactionunban = true\n' >$D/action.d/qafile.conf
  rm -rf "$T/f0"; cp -a $D "$T/f0"
  fresh() { fail2ban-client stop >/dev/null 2>&1; sleep 1; rm -rf $D; cp -a "$T/f0" $D; rm -f /var/lib/fail2ban/* /tmp/qa-refuse; : >/tmp/qa-bans; : >$LOG; : >/tmp/qa-systemctl.log; }
  hit() { local i; for i in 1 2 3 4 5 6 7; do echo "$(LC_ALL=C date '+%b %e %H:%M:%S') h sshd[77]: Failed password for invalid user x from $1 port 4242 ssh2" >>$LOG; done; sleep 4; }
  eff() { fail2ban-client -d 2>/dev/null | grep "'sshd', '$1'" | grep -oE "[^ ']+'?\]$" | tr -d "']"; }
  BASE=$'[DEFAULT]\nbanaction = qafile\nbackend = polling\n[sshd]\nenabled = true\nlogpath = '$LOG$'\n'
  fresh; cp -a $D "$T/f1"; o=$(fail2ban_harden 2>&1)
  eq "the stock settings are OK and stay" "1|" "$(grep -c '^OK' <<<"$o")|$(diff -r $D "$T/f1")"
  fresh; printf '%smaxretry: 1000\nBanTime = 1\nfindtime = 5 ; short\nignorecommand = /opt/qa/spare\n   <ip>\n' "$BASE" >$D/real.local; ln -s real.local $D/jail.local
  printf '#!/bin/sh\nexit 1\n' >/opt/qa/spare; chmod 755 /opt/qa/spare
  "$T/stub/systemctl" restart fail2ban; o=$(fail2ban_harden 2>&1)
  eq "other spellings: the values in effect" "5 600 600" "$(eff maxretry) $(eff bantime) $(eff findtime)"
  eq "a business's ignorecommand is reported and stays" "1|2" "$(grep -c 'REPORT.*asks /opt/qa/spare (from no package)' <<<"$o")|$(grep -cE '^ignorecommand = /opt/qa/spare|^   <ip>' $D/jail.local)"
  eq "jail.local stays a link" 1 "$( [[ -L $D/jail.local ]] && echo 1)"
  hit 198.51.100.10; eq "the running server bans afterwards" 198.51.100.10 "$(sort -u /tmp/qa-bans)"
  o=$(fail2ban_harden 2>&1); eq "second run OK" "1|0" "$(grep -c '^OK' <<<"$o")|$(grep -c '^FIX' <<<"$o")"
  fresh; printf '%sbantime = 1200\nignorecommand = /opt/qa/spare\n   <ip>\n' "$BASE" >$D/jail.local; printf '#!/bin/sh\nexit 0\n' >/opt/qa/spare
  "$T/stub/systemctl" restart fail2ban; F2B_IGNORECOMMAND=remove; o=$(fail2ban_harden 2>&1); F2B_IGNORECOMMAND=""; hit 198.51.100.12
  eq "F2B_IGNORECOMMAND=remove: a program from no package goes from the file and from what fail2ban runs, and the jail still bans" "0|0|1|198.51.100.12" "$(grep -cE '^ignorecommand' $D/jail.local)|$(fail2ban-client -d 2>/dev/null | grep -c /opt/qa/spare)|$(grep -c 'F2B_IGNORECOMMAND=remove, so it goes' <<<"$o")|$(sort -u /tmp/qa-bans)"
  printf '#!/bin/sh\nexit 1\n' >/opt/qa/spare
  fresh; printf '%sbantime = 1200\nignorecommand = /opt/qa/spare\n   <ip>\n' "$BASE" >$D/jail.local; chmod 777 /opt/qa/spare
  "$T/stub/systemctl" restart fail2ban; fail2ban_harden >/dev/null 2>&1; hit 198.51.100.11
  eq "an ignorecommand anyone can change goes, and the jail still bans" "1200|198.51.100.11" "$(eff bantime)|$(sort -u /tmp/qa-bans)"; chmod 755 /opt/qa/spare
  fresh; F2B_IGNOREIP=(127.0.0.1/8 ::1); printf '%signoreip = 127.0.0.1/8\n   203.0.113.0/24\n' "$BASE" >$D/jail.local; fail2ban_harden >/dev/null 2>&1; F2B_IGNOREIP=()
  eq "F2B_IGNOREIP is what is in effect" 0 "$(fail2ban-client -d 2>/dev/null | grep -c 203.0.113)"
  fresh; sed -i 's/^bantime  *= 10m/bantime = 1/; s/^maxretry = 5/maxretry = 1000/' $D/jail.conf; cp $D/jail.conf "$T/jc"; printf '%s' "$BASE" >$D/jail.d/shop.local; fail2ban_harden >/dev/null 2>&1
  eq "weak values in jail.conf itself are overridden, the file stays" "5 600|" "$(eff maxretry) $(eff bantime)|$(diff $D/jail.conf "$T/jc")"
  eq "... and the next run is OK" 1 "$(fail2ban_harden 2>&1 | grep -c '^OK')"
  # a limit on all visits: visitors are let in as before, whatever [DEFAULT] was
  WEB=/var/log/qa-web.log; printf '[Definition]\nfailregex = ^<HOST> .*"GET .*\nignoreregex =\n' >"$T/pages.conf"
  visits() { local i; : >$WEB; for i in $(seq 1 12); do echo "$1 - - [$(LC_ALL=C date '+%d/%b/%Y:%H:%M:%S %z')] \"GET /p$i HTTP/1.1\" 200 5" >>$WEB; done; sleep 4; }
  pages() { cp "$T/pages.conf" $D/filter.d/qa-pages.conf; : >$WEB; printf '%b[qa-pages]\nenabled = true\nfilter = qa-pages\nport = http\nlogpath = %s\nmaxretry = 300\n%b' "$1" $WEB "$2" >>$D/jail.local; }
  fresh; printf '%smaxretry = 900\n' "$BASE" >$D/jail.local; pages '' 'findtime = 300\n'; "$T/stub/systemctl" restart fail2ban; o=$(fail2ban_harden 2>&1); visits 198.51.100.20
  eq "a page limit jail keeps its numbers, sshd gets 5, 12 pages ban nobody" "300 300|5|" "$(fail2ban-client get qa-pages maxretry) $(fail2ban-client get qa-pages findtime)|$(eff maxretry)|$(cat /tmp/qa-bans)"
  eq "... and its numbers are reported, now and on the next run" "1|1|0" "$(grep -c 'REPORT.*jail qa-pages: maxretry = 300 - left' <<<"$o")|$(fail2ban_harden 2>&1 | grep -c 'REPORT.*jail qa-pages: maxretry = 300 - left')|$(fail2ban_harden 2>&1 | grep -c '^FIX')"
  fresh; printf '[DEFAULT]\nfindtime = 60\n%s' "${BASE#*]$'\n'}" >$D/jail.local; pages '' ''; fail2ban_harden >/dev/null 2>&1
  eq "a page limit that counts over [DEFAULT]'s time keeps that time, sshd's goes up" "60|600" "$(fail2ban-client -d 2>/dev/null | grep "'qa-pages', 'findtime'" | grep -oE "[0-9]+'?\]$" | tr -d "']")|$(eff findtime)"
  eq "... and the next run changes nothing" 0 "$(fail2ban_harden 2>&1 | grep -c '^FIX')"
  fresh; printf '%sbantime = 1 # one second\nfindtime = 2*30\n' "$BASE" >$D/jail.local; o=$(fail2ban_harden 2>&1)
  eq "times only fail2ban can read are reported, not called OK" "2|0" "$(grep -c 'REPORT.*jail sshd: .*cannot be read' <<<"$o")|$(grep -c '^OK' <<<"$o")"
  fresh; F2B_IGNOREIP=(127.0.0.1/8 ::1 10.58.0.0/24); printf '%s' "$BASE" >$D/jail.local; fail2ban_harden >/dev/null 2>&1; o=$(fail2ban_harden 2>&1); F2B_IGNOREIP=()
  eq "F2B_IGNOREIP is written when no file has an ignoreip" "3|1" "$(fail2ban-client -d 2>/dev/null | grep "'sshd', 'addignoreip'" | grep -oE '127.0.0.1/8|::1|10.58.0.0/24' | sort -u | grep -c .)|$(grep -c '^OK' <<<"$o")"
  fresh; sed -i '/^\[nginx-http-auth\]/a maxretry = 1000' $D/jail.conf; printf '%s[nginx-http-auth]\nenabled = true\nlogpath = %s\n' "$BASE" $LOG >$D/jail.local; o=$(fail2ban_harden 2>&1)
  eq "another jail loosened in jail.conf itself is reported" "1|0" "$(grep -c 'REPORT.*jail nginx-http-auth: maxretry = 1000' <<<"$o")|$(grep -c '^OK' <<<"$o")"
  fresh; cp $D/jail.conf $D/jail.local; fail2ban_harden >/dev/null 2>&1; eq "a copy of the stock jail.conf as jail.local stays" "" "$(diff $D/jail.local $D/jail.conf)"
  fresh; printf '[DEFAULT]\nbantime = 1\n[sshd]\nenabled = false\nbackend = polling\nlogpath = /var/log/qa-none.log\n' >$D/jail.local; o=$(fail2ban_harden 2>&1)
  eq "the sshd jail has no log: that change is left, the ban time is fixed" "bantime = 600 enabled = false |1" "$(grep -E '^(bantime|enabled)' $D/jail.local | tr '\n' ' ')|$(grep -c "REPORT.*refuses the change of 'sshd'" <<<"$o")"
  eq "a stopped fail2ban is not started" 0 "$(grep -c restart /tmp/qa-systemctl.log)"
  fresh; printf '%sbantime = 60\n' "$BASE" >$D/real.local; ln -s real.local $D/jail.local; "$T/stub/systemctl" restart fail2ban; touch /tmp/qa-refuse; cp $D/real.local "$T/rl"; o=$(fail2ban_harden 2>&1)
  eq "it does not come back: files put back through the link, server up again" "1||1|pong" "$(grep -c FAILED <<<"$o")|$(diff $D/real.local "$T/rl")|$( [[ -L $D/jail.local ]] && echo 1)|$(fail2ban-client ping 2>/dev/null | grep -o pong)"
  fresh; printf '%sbantime = 60\n' "$BASE" >$D/jail.local; cp $D/jail.local "$T/rl"; fix() { echo "WOULD $1"; }; fail2ban_harden >/dev/null 2>&1; eq "audit changes nothing" "" "$(diff $D/jail.local "$T/rl")"
  fresh; rm -rf $D; cp -a "$T/f0" $D; rm -f $D/action.d/qafile.conf /tmp/qa-* /var/log/qa-web.log
else echo "SKIP the real fail2ban (not installed, not root or not in a container)"; fi
rm -rf "$T" /opt/qa
echo "fail2ban: $pass passed, $fail failed"; (( fail == 0 ))
