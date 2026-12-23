#!/usr/bin/env bash
# freebsd/tests/test-audit.sh - offline tests of freebsd/lib/audit.sh (the parsers full-audit.sh uses).
# Runs on Linux: only bash/awk/grep and sample text. Usage: bash freebsd/tests/test-audit.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$HERE/../lib/audit.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }

# ---------- logcat / log_family ----------
printf 'one\n' >"$T/auth.log"; printf 'zero\n' | gzip >"$T/auth.log.0.gz"
command -v bzip2 >/dev/null && printf 'old\n' | bzip2 >"$T/auth.log.1.bz2"
eq "logcat gz" zero "$(logcat "$T/auth.log.0.gz")"
eq "logcat plain" one "$(logcat "$T/auth.log")"
command -v bzip2 >/dev/null && eq "logcat bz2" old "$(logcat "$T/auth.log.1.bz2")"
fam=$(log_family "$T" auth.log | xargs -n1 basename | tr '\n' ' ')
command -v bzip2 >/dev/null && eq "log_family oldest first" "auth.log.1.bz2 auth.log.0.gz auth.log " "$fam"
mkdir -p "$T/a.b.c"; for f in auth.log auth.log.0.gz auth.log.10.gz auth.log.2.bz2 messages messages.0.bz2 messages.1.bz2 messages.12.bz2; do : >"$T/a.b.c/$f"; done
eq "log_family by number, dots in the folder" "auth.log.10.gz auth.log.2.bz2 auth.log.0.gz auth.log " "$(log_family "$T/a.b.c" auth.log | xargs -n1 basename | tr '\n' ' ')"
eq "log_family by number, no dot in the name" "messages.12.bz2 messages.1.bz2 messages.0.bz2 messages " "$(log_family "$T/a.b.c" messages | xargs -n1 basename | tr '\n' ' ')"

# ---------- freebsd-update IDS ----------
ids='Looking up update.FreeBSD.org mirrors... 3 mirrors found.
Fetching metadata signature for 15.0-RELEASE from update1.freebsd.org... done.
/usr/bin/su has SHA256 hash 1111, but should have SHA256 hash 2222.
/etc/motd has SHA256 hash 3333, but should have SHA256 hash 4444.
/usr/bin/passwd has perm 04755, but should have perm 0555.
/usr/sbin/sshd has uid 1001, but should have uid 0.
/usr/bin/x is a regular file, but should be a symlink.'
eq "ids_parse" $'/usr/bin/su\thash\n/etc/motd\thash\n/usr/bin/passwd\tmode\n/usr/sbin/sshd\tuid\n/usr/bin/x\ttype' "$(ids_parse <<<"$ids")"

# ---------- failed logins ----------
auth='Dec 16 10:00:01 bsd sshd[100]: error: PAM: Authentication error for illegal user admin from 10.0.0.5
Dec 16 10:00:02 bsd sshd[101]: Invalid user admin from 10.0.0.5 port 4242
Dec 16 10:00:03 bsd sshd[102]: Failed keyboard-interactive/pam for root from 10.0.0.9 port 22 ssh2
Dec 16 10:00:04 bsd sshd[103]: Accepted publickey for wren from 10.0.0.2 port 5000 ssh2
Dec 16 10:00:05 bsd sshd[104]: Failed password for invalid user bob from 2001:db8::7 port 22 ssh2'
eq "failed_login_ips" $'      2 10.0.0.5\n      1 2001:db8::7\n      1 10.0.0.9' "$(failed_login_ips <<<"$auth")"

# ---------- doas ----------
eq "doas nopass group" $'permit\tnopass\t:wheel\t\t' "$(doas_rule_parse 'permit nopass :wheel')"
eq "doas persist keepenv user as cmd" $'permit\tpersist,keepenv\tmallory\troot\t/bin/sh' "$(doas_rule_parse 'permit persist keepenv mallory as root cmd /bin/sh # x')"
eq "doas setenv" $'permit\tsetenv\tbob\t\t' "$(doas_rule_parse 'permit setenv { PATH=/tmp HOME } bob')"
eq "doas comment" "" "$(doas_rule_parse '# permit nopass :wheel')"

# ---------- mode bits / values ----------
mode_has 4755 suid; eq "suid" 0 $?
mode_has 2755 suid; eq "no suid" 1 $?
mode_has 2755 sgid; eq "sgid" 0 $?
mode_has 1777 sticky; eq "sticky" 0 $?
mode_has 646 ow; eq "other-write" 0 $?
mode_has 644 ow; eq "no other-write" 1 $?
value_ok 2 '>=1'; eq "value >=" 0 $?
value_ok 0 '>=1'; eq "value >= fails" 1 $?
value_ok NONE 'NONE|NO'; eq "value any-of" 0 $?
value_ok yes 'NONE|NO'; eq "value any-of fails" 1 $?
value_ok '-ss -c' '~-ss'; eq "value contains" 0 $?
value_ok '-s' '~-ss'; eq "value contains fails" 1 $?
value_ok YES yes; eq "value case" 0 $?
value_ok "" '>=1'; eq "value empty numeric" 1 $?

# ---------- mtree ----------
mt='etc/ssh:	permissions (0755, 0777)
tmp:
	permissions expected 01777 found 0777
./usr/obj missing
var/cron:	user (0, 1001)'
eq "mtree_parse /" $'/etc/ssh\tpermissions (0755, 0777)\n/tmp\tpermissions expected 01777 found 0777\n/var/cron\tuser (0, 1001)' "$(mtree_parse / <<<"$mt")"
eq "mtree_parse /usr" $'/usr/local\tgid (0, 5)' "$(mtree_parse /usr <<<$'local:\tgid (0, 5)')"

# ---------- inventory ----------
TB=$'\t'
inv="1700000000${TB}4755${TB}0${TB}0${TB}root${TB}wheel${TB}-${TB}100${TB}Regular File${TB}/usr/local/bin/rootsh
1700000000${TB}666${TB}0${TB}0${TB}root${TB}wheel${TB}-${TB}10${TB}Regular File${TB}/etc/rc.conf
1700000000${TB}777${TB}0${TB}0${TB}root${TB}wheel${TB}-${TB}512${TB}Directory${TB}/var/drop
1700000000${TB}1777${TB}0${TB}0${TB}root${TB}wheel${TB}-${TB}512${TB}Directory${TB}/tmp
1700000000${TB}644${TB}1005${TB}1005${TB}1005${TB}1005${TB}-${TB}10${TB}Regular File${TB}/usr/home/gone/x
1700000000${TB}644${TB}0${TB}0${TB}root${TB}wheel${TB}schg,uarch${TB}10${TB}Regular File${TB}/etc/hosts
1700000000${TB}2555${TB}0${TB}5${TB}root${TB}operator${TB}-${TB}10${TB}Regular File${TB}/sbin/dump"
eq "inventory_classify" "suid${TB}/usr/local/bin/rootsh${TB}4755 root:wheel
ww${TB}/etc/rc.conf${TB}666 root
wwdir${TB}/var/drop${TB}777
unowned${TB}/usr/home/gone/x${TB}1005:1005
flags${TB}/etc/hosts${TB}schg,uarch
sgid${TB}/sbin/dump${TB}2555 root:operator" "$(inventory_classify <<<"$inv")"

# ---------- pf ----------
rules='block drop in all
pass in quick on lo0 all flags S/SA keep state
pass in quick proto tcp from any to any port = ssh flags S/SA keep state
pass in proto tcp from any to any port = 4444 flags S/SA keep state
pass in proto tcp from any to any port 6000:6010 flags S/SA keep state
pass in inet proto icmp all icmp-type echoreq keep state
pass out all flags S/SA keep state
pass in from 10.0.0.0/8 to any keep state'
eq "pf_pass_ports" "ssh${TB}pass in quick proto tcp from any to any port = ssh flags S/SA keep state
4444${TB}pass in proto tcp from any to any port = 4444 flags S/SA keep state
6000:6010${TB}pass in proto tcp from any to any port 6000:6010 flags S/SA keep state
any${TB}pass in from 10.0.0.0/8 to any keep state" "$(pf_pass_ports <<<"$rules")"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
