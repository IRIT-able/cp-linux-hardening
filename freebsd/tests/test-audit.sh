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

# the sentences of freebsd-update.sh in 15.0
ids='/usr/bin/find has 4555 permissions, but should have 0555 permissions.
/usr/bin/su has 4755 permissions, but should have 4555 permissions.
/usr/bin/tar has 0777 permissions, but should have 0555 permissions.
/usr/bin/a is owned by user id 1001, but should be owned by user id 0.
/usr/bin/b is owned by group id 5, but should be owned by group id 0.
/usr/bin/c is a symlink to /tmp/x, but should be a symlink to ../y.'
eq "ids_parse 15.0" "find suid su mode tar mode a uid b gid c type" "$(ids_parse <<<"$ids" | sed 's|^/usr/bin/||' | tr '\t\n' '  ' | sed 's/ $//')"

# ---------- failed logins ----------
auth='Dec 16 10:00:01 bsd sshd[100]: error: PAM: Authentication error for illegal user admin from 10.0.0.5
Dec 16 10:00:02 bsd sshd[101]: Invalid user admin from 10.0.0.5 port 4242
Dec 16 10:00:03 bsd sshd[102]: Failed keyboard-interactive/pam for root from 10.0.0.9 port 22 ssh2
Dec 16 10:00:04 bsd sshd[103]: Accepted publickey for wren from 10.0.0.2 port 5000 ssh2
Dec 16 10:00:05 bsd sshd[104]: Failed password for invalid user bob from 2001:db8::7 port 22 ssh2'
eq "failed_login_ips" $'      2 10.0.0.5\n      1 2001:db8::7\n      1 10.0.0.9' "$(failed_login_ips <<<"$auth")"

al='Dec 20 10:00:00 h sshd-session[123]: Accepted password for wren from 203.0.113.5 port 5 ssh2
Dec 20 10:00:01 h sshd[124]: Accepted publickey for root from 203.0.113.5 port 6 ssh2
Dec 20 10:00:02 h sshd-session[125]: Failed password for root from 203.0.113.5 port 6 ssh2'
eq "accepted_logins, both spellings" 2 "$(accepted_logins <<<"$al" | wc -l | tr -d ' ')"
web='203.0.113.7 - - [20/Dec/2025:10:00:00 +0000] "GET /shell.php?c=id HTTP/1.1" 200 5 "-" "x"
203.0.113.7 - - [20/Dec/2025:10:00:00 +0000] "GET /a?f=../../etc/passwd HTTP/1.1" 200 5 "-" "x"
203.0.113.8 - - [20/Dec/2025:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 5 "-" "fetch libfetch/2.0"
203.0.113.8 - - [20/Dec/2025:10:00:00 +0000] "GET /list?page=2&cat=1 HTTP/1.1" 200 5 "-" "curl/8.1"
203.0.113.8 - - [20/Dec/2025:10:00:00 +0000] "GET /admin/load.php?c=1&dir=ltr HTTP/1.1" 200 5 "-" "x"'
eq "web_attacks" 2 "$(web_attacks <<<"$web" | wc -l | tr -d ' ')"

# ---------- sudoers ----------
mkdir -p "$T/su/sudoers.d"
printf '# a comment\n#\n#1 the rules\nroot ALL=(ALL) ALL\n#1501 ALL=(ALL) NOPASSWD: ALL\n@include extra.rules\n#includedir %s\n' "$T/su/sudoers.d" >"$T/su/sudoers"
echo 'wren ALL=(ALL) NOPASSWD: ALL' >"$T/su/extra.rules"; echo x >"$T/su/sudoers.d/a"; echo x >"$T/su/sudoers.d/b.off"; echo "@include $T/su/sudoers" >>"$T/su/extra.rules"
eq "sudoers_active keeps a rule for a user id" 4 "$(sudoers_active "$T/su/sudoers" | wc -l | tr -d ' ')"
eq "sudoers_files follows includes, once each" "sudoers extra.rules a " "$(sudoers_files "$T/su/sudoers" | cut -f1 | xargs -n1 basename | tr '\n' ' ')"

# ---------- sshd_config read as text ----------
mkdir -p "$T/ssh/d"; printf 'PermitRootLogin yes\nInclude d/*.conf\nPermitRootLogin no\nPort 22\nPort=2222\nMatch User x\n  X11Forwarding yes\n' >"$T/ssh/c"; echo 'PermitEmptyPasswords yes' >"$T/ssh/d/1.conf"
eq "sshd_text_values" "permitrootlogin yes|permitemptypasswords yes|port 22|port 2222|" "$(sshd_text_values "$T/ssh/c" | tr '\n' '|')"
eq "akf_expand" "/home/w/.ssh/k /etc/keys/wren-% /home/w/x1001" "$(for p in .ssh/k '/etc/keys/%u-%%' '%h/x%U'; do akf_expand "$p" wren /home/w 1001; done | tr '\n' ' ' | sed 's/ $//')"

# ---------- processes ----------
ps='  PID PPID JID USER  STARTED                      COMMAND
    0    0   0 root  Sat Dec 20 10:00:00 2025     [kernel]
    1    0   0 root  Sat Dec 20 10:00:00 2025     /sbin/init
    2    0   0 root  Sat Dec 20 10:00:00 2025     [clock]
  900    1   0 root  Sat Dec 20 10:00:00 2025     sh /var/db/x.sh  a b
  901    1   0 root  Sat Dec 20 10:00:00 2025     [clock]'
eq "proc_rows" "1:/sbin/init|900:sh /var/db/x.sh  a b|901:[clock]|" "$(proc_rows <<<"$ps" | awk -F'\t' '{printf "%s:%s|", $1, $6}')"
eq "procstat_paths" "812:/usr/sbin/sshd|" "$(printf '  PID COMM                OSREL PATH\n  812 sshd              1500068 /usr/sbin/sshd\n  900 x                 1500068 -\n' | procstat_paths | tr '\t\n' ':|')"
eq "proc_script" "/a/b.py x.pl   /etc/rc" "$(for a in 'python3 -u /a/b.py' 'perl -w x.pl y' 'perl -e code' 'sh -c ls' '/bin/sh -e /etc/rc'; do printf '%s ' "$(proc_script "$a")"; done | sed 's/ $//')"

# ---------- rc.conf style files, mounts ----------
printf '# c\nsshd_enable="YES"  # on\nx=y; z=1\nexport A=b\nlist="a\n  b"\ncloned="$x tap0"\n/usr/share/misc/a &\nq="$(id)"\nif true; then\n' >"$T/rcx"
eq "not_assignments" '/usr/share/misc/a &|q="$(id)"|if true; then|' "$(not_assignments "$T/rcx" | tr '\n' '|')"
cat >"$T/rcy" <<'X'
hostname="bsd"; sshd_enable="YES"
ifconfig_wlan0="WPA ssid \"my net\" DHCP"
a=YES;
b=""'x'
c="one \
  two"
d=a\ b	e="$((1 + 2))"
f="YES"; /tmp/x1
g=YES /tmp/x2
h="a \" b"; /tmp/x3
i="\\"; /tmp/x4
j='a\'
/tmp/x5
k=`/tmp/x6`
l=YES&&/tmp/x7
X
eq "not_assignments: quoting, several on a line" "x1 x2 x3 x4 x5 x6 x7" "$(not_assignments "$T/rcy" | grep -oE 'x[0-9]' | tr '\n' ' ' | sed 's/ $//')"
eq "not_assignments: nothing else" 7 "$(not_assignments "$T/rcy" | wc -l | tr -d ' ')"
mnt='/dev/ada0p2 / ufs rw 1 1
tmpfs /tmp tmpfs rw 0 0
devfs /dev devfs rw 0 0
/dev/ada0p1 /boot/efi msdosfs rw 2 2'
eq "fs_split read" "/ /tmp " "$(fs_split read <<<"$mnt" | tr '\n' ' ')"
eq "fs_split left" "/boot/efi (msdosfs)" "$(fs_split left <<<"$mnt")"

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

# ---------- what full-audit.sh takes for the ports of required services, and for wanted forwarding ----------
( export CP_STATE_DIR=$T; . "$HERE/../lib/common.sh"; . "$HERE/../lib/services.sh"; . "$HERE/../lib/kernel.sh"; . "$HERE/../lib/pf.sh"; eval "$(grep -E '^(port_list|fwd_wanted)\(\)' "$HERE/../full-audit.sh")"
  rc_get() { :; }; SSH_PORTS=2222; echo "$(port_list sshd) $(port_list telnetd) $(port_list samba | paste -sd, -) $(port_list dhcpd)"
  w() { fwd_wanted && echo yes || echo no; }; REQUIRED_PACKAGES=(); REQUIRED_SERVICES=(sshd); ALLOW_IP_FORWARD=no; a=$(w); REQUIRED_SERVICES=(jail); b=$(w); ALLOW_IP_FORWARD=off; echo "$a $b $(w)" ) >"$T/ports"
eq "ports of required services, as the firewall module has them" "2222 23 139,445,137,138 67" "$(sed -n 1p "$T/ports")"
eq "forwarding: nobody needs it, jails do, \"off\"" "no yes no" "$(sed -n 2p "$T/ports")"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
