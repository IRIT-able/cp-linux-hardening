#!/usr/bin/env bash
# freebsd/full-audit.sh follows the twelve steps of the hand check (docs/hunt-checklist.md): one count line per step at
# the end (none drops out), findings grouped by step, and planted examples found under their step. Stand-in
# FreeBSD (fake-freebsd.inc), as root in a container.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=fake-freebsd.inc
. "$REPO/tests/sh/fake-freebsd.inc"
cd "$REPO/freebsd" || exit 1
# sysrc that also reads a value (-n NAME), as the real one does: the start options in rc.conf are part of the test
cat >/sbin/sysrc <<'P'
#!/bin/bash
f=/etc/rc.conf; n=0; while [[ $1 == -* ]]; do case $1 in -f) f=$2; shift ;; -n) n=1 ;; esac; shift; done
if [[ $1 == *=* ]]; then k=${1%%=*}; v=${1#*=}; touch "$f"; grep -v "^$k=" "$f" >"$f.t"; echo "$k=\"$v\"" >>"$f.t"; cat "$f.t" >"$f"; rm -f "$f.t"; echo "$k: -> $v"; exit 0; fi
(( n )) && [[ -n ${1:-} ]] || exit 0
l=$(grep -E "^$1=" "$f" 2>/dev/null | tail -n 1) || exit 1; v=${l#*=}; v=${v#\"}; v=${v%\"}; printf '%s\n' "$v"
P
chmod 755 /sbin/sysrc; [[ -L /sbin ]] || cp /sbin/sysrc /usr/sbin/sysrc
W=$(mktemp -d /root/cp-qa.XXXXXX)
printf '#!/bin/bash\nf=/etc/ssh/sshd_config\ngrep -q ^OldOption $f && { echo "$f: line 3: Bad configuration option: OldOption" >&2; exit 255; }\n[[ $1 == -T ]] && awk '"'"'!/^[ \\t]*#/ && NF>1 { print }'"'"' $f\nexit 0\n' >/sbin/sshd; chmod 755 /sbin/sshd; [[ -L /sbin ]] || cp /sbin/sshd /usr/sbin/sshd
useradd -m -u 1501 -s /bin/sh anna; useradd -m -s /bin/sh wren
printf 'anna:*:1501:1501::0:0:Anna:/home/anna:/bin/sh\nwren:*:1502:1502::0:0:W:/home/wren:/bin/sh\n' >>/etc/master.passwd
chmod 1777 /tmp /var/tmp; rcd cron sshd; mkdir -p /usr/share/skel /etc/periodic/security /etc/pam.d
printf 'PATH=/bin:/usr/bin; export PATH\n' | tee /usr/share/skel/dot.profile >/root/.profile
printf '#!/bin/sh\n' >/usr/share/misc/stock.sh; chmod 755 /usr/share/misc/stock.sh; mkdir -p /usr/share/misc
printf 'SHELL=/bin/sh\n0 * * * * root newsyslog\n' >/etc/crontab; printf '#!/bin/sh\n' >/etc/periodic/daily/100.clean; chmod 755 /etc/periodic/daily/100.clean
printf 'auth required pam_unix.so\n' >/etc/pam.d/sshd; mv /etc/rc.local /root/ 2>/dev/null
printf 'default:\\\n\t:passwd_format=sha512:\n' >/etc/login.conf
D=$(( $(date +%s) - 5 * 86400 )); printf 'x' >/bin/freebsd-version; touch -d "@$D" /bin/freebsd-version   # base is five days old
mkdir -p /var/db/etcupdate/current; cp -a /etc /var/db/etcupdate/current/
find / -xdev \( -path /proc -o -path /sys -o -path /tmp -o -path /root -o -path /bin/sh -o -path "$REPO" \) -prune -o -type f -print >/tmp/.pkgfiles
grep -v '^/usr/share/misc/stock.sh$' /tmp/.pkgfiles >/tmp/.p2; mv /tmp/.p2 /tmp/.pkgfiles; touch -d "@$D" /usr/share/misc/stock.sh
for f in /bin/freebsd-version /usr/bin/freebsd-version /usr/share/misc/stock.sh; do echo "$D $f"; done >/tmp/.ctime
{ printf 'AUTHORIZED_ADMINS=(wren)\nAUTHORIZED_USERS=(anna)\nCURRENT_USER="wren"\nREQUIRED_SERVICES=(sshd)\nFORENSICS_DONE="no"\n'; } >config.conf
printf 'sshd_enable="YES"\ncron_enable="YES"\n' >/etc/rc.conf; touch /tmp/.svc/sshd /tmp/.svc/cron

# ---------- what is planted (made-up names and addresses) ----------
mkdir -p /home/wren/Desktop /etc/mail /home/anna/.ssh /opt/kilnlog /usr/local/libexec /usr/local/sbin
cat >/home/wren/Desktop/README.html <<'R'
<html><head><title>Brackenford Ceramics Studio PC README</title></head><body><p>The kiln monitor must keep running.
SSH must allow at most 2 sessions on one connection (MaxSessions). The studio file server is at 10.40.50.60.</p>
<ul><li>Do not remove the glaze stock sheet.</li><li>Set ClientAliveInterval to 300 seconds on the studio terminals.</li></ul></body></html>
R
printf 'Which glaze code is on the shelf note? ( EXAMPLE: G-12 )\n\nANSWER: \n' >"/home/wren/Desktop/Forensics Question 1.txt"
printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/brackenford-agent; chmod 755 /usr/local/sbin/brackenford-agent       # step 3
printf 'sendmail\t/usr/local/libexec/mailrelay\nmailq\t/usr/libexec/sendmail/sendmail\n' >/etc/mail/mailer.conf   # step 8
printf '#!/bin/sh\n' >/usr/local/libexec/mailrelay; chmod 755 /usr/local/libexec/mailrelay
printf '/usr/local/sbin/brackenford-agent &\n' >/home/anna/.ssh/rc                                                  # step 8
printf '203.0.113.88 files.brackenford.lan\n10.40.50.60 store.brackenford.lan\n' >>/etc/hosts                       # step 9
chmod 777 /opt/kilnlog; printf '#!/bin/sh\n' >/opt/kilnlog/turn; chmod 755 /opt/kilnlog/turn                         # step 10
printf '5 * * * * root /opt/kilnlog/turn\n' >>/etc/crontab
# second examples, one per step, that an older full-audit.sh does not flag
printf 'How many kilns fired last week? ( EXAMPLE: 3 )\n\nANSWER: \n' >/home/wren/Desktop/forensics_question_2.txt  # step 2
mkdir -p /var/db/brackenford; printf '#!/bin/sh\n' >/var/db/brackenford/agent.sh; chmod 755 /var/db/brackenford/agent.sh   # step 3
printf 'root\n' >/etc/ftpusers; cp -p /etc/ftpusers /var/db/etcupdate/current/etc/ftpusers; rm -f /etc/ftpusers     # step 4
mkdir -p /usr/local/lib; cp /bin/true /usr/local/lib/pam_cachefix.so; chmod 644 /usr/local/lib/pam_cachefix.so      # step 5
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.alt 2>/dev/null || : >/etc/ssh/sshd_config.alt
printf 'sshd_flags="-f /etc/ssh/sshd_config.alt"\n' >>/etc/rc.conf                                                  # step 6
printf 'ClientAliveInterval 0\n' >>/etc/ssh/sshd_config                                                             # step 7
mkdir -p /usr/local/lib/python3.11/site-packages; printf 'import os\n' >/usr/local/lib/python3.11/site-packages/zz-glaze.pth   # step 8
mkdir -p /usr/local/etc/pf.d; printf 'pass in quick proto tcp to port 4444\n' >/usr/local/etc/pf.d/extra.conf      # step 9
printf 'block in all\ninclude "/usr/local/etc/pf.d/extra.conf"\n' >/etc/pf.conf
mkdir -p /opt/glazejobs; chmod 777 /opt/glazejobs; printf '#!/bin/sh\n' >/opt/glazejobs/run.sh; chmod 755 /opt/glazejobs/run.sh  # step 10
printf '15 3 * * * root /bin/sh /opt/glazejobs/run.sh\n' >>/etc/crontab
useradd -m -u 1503 -s /usr/bin/python3 pell; printf 'pell:*:1503:1503::0:0:P:/home/pell:/usr/bin/python3\n' >>/etc/master.passwd   # step 11
sed -i 's/^AUTHORIZED_USERS=(anna)/AUTHORIZED_USERS=(anna pell)/' config.conf
# step 8: login.conf. Only a loader or start-up variable in a setenv counts, and never a line the stock file has too.
printf 'default:\\\n\t:passwd_format=sha512:\\\n\t:setenv=BLOCKSIZE=K,ENV=/usr/share/skel/dot.shrc:\n' | tee /var/db/etcupdate/current/etc/login.conf >/etc/login.conf
printf 'studio:\\\n\t:copyright=/etc/COPYRIGHT:\\\n\t:requirehome@:\\\n\t:setenv=LD_PRELOAD=/usr/local/lib/libfastio.so:\\\n\t:tc=default:\n' >>/etc/login.conf
# step 3: packaged files that name the organisation. Two match their package, one differs from it (pkg check), and a
# packaged base file in /etc differs from the stock release: only those two are findings, the others one count line.
for x in a b c; do printf 'Brackenford studio defaults\n' >/usr/local/etc/brackenford-$x.conf; echo /usr/local/etc/brackenford-$x.conf >>/tmp/.pkgfiles; done
printf 'kilnctl-1.0: checksum mismatch for /usr/local/etc/brackenford-c.conf\n' >/tmp/.pkgcheck
printf '# Brackenford kiln rota\n' >>/etc/crontab
# step 10: root's jobs that run something from /tmp or /var/tmp, a root-owned one and one that is not there
printf '#!/bin/sh\n' >/var/tmp/kilnclean.sh; chmod 700 /var/tmp/kilnclean.sh
printf '45 4 * * * root /tmp/.kilncache/warm\n50 4 * * * root /bin/sh /var/tmp/kilnclean.sh >/tmp/kilnclean.log 2>&1\n55 4 * * * root find /tmp/kilnscraps -mmin +60 -delete > /tmp/kilnscraps.log\n' >>/etc/crontab
# a named pipe in /usr/local/etc: FreeBSD's grep -r opens it and waits for ever unless it is given -D skip (GNU grep -r
# skips it). A grep in front of the real one does as FreeBSD's does, so a recursive grep without -D skip hangs here too.
mkfifo /usr/local/etc/kilnpipe
cat >/sbin/grep <<'G'
#!/bin/sh
rec=0 skip=0 prev=
for a do
  [ "$prev" = -D ] && [ "$a" = skip ] && skip=1
  case $a in
    -Dskip|--devices=skip) skip=1 ;;
    -r|-R|--recursive|--dereference-recursive) rec=1 ;;
    --*) ;;
    -*[rR]*) case $a in *[!a-zA-Z-]*) ;; *) rec=1 ;; esac ;;
  esac
  prev=$a
done
if [ $rec = 1 ] && [ $skip = 0 ]; then exec /usr/bin/grep -D read "$@"; fi
exec /usr/bin/grep "$@"
G
chmod 755 /sbin/grep; [[ -L /sbin ]] || cp /sbin/grep /usr/sbin/grep

audit() { rm -f /root/cp-full-audit-*; timeout 300 bash ./full-audit.sh --no-net >"$W/$1" 2>"$W/$1.err" </dev/null; echo $?; }
eq "the run ends (a named pipe holds no recursive grep)" 0 "$(audit a)"
eq "no shell error" "" "$(grep -vE '^$' "$W/a.err" | head -5)"
log=$(ls -t /root/cp-full-audit-*.txt 2>/dev/null | head -n 1)
end=$(sed -n '/PRIORITISED FINDINGS/,$p' "$log")
for st in $(seq 1 12); do
  eq "step $st has a count line" 1 "$(grep -cE "^ +step $st \(.*\): ([0-9]+ looked at, [0-9]+ findings|NOT RUN, .+)" <<<"$end")"
done
under() { awk -v s="$1" -v x="$2" '/^ +-- step [0-9]+:/ { cur = $3; sub(/:$/, "", cur) } index($0, x) && cur == s { n++ } END { print (n ? "yes" : "no") }' <<<"$end"; }
eq "step 3: a program named after the organisation" yes "$(under 3 /usr/local/sbin/brackenford-agent)"
eq "step 8: mailer.conf runs a program no package brought" yes "$(under 8 /usr/local/libexec/mailrelay)"
eq "step 8: an account's ssh rc file" yes "$(under 8 /home/anna/.ssh/rc)"
eq "step 9: the hosts file sends a local name outside" yes "$(under 9 203.0.113.88)"
eq "step 9: the README's own address is not a finding" no "$(under 9 10.40.50.60)"
eq "step 10: root runs a program another account may change" yes "$(under 10 /opt/kilnlog/turn)"
eq "step 1: list A has a sentence that forbids removing something" 1 "$(grep -c 'A: Do not remove the glaze stock sheet' "$log")"
eq "step 2: a question file written in small letters with underscores is listed" 1 "$(grep -c 'forensics_question_2.txt: How many kilns' "$log")"
eq "step 3: a program in /var/db named after the organisation" yes "$(under 3 /var/db/brackenford/agent.sh)"
eq "step 4: a stock file that a clean install has is gone" yes "$(under 4 'a stock file that a clean install has is gone: /etc/ftpusers')"
eq "step 5: a PAM module from no package, not executable" yes "$(under 5 'a PAM or name-service module that no package installed (every sign-in or name look-up loads it): /usr/local/lib/pam_cachefix.so')"
eq "step 6: sshd started with another settings file through sshd_flags" yes "$(under 6 'sshd is started with a settings file no package brought (the one it really reads; the usual file has no effect): /etc/ssh/sshd_config.alt')"
eq "step 7: a setting the README writes by its own name, without brackets" yes "$(under 7 'sshd: the README names ClientAliveInterval; it is now: ClientAliveInterval 0')"
eq "step 8: a Python path file that runs code" yes "$(under 8 'a Python path file runs code at the start of every Python program: /usr/local/lib/python3.11/site-packages/zz-glaze.pth')"
eq "step 9: a file pf.conf includes lets traffic in" yes "$(under 9 'pf.conf includes a file from no package that lets traffic in: /usr/local/etc/pf.d/extra.conf:1')"
eq "step 10: root's cron job runs a script through a shell, in a folder others may write" yes "$(under 10 'root runs /opt/glazejobs/run.sh, and another account may change it')"
eq "step 11: an account signs in with a program that is no shell" yes "$(under 11 'pell signs in with /usr/bin/python3')"
eq "step 1: list A has the README's must-stay sentence" 1 "$(grep -c 'A: The kiln monitor must keep running' "$log")"
eq "step 2: the question file is listed" 1 "$(grep -c 'Forensics Question 1.txt: Which glaze code' "$log")"
eq "step 12 says why it does not run before the scripts" 1 "$(grep -cE '^ +step 12 .*NOT RUN, it reads what is left after the scripts' <<<"$end")"
eq "steps come in the checklist's order" "$(grep -oE '^ +-- step [0-9]+' <<<"$end" | awk '{print $3}' | sort -n | tr '\n' ' ')" "$(grep -oE '^ +-- step [0-9]+' <<<"$end" | awk '{print $3}' | tr '\n' ' ')"
eq "step 8: a login class sets a loader variable" yes "$(under 8 'a login class gives every sign-in a loader or start-up variable: /etc/login.conf:7')"
eq "step 8: plain login.conf settings are no findings" "no no" "$(under 8 'start-up variable: /etc/login.conf:5 ') $(under 8 'start-up variable: /etc/login.conf:6 ')"
eq "step 8: a login.conf line the stock file has too is no finding" no "$(under 8 'start-up variable: /etc/login.conf:3 ')"
eq "step 3: a packaged file that differs from its package and names the organisation is a finding" yes "$(under 3 'differs from its package (edited by the image; read it whole): /usr/local/etc/brackenford-c.conf')"
eq "step 3: a packaged base file in /etc that differs from the stock release is a finding" yes "$(under 3 'differs from its package (edited by the image; read it whole): /etc/crontab')"
eq "step 3: packaged files that match their package are no findings" "no no" "$(under 3 brackenford-a.conf) $(under 3 brackenford-b.conf)"
eq "step 3: they are one count line" 1 "$(grep -cE '^ +[0-9]+ packaged files name the organisation and match their package' "$log")"
eq "step 10: root runs a program in /tmp that is not there now" yes "$(under 10 'root runs /tmp/.kilncache/warm, from a temporary folder anybody may write (whoever owns the file; it is not there now')"
eq "step 10: root runs a root-owned script in /var/tmp" yes "$(under 10 'root runs /var/tmp/kilnclean.sh, from a temporary folder')"
eq "step 10: a file a job only writes or works on is no program" "no no" "$(under 10 /tmp/kilnclean.log) $(under 10 /tmp/kilnscraps)"
rm -f /sbin/grep /usr/sbin/grep /usr/local/etc/kilnpipe
rm -rf "$W" /home/wren/Desktop   # a later test in the same container sees no README of this one
echo "bsd-audit-steps: $pass passed, $fail failed"
exit $(( fail > 0 ))
