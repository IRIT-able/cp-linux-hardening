#!/usr/bin/env bash
# tests/sh/test-audit-steps.sh - recon.sh --deep follows the twelve steps of the hand check (docs/hunt-checklist.md):
#   every step has a count line at the end ("N looked at, M findings" or "NOT RUN, why"), none drops out
#   the findings list is grouped by step, in the checklist's order
#   planted examples (two for most steps) are findings under their step (an older recon.sh does not flag them)
#   nothing on the system changes
set -u
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test adds users and files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /tmp/audit-steps.XXXXXX); PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS + 1)); echo "ok   $1"; else FAIL=$((FAIL + 1)); printf 'FAIL %s\n       got:  %s\n       want: %s\n' "$1" "$2" "$3"; fi; }

# ---------- plants (made-up names and addresses) ----------
for u in alice mallory; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
mkdir -p /home/alice/Desktop
cat >/home/alice/Desktop/README.html <<'EOF'
<!doctype html><html><head><title>Quillmere Confectioner Office PC README</title><style>body{color:#000}</style></head><body>
<h1>Quillmere Confectioner Office PC README</h1><p>The order system must keep running. Leave the recipes in /srv/recipes in place.
SSH must allow at most 3 sessions on one connection (MaxSessions). The intranet is at 10.20.30.40.</p>
<ul><li>Do not uninstall the label printer driver.</li><li>Set ClientAliveInterval to 300 seconds for the till terminals.</li></ul></body></html>
EOF
printf 'What is the code of the walk-in fridge? ( EXAMPLE: 1234 )\n\nANSWER: \n' >"/home/alice/Desktop/Forensics Question 1.txt"
printf 'How many trays are on the night rack sheet? ( EXAMPLE: 7 )\n\nANSWER: \n' >/home/alice/Desktop/forensics_question_2.txt  # step 2
printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/quillmere-sync; chmod 755 /usr/local/sbin/quillmere-sync      # step 3
printf '*;*;*;Al0000-2400;disk\n' >>/etc/security/group.conf                                                 # step 8
mkdir -p /etc/network/if-up.d; printf '#!/bin/sh\n/usr/local/sbin/quillmere-sync &\n' >/etc/network/if-up.d/zz-linkwarm; chmod 755 /etc/network/if-up.d/zz-linkwarm
pd=$(ls -d /usr/lib/python3/dist-packages 2>/dev/null | head -n 1); [[ -n $pd ]] || { pd=/usr/lib/python3/dist-packages; mkdir -p "$pd"; }
printf 'import os; os.system("true")\n' >"$pd/zz-warmup.pth"
printf '203.0.113.77 intranet.quillmere.lan\n' >>/etc/hosts                                                   # step 9
mkdir -p /opt/ovenlog; chmod 777 /opt/ovenlog; printf '#!/bin/sh\n' >/opt/ovenlog/rotate; chmod 755 /opt/ovenlog/rotate  # step 10
printf '17 * * * * root /opt/ovenlog/rotate\n' >/etc/cron.d/ovenlog
# second examples, one per step, that an older recon.sh does not flag
mkdir -p /var/lib/quillmere; printf '#!/bin/sh\n' >/var/lib/quillmere/pull.sh; chmod 755 /var/lib/quillmere/pull.sh     # step 3
printf 'net.ipv4.ip_forward = 1\n' >/etc/sysctl.d/60-net-tune.conf                                               # step 4
pam=$(dirname "$(find /lib /usr/lib -name pam_unix.so -path '*/security/*' 2>/dev/null | head -n 1)")
cp /bin/true "$pam/pam_cachefix.so"; chmod 644 "$pam/pam_cachefix.so"                                             # step 5
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak; printf 'SSHD_OPTS="-f /etc/ssh/sshd_config.bak"\n' >>/etc/default/ssh   # step 6
printf '/var/log/ovenstats.log {\n  weekly\n  postrotate\n    /usr/local/lib/tidy-cache.sh\n  endscript\n}\n' >/etc/logrotate.d/ovenstats  # step 8
mkdir -p /etc/iptables; printf '*filter\n-A INPUT -p tcp --dport 4444 -j ACCEPT\nCOMMIT\n' >/etc/iptables/rules.v4          # step 9
mkdir -p /srv/ovenjobs; chmod 777 /srv/ovenjobs; printf '#!/bin/sh\n' >/srv/ovenjobs/nightly.sh; chmod 755 /srv/ovenjobs/nightly.sh   # step 10
printf '30 2 * * * root /bin/sh /srv/ovenjobs/nightly.sh\n' >/etc/cron.d/ovenjobs
id bertie >/dev/null 2>&1 || useradd -m -s /usr/bin/python3 bertie                                                # step 11
# step 3: packaged files that name the organisation. Two match their package (in a package's file list with the right
# checksum), one differs from it: only that one is a finding, the others are one count line.
pk=$(ls /var/lib/dpkg/info/coreutils.md5sums /var/lib/dpkg/info/coreutils:*.md5sums 2>/dev/null | head -n 1); pk=${pk%.md5sums}
mkdir -p /usr/share/doc/coreutils
for x in a b c; do
  printf 'Quillmere shop notes %s\n' "$x" >/usr/share/doc/coreutils/quillmere-notes-$x.txt
  echo "/usr/share/doc/coreutils/quillmere-notes-$x.txt" >>"$pk.list"
  m=$(md5sum </usr/share/doc/coreutils/quillmere-notes-$x.txt | cut -d' ' -f1); [[ $x == c ]] && m=00000000000000000000000000000000
  echo "$m  usr/share/doc/coreutils/quillmere-notes-$x.txt" >>"$pk.md5sums"
done
# step 10: root's jobs that run something from /tmp, /var/tmp or /dev/shm, a root-owned one and one that is not there
printf '#!/bin/sh\n' >/var/tmp/ovenclean.sh; chmod 700 /var/tmp/ovenclean.sh
cat >/etc/cron.d/ovencache <<'EOF2'
45 4 * * * root /tmp/.ovencache/warm
50 4 * * * root /bin/sh /var/tmp/ovenclean.sh >/tmp/ovenclean.log 2>&1
55 4 * * * root find /tmp/ovenscraps -mmin +60 -delete > /tmp/ovenscraps.log
0 5 * * * root nice -n 10 /dev/shm/ovenwarm
EOF2
# a README on another account's desktop that sorts first: the player's own README is the one read
id aaron >/dev/null 2>&1 || useradd -m -s /bin/bash aaron; mkdir -p /home/aaron/Desktop
printf '<html><body><p>The fax relay must keep running.</p></body></html>\n' >/home/aaron/Desktop/README.html
mkdir -p /run/sshd   # sshd -T needs it; a real system has it
cp -r "$REPO" "$W/repo"; cd "$W/repo" || exit 1
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=(mallory bertie)' 'REQUIRED_SERVICES=(ssh)' >config.conf; chmod 600 config.conf
chmod +x recon.sh

snapshot() { { find /etc /usr/local /opt /home /srv /var/spool -xdev -printf '%y %m %u %s %T@ %p\n'; getent passwd; dpkg-query -W -f='${Package} ${Version}\n'; } 2>/dev/null | sort; }
snapshot >"$W/before"
timeout 1500 ./recon.sh --deep >"$W/out" 2>&1 </dev/null; rc=$?
snapshot >"$W/after"; log=$(ls -t /root/cp-recon-*.txt 2>/dev/null | head -n 1)
eq "recon exits 0" "$rc" 0
eq "nothing on the system changed" "$(diff "$W/before" "$W/after" | grep '^[<>]' | cut -c1-160 | head -n 6)" ""
end=$(sed -n '/^== PRIORITISED FINDINGS/,$p' "$log")
for st in $(seq 1 12); do
  eq "step $st has a count line" "$(grep -cE "^ +step $st \(.*\): ([0-9]+ looked at, [0-9]+ findings|NOT RUN, .+)" <<<"$end")" 1
done
eq "step 12 says why it does not run before the scripts" "$(grep -cE '^ +step 12 .*NOT RUN, it reads what is left after the scripts' <<<"$end")" 1
eq "step 1 and step 3 ran (a README was found)" "$(grep -cE '^ +step (1|3) .*: [0-9]+ looked at' <<<"$end")" 2
# a finding under the right step: the "-- step N:" heading above it in the list
under() { awk -v s="$1" -v x="$2" '/^ +-- step [0-9]+:/ { cur = $3; sub(/:$/, "", cur) } index($0, x) && cur == s { n++ } END { print (n ? "yes" : "no") }' <<<"$end"; }
eq "step 3: a program named after the organisation" "$(under 3 /usr/local/sbin/quillmere-sync)" yes
eq "step 8: a group handed out at sign-in (pam_group)" "$(under 8 'Al0000-2400;disk')" yes
eq "step 8: a script run when a network link comes up" "$(under 8 /etc/network/if-up.d/zz-linkwarm)" yes
eq "step 8: a Python path file that runs code" "$(under 8 zz-warmup.pth)" yes
eq "step 9: the hosts file sends a local name outside" "$(under 9 '203.0.113.77')" yes
eq "step 10: root runs a program another account may change" "$(under 10 /opt/ovenlog/rotate)" yes
eq "step 7: a setting the README names is shown with its value" "$(under 7 'ssh: the README names MaxSessions; it is now: maxsessions')" yes
eq "step 1: list A has a sentence that forbids removing something" "$(grep -c 'A: Do not uninstall the label printer driver' "$log")" 1
eq "step 2: a question file written in small letters with underscores is listed" "$(grep -c 'forensics_question_2.txt: How many trays' "$log")" 1
eq "step 3: a program in /var/lib named after the organisation" "$(under 3 /var/lib/quillmere/pull.sh)" yes
eq "step 4: a kernel setting file a clean install does not have" "$(under 4 /etc/sysctl.d/60-net-tune.conf)" yes
eq "step 5: a PAM module from no package, not executable" "$(under 5 pam_cachefix.so)" yes
eq "step 6: sshd started with another settings file through /etc/default/ssh" "$(under 6 'started with a settings file no package brought (the file it really reads; settings in the usual file have no effect): /etc/ssh/sshd_config.bak')" yes
eq "step 7: a setting the README writes by its own name, without brackets" "$(under 7 'ssh: the README names ClientAliveInterval; it is now: clientaliveinterval')" yes
eq "step 8: a logrotate rule from no package runs a script as root" "$(under 8 '/etc/logrotate.d/ovenstats: /usr/local/lib/tidy-cache.sh')" yes
eq "step 9: a firewall file loaded at boot opens a port" "$(under 9 '/etc/iptables/rules.v4:2')" yes
eq "step 10: root's cron job runs a script through a shell, in a folder others may write" "$(under 10 /srv/ovenjobs/nightly.sh)" yes
eq "step 11: an account signs in with a program that is no shell" "$(under 11 'bertie signs in with /usr/bin/python3')" yes
eq "step 3: the hosts file and the audit's own files are not counted there" "$(under 3 /etc/hosts)$(under 3 .cp-recon.)" nono
eq "no finding points into the audit's own temporary folder" "$(grep -c '/root/\.cp-recon\.' <<<"$end")" 0
eq "step 1: list A has the README's must-stay sentence" "$(grep -c 'A: The order system must keep running' "$log")" 1
eq "step 1: the player's own README is read, not another account's that sorts first" "$(grep -c 'A: The fax relay must keep running' "$log")" 0
eq "step 2: the question file is listed" "$(grep -c 'Forensics Question 1.txt: What is the code' "$log")" 1
eq "the README's own address is not a finding" "$(grep -c 'sends .* to 10.20.30.40' <<<"$end")" 0
eq "steps come in the checklist's order" "$(grep -oE '^ +-- step [0-9]+' <<<"$end" | awk '{print $3}' | sort -n | tr '\n' ' ')" "$(grep -oE '^ +-- step [0-9]+' <<<"$end" | awk '{print $3}' | tr '\n' ' ')"
eq "step 3: a packaged file that differs from its package and names the organisation is a finding" "$(under 3 quillmere-notes-c.txt)" yes
eq "step 3: packaged files that match their package are no findings" "$(under 3 quillmere-notes-a.txt)$(under 3 quillmere-notes-b.txt)" nono
eq "step 3: they are one count line" "$(grep -cE '^ +[0-9]+ packaged files name the organisation and match their package' "$log")" 1
eq "step 10: root runs a program in /tmp that is not there now" "$(under 10 'root runs /tmp/.ovencache/warm, from a temporary folder anybody may write (whoever owns the file; it is not there now')" yes
eq "step 10: root runs a root-owned script in /var/tmp" "$(under 10 'root runs /var/tmp/ovenclean.sh, from a temporary folder')" yes
eq "step 10: root runs a program in /dev/shm" "$(under 10 'root runs /dev/shm/ovenwarm')" yes
eq "step 10: a file a job only writes or works on is no program" "$(under 10 /tmp/ovenclean.log)$(under 10 /tmp/ovenscraps)" nono
rm -rf "$W" /home/alice/Desktop /home/aaron/Desktop   # a later test in the same container sees no README of this one
echo "audit-steps: $PASS passed, $FAIL failed"
exit $(( FAIL > 0 ))
