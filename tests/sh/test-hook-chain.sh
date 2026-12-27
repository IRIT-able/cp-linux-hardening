#!/usr/bin/env bash
# 100-persistence.sh as root in a container: when a hook line is taken out, the program it ran goes too (from no package), and
# what that program starts: two levels. A program HOOK_KEEP names, one another setting file names too, a file the program
# only writes, one a unit outside /etc or a wrapper script that stays runs, one a job names by its bare name, and the third level stay. CHAIN_FIX="no" takes out the line alone. A copy of each removed file is kept.
if (( EUID != 0 )); then echo "hook-chain: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
[[ -f /etc/anacrontab ]] && cp -a /etc/anacrontab /root/anacrontab.qa
plant() {
  mkdir -p /opt/qa /srv/shop/bin
  printf '#!/bin/sh\n/opt/qa/stage2 >/opt/qa/out.log\n/opt/qa/shared\n/srv/shop/bin/report\n/opt/qa/unitprog\n/opt/qa/wrapped\n/opt/qa/qa-barecron\n/opt/qa/qa-barecd\n' >/opt/qa/stage1
  # two more that other jobs name by their bare name only: a crontab with PATH=, and a script in a home's bin with "cd DIR && ./x"
  printf '#!/bin/sh\necho b\n' >/opt/qa/qa-barecron; printf '#!/bin/sh\necho c\n' >/opt/qa/qa-barecd; chmod 755 /opt/qa/qa-barecron /opt/qa/qa-barecd
  mkdir -p /etc/cron.d /home/qauser/bin; printf 'PATH=/opt/qa:/usr/bin:/bin\n15 3 * * * root qa-barecron\n' >/etc/cron.d/qa-bare
  printf '#!/bin/sh\ncd /opt/qa && ./qa-barecd\n' >/home/qauser/bin/nightly; chmod 755 /home/qauser/bin/nightly
  # a unit outside /etc and a wrapper script that stay run these two as well
  printf '#!/bin/sh\necho u\n' >/opt/qa/unitprog; printf '#!/bin/sh\necho w\n' >/opt/qa/wrapped; chmod 755 /opt/qa/unitprog /opt/qa/wrapped
  mkdir -p /usr/lib/systemd/system /usr/local/bin
  printf '[Service]\nExecStart=/opt/qa/unitprog\n' >/usr/lib/systemd/system/qa-keep.service
  printf '#!/bin/sh\n/opt/qa/wrapped\n' >/usr/local/bin/qa-wrap; chmod 755 /usr/local/bin/qa-wrap
  printf '#!/bin/sh\n/opt/qa/stage3\n' >/opt/qa/stage2
  printf '#!/bin/sh\necho 3\n' >/opt/qa/stage3; printf '#!/bin/sh\necho s\n' >/opt/qa/shared; printf '#!/bin/sh\necho r\n' >/srv/shop/bin/report
  chmod 755 /opt/qa/stage1 /opt/qa/stage2 /opt/qa/stage3 /opt/qa/shared /srv/shop/bin/report; echo x >/opt/qa/out.log
  printf 'SHELL=/bin/sh\n1 5 qa.job /opt/qa/stage1\n' >/etc/anacrontab
  printf 'helper=/opt/qa/shared\n' >/etc/qa-other.conf
}
W=$(mktemp -d); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nPERSIST_FIX="no"\nPERSIST_UNIT_FIX="no"\nHOOK_KEEP=("/srv/shop/bin")\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
run() { (cd "$W" && yes | bash ./100-persistence.sh "$1" >"$W/$2" 2>&1); }
there() { local f r=""; for f; do [[ -e $f ]] && r+="1 " || r+="0 "; done; echo "${r% }"; }
plant; cfg; run --audit a1
eq "audit names both levels and changes nothing" "1 1 1 1" "$(grep 'WOULD CHANGE' "$W/a1" | grep -c 'remove /opt/qa/stage1 too') $(grep 'WOULD CHANGE' "$W/a1" | grep -c 'remove /opt/qa/stage2 too') $(there /opt/qa/stage1 /opt/qa/stage2)"
run --apply o1
eq "the job line goes" 0 "$(grep -c '^[^#].*stage1' /etc/anacrontab)"
eq "the program it ran and the one that starts go" "0 0" "$(there /opt/qa/stage1 /opt/qa/stage2)"
eq "the third level, the data file, the shared and the kept program stay" "1 1 1 1" "$(there /opt/qa/stage3 /opt/qa/out.log /opt/qa/shared /srv/shop/bin/report)"
eq "the shared one is named with the file that names it" 1 "$(grep -c '/opt/qa/shared, which /opt/qa/stage1 ran, stays: /etc/qa-other.conf' "$W/o1")"
eq "a program a unit outside /etc runs stays and is named" "1 1" "$(there /opt/qa/unitprog) $(grep -cE '/opt/qa/unitprog, which /opt/qa/stage1 ran, stays: (/usr)?/lib/systemd/system/qa-keep.service' "$W/o1")"
eq "a program a kept wrapper script runs stays and is named" "1 1 1" "$(there /opt/qa/wrapped /usr/local/bin/qa-wrap) $(grep -c '/opt/qa/wrapped, which /opt/qa/stage1 ran, stays: /usr/local/bin/qa-wrap' "$W/o1")"
eq "programs other jobs name by their bare name stay and are named" "1 1 1 1" "$(there /opt/qa/qa-barecron /opt/qa/qa-barecd) $(grep -c '/opt/qa/qa-barecron, which /opt/qa/stage1 ran, stays: /etc/cron.d/qa-bare' "$W/o1") $(grep -c '/opt/qa/qa-barecd, which /opt/qa/stage1 ran, stays: /home/qauser/bin/nightly' "$W/o1")"
eq "copies are kept" 2 "$(find "$W/state" -path '*cp-backup*' \( -name stage1 -o -name stage2 \) | wc -l)"
eq "no step failed" 0 "$(grep -c FAILED "$W/o1")"
# which lines still run a program
q() { printf '%s\n' "$1" >"$W/qf"; (cd "$W" && P1=$W/qf bash -c '. lib/common.sh >/dev/null 2>&1; _chain_runs "$P1" /opt/qa/x+1 && echo yes || echo no'); }
eq "a loop, a quoted call and a second use count; a comment, a test, a longer path do not" "yes yes yes no no no no" \
  "$(q 'until /opt/qa/x+1; do') $(q '"/opt/qa/x+1" &') $(q '[ -x /opt/qa/x+1 ] && /opt/qa/x+1') $(q ' # /opt/qa/x+1') $(q 'if [ -x "/opt/qa/x+1" ]; then') $(q '/opt/qa/x+1.d/y') $(q 'echo hello')"
# another active line that only starts with the same path is no use of the program: it still goes
rm -rf /opt/qa; plant; printf '1 6 qa.two /usr/bin/true /opt/qa/stage1.d\n' >>/etc/anacrontab; cfg; run --apply o3
eq "a longer path in the same file does not keep it" "0 0" "$(there /opt/qa/stage1 /opt/qa/stage2)"
rm -rf /opt/qa; plant; cfg 'CHAIN_FIX="no"'; run --apply o2
eq "CHAIN_FIX=no: the line goes, the programs stay" "0 1 1" "$(grep -c '^[^#].*stage1' /etc/anacrontab) $(there /opt/qa/stage1 /opt/qa/stage2)"
rm -rf "$W" /opt/qa /srv/shop /etc/qa-other.conf /etc/anacrontab /usr/lib/systemd/system/qa-keep.service /usr/local/bin/qa-wrap /etc/cron.d/qa-bare /home/qauser; [[ -f /root/anacrontab.qa ]] && mv /root/anacrontab.qa /etc/anacrontab
echo "hook-chain: $pass passed, $fail failed"; (( fail == 0 ))
