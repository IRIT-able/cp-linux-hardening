#!/usr/bin/env bash
# tests/sh/test-deep-audit.sh - recon.sh --deep from start to end, in a throwaway container (tests/run-tests.sh runs it):
#   every section the script names runs, and the findings list at the end is there
#   nothing on the system changes (every file outside its own log: type, mode, owner, size, time, link; accounts; packages)
#   what was planted for the test is in the P1 findings
#   a run that dies half-way does not look like a finished one, and a section that fails is named
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test adds users and files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /tmp/deep-audit.XXXXXX); FAIL=0
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       got:  %s\n       want: %s\n' "$1" "$2" "$3"; fi; }
ids() { sed -nE 's/^[[:space:]]*(sec|section) "(R[0-9]+) .*/\2/p' "$1" | sort -Vu | tr '\n' ' '; }          # the sections a script names
ran() { sed -nE 's/^== (R[0-9]+) .*==$/\1/p' "$1" | sort -Vu | tr '\n' ' '; }                               # the sections a log has

# ---------- plants ----------
for u in alice mallory; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
cp /bin/true /usr/local/bin/madeup-suid; chmod 4755 /usr/local/bin/madeup-suid
mkdir -p /opt/madeup; printf '#!/bin/sh\n' >/opt/madeup/run.sh; chmod 755 /opt/madeup/run.sh
printf '* * * * * root /opt/madeup/run.sh\n' >/etc/cron.d/madeup
cp -r "$REPO" "$W/repo"; cd "$W/repo" || exit 1
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=()' 'REQUIRED_SERVICES=()' >config.conf; chmod 600 config.conf
chmod +x recon.sh

snapshot() { # /root and /tmp themselves change time (the log, bash's own temporary files); /tmp/deep-audit.* is this test
  { find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path "$W" -o -path '/root/cp-recon-*' -o -path '/root/.cp-recon.*' \) -prune -o ! -path /root ! -path /tmp ! -path / -printf '%p\t%y\t%m\t%U:%G\t%s\t%T@\t%l\n'
    find /etc -xdev -type f -print0 | xargs -0 sha256sum; getent passwd; getent group; dpkg-query -W -f='${Package} ${Version} ${Status}\n'; } 2>/dev/null | sort; }
newest() { ls -t /root/cp-recon-*.txt 2>/dev/null | head -n 1; }

# ---------- a full run ----------
snapshot >"$W/before"; s=$SECONDS
timeout 1500 ./recon.sh --deep >"$W/out" 2>&1 </dev/null; rc=$?; took=$((SECONDS - s))
snapshot >"$W/after"; log=$(newest)
check "exits 0" "$rc" 0
check "every section of the script ran" "$(ran "$log")" "$(ids recon.sh)"
check "the findings list at the end is there" "$(grep -c '^== PRIORITISED FINDINGS' "$log")" 1
if grep -q 'COMPLETE: all sections ran' recon.sh; then check "and the completion line" "$(grep -c 'COMPLETE: all sections ran' "$log")" 1; fi
check "no shell error on the terminal" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -n 3)" ""
check "nothing on the system changed" "$(diff "$W/before" "$W/after" | grep '^[<>]' | cut -c1-200 | head -n 12)" ""
list=$(sed -n '/^== PRIORITISED FINDINGS/,$p' "$log")
for x in madeup-suid mallory /opt/madeup/run.sh; do check "planted $x is a finding" "$(grep -cE "^ +[0-9]+ +P[12] .*$x" <<<"$list" | sed 's/^[1-9][0-9]*$/found/')" found; done
echo "     (took $took s)"

# ---------- a run that dies half-way ----------
third=$(ids recon.sh | cut -d' ' -f3)
sed -E "/^(sec|section) \"$third /a : \"\$CP_TEST_NOT_SET\"" recon.sh >recon-dies.sh; chmod +x recon-dies.sh; rm -f /root/cp-recon-*; 
timeout 1500 ./recon-dies.sh >"$W/out2" 2>&1 </dev/null; rc=$?; log=$(newest)
check "a crash gives a nonzero exit" "$(( rc != 0 ))" 1
check "a crash leaves no findings list and no completion line" "$(grep -cE '^== PRIORITISED|COMPLETE' "$log")" 0
check "and the sections after it are missing" "$(ran "$log" | wc -w)" 3

# ---------- a section that fails ----------
if grep -qE '^failed\(\)' recon.sh; then
  sed -E "/^(sec|section) \"$third /a failed \"made-up reason\"" recon.sh >recon-fails.sh; chmod +x recon-fails.sh; rm -f /root/cp-recon-*
  timeout 1500 ./recon-fails.sh >"$W/out3" 2>&1 </dev/null; log=$(newest)
  check "a failed section is named in its place and in the summary" "$(grep -c 'made-up reason' "$log")" 2
  check "and the sections after it still run" "$(ran "$log")" "$(ids recon.sh)"
else echo "SKIP a failed section is named: this recon.sh has no way to report one yet (only a crash shows)"; fi
rm -rf "$W"
exit $FAIL
