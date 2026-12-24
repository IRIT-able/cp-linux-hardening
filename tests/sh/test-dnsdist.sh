#!/usr/bin/env bash
# lib/common.sh dnsdist_conf_stream / dnsdist_harden: a console or web server on another address than the machine
# itself, an ACL for every address, TeeAction, an outside remote logger and spoofed answers are commented out; the
# machine-only console, private loggers and normal rules stay. With dnsdist installed (as root in a container) the
# result passes dnsdist --check-config, the stock file is unchanged, and dnsdist starts with it.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/dnsdist.conf" <<'CONF'
-- a test resolver front end
setLocal('127.0.0.1:5353')
setACL({'10.40.0.0/16', '127.0.0.0/8'})
newServer({address='10.40.0.3', name='upstream'})
deny = newSuffixMatchNode()
deny:add('blocked.test')
addAction(SuffixMatchNodeRule(deny), RCodeAction(DNSRCode.REFUSED))
addACL('0.0.0.0/0')
controlSocket('0.0.0.0:5199') setKey('c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=')
webserver('0.0.0.0:8083')
addAction(QNameRule('pay.test'), SpoofAction('203.0.113.9'))
addAction(AllRule(), TeeAction('198.51.100.40'))
rl = newRemoteLogger('192.0.2.77:4242')
rl2 = newRemoteLogger('10.40.0.9:4242')
-- controlSocket('0.0.0.0:1')
CONF
out=$(dnsdist_conf_stream "$T/dnsdist.conf" no)
dis() { grep -c "^-- disabled by cp scripts ($1): .*$2" <<<"$out"; }
eq "console on every address off" 1 "$(dis 'console reachable from other machines' "controlSocket('0.0.0.0")"
eq "web server on every address off" 1 "$(dis 'web server reachable from other machines' webserver)"
eq "ACL for everyone off" 1 "$(dis 'lets in every address' "addACL('0.0.0.0/0')")"
eq "TeeAction off" 1 "$(dis 'sends a copy of every question to another server' TeeAction)"
eq "outside remote logger off" 1 "$(dis 'sends questions to an outside server' 192.0.2.77)"
eq "private remote logger kept" 1 "$(grep -c "^rl2 = newRemoteLogger('10.40.0.9" <<<"$out")"
eq "spoofed answer off" 1 "$(dis 'answers a name with an address of its own' SpoofAction)"
eq "school ACL, server, block rule kept" 3 "$(grep -cE "^(setACL\(\{'10.40|newServer|addAction\(SuffixMatchNodeRule)" <<<"$out")"
eq "comment untouched" 1 "$(grep -c "^-- controlSocket('0.0.0.0:1')" <<<"$out")"
eq "DNSDIST_KEEP_SPOOF=yes keeps the spoof" 1 "$(dnsdist_conf_stream "$T/dnsdist.conf" yes | grep -c "^addAction(QNameRule('pay.test'), SpoofAction")"
eq "console on 127.0.0.1 kept" "controlSocket('127.0.0.1:5199')" "$(printf "controlSocket('127.0.0.1:5199')\n" >"$T/lo.conf"; dnsdist_conf_stream "$T/lo.conf" no)"
if (( EUID == 0 )) && command -v dnsdist >/dev/null 2>&1; then
  eq "stock dnsdist.conf unchanged" "" "$(diff <(dnsdist_conf_stream /etc/dnsdist/dnsdist.conf no) /etc/dnsdist/dnsdist.conf)"
  dnsdist_conf_stream "$T/dnsdist.conf" no >"$T/new.conf"
  dnsdist --check-config -C "$T/new.conf" >/dev/null 2>&1; eq "dnsdist --check-config accepts the result" 0 $?
  timeout 5 dnsdist --supervised --disable-syslog -C "$T/new.conf" >"$T/run.log" 2>&1; rc=$?
  eq "dnsdist starts with it (still running at the time limit)" 124 "$rc"
fi
rm -rf "$T"
echo "dnsdist: $pass passed, $fail failed"; (( fail == 0 ))
