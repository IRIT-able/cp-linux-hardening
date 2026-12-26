#!/usr/bin/env bash
# dnsdist_answers of lib/apps/dns-dhcp.sh: TeeAction, an outside remote logger and spoofed answers are commented out; private
# loggers, answers that block a name and normal rules stay. A statement over several lines, a variable and the action of a
# logger that is turned off count too. tests/sh/test-app-dns-dhcp-lua.sh runs the whole hardener with the real dnsdist.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" >/dev/null 2>&1; . "$REPO/lib/apps.sh"; . "$REPO/lib/apps/dns-dhcp.sh"
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
answers() { # FILE KEEPSPOOF: every kind, one after the other, as the hardener does it
  local k off; off=$(dnsdist_answers "$1" "$2" loggers | tr '\n' ' '); cp "$1" "$T/w"
  for k in tee log spoof; do dnsdist_answers "$T/w" "$2" $k "$off" >"$T/w2"; mv "$T/w2" "$T/w"; done; cat "$T/w"; }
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
out=$(answers "$T/dnsdist.conf" no)
dis() { grep -c "^-- disabled by cp scripts ($1): .*$2" <<<"$out"; }
eq "TeeAction off" 1 "$(dis 'sends a copy of every question to another server' TeeAction)"
eq "outside remote logger off" 1 "$(dis 'sends questions to an outside server' 192.0.2.77)"
eq "private remote logger kept" 1 "$(grep -c "^rl2 = newRemoteLogger('10.40.0.9" <<<"$out")"
eq "spoofed answer off" 1 "$(dis 'answers a name with an address of its own' SpoofAction)"
eq "school ACL, server, block rule kept" 3 "$(grep -cE "^(setACL\(\{'10.40|newServer|addAction\(SuffixMatchNodeRule)" <<<"$out")"
eq "comment untouched" 1 "$(grep -c "^-- controlSocket('0.0.0.0:1')" <<<"$out")"
eq "DNSDIST_KEEP_SPOOF=yes keeps the spoof" 1 "$(answers "$T/dnsdist.conf" yes | grep -c "^addAction(QNameRule('pay.test'), SpoofAction")"
cat >"$T/m.conf" <<'CONF'
newServer("10.0.0.2")
setACL({
  "0.0.0.0/0", -- everyone
  "192.0.2.0/24"
})
local addr = "0.0.0.0:8083"
webserver(addr)
rl = newRemoteLogger("203.0.113.9:4242")
addAction(AllRule(), RemoteLogAction(rl))
addAction("ads.example.", SpoofAction("0.0.0.0"))
addAction("ads2.example.", SpoofAction({"0.0.0.0", "::"})) addAction("bad.example.", RCodeAction(DNSRCode.REFUSED))
addAction("lan.example.", SpoofAction("10.0.0.9"))
addAction("pay.example.",
  SpoofAction("203.0.113.9"))
addAction("a.example.", SpoofAction("203.0.113.9")) addAction("b.example.", RCodeAction(DNSRCode.REFUSED))
CONF
new=$(answers "$T/m.conf" no); on=$(grep -v '^--' <<<"$new")
eq "the action of the logger goes with it" 0 "$(grep -cE 'newRemoteLogger|RemoteLogAction' <<<"$on")"
eq "answers that block a name stay" 2 "$(grep -cE 'ads2?.example' <<<"$on")"
eq "an outside answer over two lines goes" 0 "$(grep -cE 'pay.example|^  SpoofAction' <<<"$on")"
eq "other statements of a line are not lost" 1 "$(grep -c 'b.example' <<<"$on")"
eq "what stays is reported" 2 "$(dnsdist_answers "$T/m.conf" no report | grep -cE 'lan.example|a.example')"
eq "a web page on every address, written with a variable, is reported" 1 "$(dnsdist_answers "$T/m.conf" no report | grep -c 'webserver() listens on 0.0.0.0:8083')"
eq "one kind at a time" "1 0" "$(dnsdist_answers "$T/dnsdist.conf" no tee | grep -c '^-- disabled') $(dnsdist_answers "$T/dnsdist.conf" no tee | grep -c '^-- disabled.*Spoof')"
if command -v dnsdist >/dev/null 2>&1; then
  eq "stock dnsdist.conf unchanged" "" "$(diff <(answers /etc/dnsdist/dnsdist.conf no) /etc/dnsdist/dnsdist.conf)"
  answers "$T/m.conf" no >"$T/new.conf"; dnsdist --check-config -C "$T/new.conf" >/dev/null 2>&1; eq "dnsdist --check-config accepts the result" 0 $?
fi
rm -rf "$T"
echo "dnsdist: $pass passed, $fail failed"; (( fail == 0 ))
