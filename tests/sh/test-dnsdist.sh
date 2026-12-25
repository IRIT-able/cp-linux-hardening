#!/usr/bin/env bash
# lib/common.sh dnsdist_conf_stream / dnsdist_harden: a console or web server on another address than the machine
# itself, an ACL for every address, TeeAction, an outside remote logger and spoofed answers are commented out; the
# machine-only console, private loggers, answers that block a name and normal rules stay. A statement over several
# lines, a variable, an included folder and the action of a logger that is turned off count too. With dnsdist installed (as root in a container) the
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
new=$(dnsdist_conf_stream "$T/m.conf" no); on=$(grep -v '^--' <<<"$new")
eq "ACL over several lines: only everyone goes" 'setACL({"192.0.2.0/24"})' "$(grep ACL <<<"$on")"
eq "a variable's address is read" 0 "$(grep -c webserver <<<"$on")"
eq "the action of the logger goes with it" 0 "$(grep -cE 'newRemoteLogger|RemoteLogAction' <<<"$on")"
eq "answers that block a name stay" 2 "$(grep -cE 'ads2?.example' <<<"$on")"
eq "an outside answer over two lines goes" 0 "$(grep -cE 'pay.example|^  SpoofAction' <<<"$on")"
eq "other statements of a line are not lost" 1 "$(grep -c 'b.example' <<<"$on")"
eq "what stays is reported" 2 "$(dnsdist_conf_stream "$T/m.conf" no report | grep -cE 'lan.example|a.example')"
if (( EUID == 0 )) && command -v dnsdist >/dev/null 2>&1; then
  eq "stock dnsdist.conf unchanged" "" "$(diff <(dnsdist_conf_stream /etc/dnsdist/dnsdist.conf no) /etc/dnsdist/dnsdist.conf)"
  dnsdist_conf_stream "$T/dnsdist.conf" no >"$T/new.conf"
  dnsdist --check-config -C "$T/new.conf" >/dev/null 2>&1; eq "dnsdist --check-config accepts the result" 0 $?
  timeout 5 dnsdist --supervised --disable-syslog -C "$T/new.conf" >"$T/run.log" 2>&1; rc=$?
  eq "dnsdist starts with it (still running at the time limit)" 124 "$rc"
  dnsdist_conf_stream "$T/m.conf" no >"$T/new2.conf"; dnsdist --check-config -C "$T/new2.conf" >/dev/null 2>&1; eq "--check-config accepts the second result" 0 $?
  # The whole hardener on a file with an included folder, and on one where a logger is used in a way that is not known.
  export CP_STATE_DIR="$T/state" CP_TS=qa; MODE=apply; FORENSICS_DONE=yes; CP_LOG="$T/log"; CP_BACKUP="$T/bk"; CP_WARN="$T/warn"; DNSDIST_KEEP_SPOOF=no
  mkdir -p "$T/conf.d" "$T/stub"; printf '#!/bin/sh\necho "$*" >>%s/calls\ncase "$*" in "is-active"*) exit 1;; esac\n' "$T" >"$T/stub/systemctl"; chmod +x "$T/stub/systemctl"; PATH="$T/stub:$PATH"
  printf 'newServer("10.0.0.2")\nincludeDirectory("%s/conf.d")\n' "$T" >"$T/i.conf"; printf 'controlSocket("0.0.0.0:5199")\n' >"$T/conf.d/a.conf"
  dnsdist_harden "$T/i.conf" >"$T/o1" 2>&1; eq "an included file is hardened" 1 "$(grep -c '^-- disabled by cp scripts (console' "$T/conf.d/a.conf")"
  dnsdist_harden "$T/i.conf" >"$T/o2" 2>&1; eq "a second run says OK" 1 "$(grep -c '\[OK\]' "$T/o2")"
  printf 'newServer("10.0.0.2")\nsetACL({"0.0.0.0/0"})\ncontrolSocket("0.0.0.0:5199")\nrl = newRemoteLogger("203.0.113.9:4242")\nlogs = {rl:toString()}\n' >"$T/u.conf"
  if dnsdist --check-config -C "$T/u.conf" >/dev/null 2>&1; then
    dnsdist_harden "$T/u.conf" >"$T/o3" 2>&1
    eq "the console and ACL are closed although the logger cannot go" 2 "$(grep -cE '^-- disabled by cp scripts \((console|lets in)' "$T/u.conf")"
    eq "... the logger is named as still in effect" 1 "$(grep -c 'STILL in effect' "$T/o3")"
  else echo "skipped: this dnsdist has no toString on a logger"; fi
  eq "a stopped dnsdist is not started" 0 "$(grep -c '^restart' "$T/calls")"
fi
rm -rf "$T"
echo "dnsdist: $pass passed, $fail failed"; (( fail == 0 ))
