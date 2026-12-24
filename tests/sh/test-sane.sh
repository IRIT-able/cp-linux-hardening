#!/usr/bin/env bash
# 50-services.sh SANE section: saned.conf "+" and every-address lines off, net.conf hosts not in SANE_NET_KEEP off,
# a dll.d backend list from no package removed, saned.conf not writable by others; a packaged dll.d file, the README's
# network, data_portrange and connect_timeout stay. Runs as root in a container with sane-utils installed.
if (( EUID != 0 )); then echo "sane: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/sane.d/saned.conf ]] || { echo "sane: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
D=/etc/sane.d; cp -a $D /root/qa-sane.d
printf '%s\n' '10.40.0.0/24' '+' '0.0.0.0/0' 'data_portrange = 10000 - 10100' >>$D/saned.conf; chmod 664 $D/saned.conf
printf '%s\n' 'connect_timeout = 30' 'scan.qa-outside.invalid' 'scanpc.qa.lan' 'localhost' >>$D/net.conf
mkdir -p $D/dll.d; printf 'qafakebackend\n' >$D/dll.d/qafake
pk=$(dpkg -S "$D/dll.d/*" 2>/dev/null | head -1 | sed 's/.*: //')
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nSANE_NET_KEEP=(scanpc.qa.lan)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
eq "saned.conf + off" 0 "$(act $D/saned.conf | grep -cx '+')"
eq "saned.conf 0.0.0.0/0 off" 0 "$(act $D/saned.conf | grep -cx '0.0.0.0/0')"
eq "the README's network kept" 1 "$(act $D/saned.conf | grep -cx '10.40.0.0/24')"
eq "data_portrange kept" 1 "$(act $D/saned.conf | grep -c 'data_portrange = 10000 - 10100')"
eq "saned.conf not writable by others" 0 "$(( 8#$(stat -c %a $D/saned.conf) & 8#022 ))"
eq "net.conf outside host off" 0 "$(act $D/net.conf | grep -c 'qa-outside')"
eq "net.conf SANE_NET_KEEP host and localhost kept" "2" "$(act $D/net.conf | grep -cxE 'scanpc\.qa\.lan|localhost')"
eq "net.conf connect_timeout kept" 1 "$(act $D/net.conf | grep -c 'connect_timeout = 30')"
eq "dll.d list from no package removed" 0 "$(ls $D/dll.d/qafake 2>/dev/null | wc -l)"
[[ -n $pk ]] && eq "packaged dll.d file kept" 1 "$(ls $D/dll.d/ | grep -vc qafake | awk '{print ($1>=1)}')"
rm -rf $D; cp -a /root/qa-sane.d $D
echo "sane: $pass passed, $fail failed"; (( fail == 0 ))
