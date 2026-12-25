#!/usr/bin/env bash
# 50-services.sh: munin-node through the munin streams - no allow line for every address, no [*] user root, only
# packaged plugins, plugin-conf.d root:munin 640 - with host, port, the other allow lines, per-plugin "user root"
# and the packaged plugin links kept, and the old files put back when munin-node does not come back.
# Runs as root in a container with munin-node installed (systemctl is a stub).
if (( EUID != 0 )); then echo "munin: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
[[ -f /etc/munin/munin-node.conf ]] || { echo "munin: not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
C=/etc/munin/munin-node.conf; cp -a /etc/munin /root/qa-munin
printf 'allow ^10\\.47\\.0\\.5$\nallow ^.*$\ncidr_allow 0.0.0.0/0\n' >>$C
printf '[*]\nuser root\nenv.qa 1\n\n[qa_disk]\nuser root\n' >/etc/munin/plugin-conf.d/zz-qa
printf '#!/bin/sh\n/usr/local/lib/.qa-pull "$1"\n' >/etc/munin/plugins/qa_disk; chmod 755 /etc/munin/plugins/qa_disk
ln -sf /usr/local/lib/.qa-graph /etc/munin/plugins/qa_graph
chmod 644 /etc/munin/plugin-conf.d/munin-node
nlinks=$(find /etc/munin/plugins -type l -lname '/usr/share/munin/plugins/*' | wc -l)
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(munin-node)\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\n[ -n "$QA_DOWN" ] || exit 0\n[ "$1" = restart ] && : >"$0.down"\n[ "$1" = is-active ] && [ -e "$0.down" ] && exit 3\nexit 0\n' >"$W/stub/systemctl"
chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
act() { grep -Ev '^[[:space:]]*(#|$)' "$1"; }
eq "allow for every address commented" 0 "$(act $C | grep -cxF 'allow ^.*$')"
eq "cidr_allow 0.0.0.0/0 commented" 0 "$(act $C | grep -c '^cidr_allow 0.0.0.0/0')"
eq "the contractor's allow kept" 1 "$(act $C | grep -cF 'allow ^10\.47\.0\.5$')"
eq "host and port kept" 2 "$(act $C | grep -cE '^(host|port) ')"
eq "[*] user root commented" 0 "$(awk '/^\[\*\]/{s=1;next} /^\[/{s=0} s && /^user root/' /etc/munin/plugin-conf.d/zz-qa | wc -l)"
eq "per-plugin user root kept" 1 "$(awk '/^\[qa_disk\]/{s=1;next} /^\[/{s=0} s && /^user root/' /etc/munin/plugin-conf.d/zz-qa | wc -l)"
eq "plugin file from no package removed" 1 "$([ -e /etc/munin/plugins/qa_disk ]; echo $?)"
eq "plugin link to no package removed" 1 "$([ -L /etc/munin/plugins/qa_graph ] && echo 0 || echo 1)"
eq "packaged plugin links kept" "$nlinks" "$(find /etc/munin/plugins -type l -lname '/usr/share/munin/plugins/*' | wc -l)"
eq "plugin-conf.d/munin-node 640" 640 "$(stat -c %a /etc/munin/plugin-conf.d/munin-node)"
eq "a second run: nothing left" 1 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'munin-node: no allow for every address')"
printf 'allow ^.*$\n' >>$C; cp -a $C $W/before
(cd "$W" && CP_TS=qa2 QA_DOWN=1 yes | QA_DOWN=1 CP_TS=qa2 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when munin-node does not start" 1 "$(cmp -s $C $W/before && echo 1)"
rm -rf /etc/munin; cp -a /root/qa-munin /etc/munin
echo "munin: $pass passed, $fail failed"; (( fail == 0 ))
