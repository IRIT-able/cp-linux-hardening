#!/usr/bin/env bash
# freebsd/lib/pf.sh pf_anchor_files lists the anchors pf.conf loads from their own files, and 40-firewall.sh runs the
# pass-in check over each of them, so an anchor that lets in a port no required service uses makes pf.conf be
# rewritten. Offline: the helper on sample text, the check on its output, and that 40-firewall.sh uses it.
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/common.sh
. "$HERE/../lib/common.sh" 2>/dev/null
# shellcheck source=../lib/pf.sh
. "$HERE/../lib/pf.sh"
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
T=$(mktemp -d)
cat >"$T/pf.conf" <<'CONF'
set skip on lo0
block in log all
pass in proto tcp to port { 22 655 } keep state
anchor "yard"
load anchor "yard" from "/etc/pf.anchors/yard"
# load anchor "old" from "/etc/pf.anchors/old"
anchor "blacklistd/*" in on vtnet0
CONF
eq "anchor files listed (comments and file-less anchors skipped)" "yard /etc/pf.anchors/yard" "$(pf_anchor_files "$T/pf.conf")"
printf 'pass in quick proto tcp to port 4925 keep state\npass in proto udp to port 655\n' >"$T/yard"
eq "pass-in ports of the anchor file" $'PORT 4925\nPORT 655' "$(pf_inbound "$T/yard")"
printf 'pass in quick all\n' >"$T/wide"; eq "a port-less pass in the anchor" ANY "$(pf_inbound "$T/wide")"
eq "40-firewall.sh checks each anchor file" 1 "$(grep -c 'done < <(pf_anchor_files "$PFC")' "$HERE/../40-firewall.sh")"
eq "... and flags a port nobody requires" 1 "$(grep -c 'anchor \$anm (\$af) lets in port' "$HERE/../40-firewall.sh")"
rm -rf "$T"
echo "pf-anchor: $pass passed, $fail failed"; (( fail == 0 ))
