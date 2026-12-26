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
sed -i -E '/^[#[:space:]]*(timeout|global_timeout|log_level)[[:space:]]/d' $C; printf 'timeout 600\nglobal_timeout 7200\nlog_level 9\n' >>$C
mkdir -p /usr/local/lib/qa; printf '#!/bin/sh\nexec "$@"\n' >/usr/local/lib/qa/uptime-wrap; chmod 755 /usr/local/lib/qa/uptime-wrap
printf '[uptime]\ncommand /usr/local/lib/qa/uptime-wrap %%c\n\n[cpu]\ncommand /usr/bin/nice -n 5 %%c\n\n[df*]\nenv.warning 99\nenv.critical 100\n' >/etc/munin/plugin-conf.d/zz-qb
printf '[*]\nuser root\nenv.qa 1\n\n[qa_disk]\nuser root\n' >/etc/munin/plugin-conf.d/zz-qa
printf '#!/bin/sh\n/usr/local/lib/.qa-pull "$1"\n' >/etc/munin/plugins/qa_disk; chmod 755 /etc/munin/plugins/qa_disk
ln -sf /usr/local/lib/.qa-graph /etc/munin/plugins/qa_graph
chmod 644 /etc/munin/plugin-conf.d/munin-node
nlinks=$(find /etc/munin/plugins -type l -lname '/usr/share/munin/plugins/*' | wc -l)
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(munin-node)\nMUNIN_DF_WARNING="85"\n' >>"$W/config.conf"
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
eq "timeouts and log level back to the package's" "60 900 4" "$(awk '$1 ~ /^(timeout|global_timeout|log_level)$/ {printf "%s ", $2}' $C | sed 's/ $//')"
eq "a command from no package commented, the packaged one kept" "0 1" "$(grep -c '^command /usr/local/lib/qa/uptime-wrap' /etc/munin/plugin-conf.d/zz-qb) $(grep -c '^command /usr/bin/nice' /etc/munin/plugin-conf.d/zz-qb)"
eq "df limits: the README's warning, the package's critical" "85 98" "$(awk '$1 == "env.warning" {w = $2} $1 == "env.critical" {c = $2} END {print w, c}' /etc/munin/plugin-conf.d/zz-qb)"
eq "the package file gets the README warning too, its critical stays" "85 98" "$(awk '/^\[df\*\]/{s=1;next} /^\[/{s=0} s && $1 == "env.warning" {w = $2} s && $1 == "env.critical" {c = $2} END {print w, c}' /etc/munin/plugin-conf.d/munin-node)"
eq "munin's own parser reads the settings" ok "$(perl -MMunin::Node::Config -e 'Munin::Node::Config->instance->parse_config_from_file($ARGV[0]); print "ok"' $C 2>&1)"
eq "plugin-conf.d/munin-node 640" 640 "$(stat -c %a /etc/munin/plugin-conf.d/munin-node)"
eq "a second run: nothing left" 1 "$(cd "$W" && CP_TS=qa1 yes | bash ./50-services.sh --apply 2>&1 | grep -c 'munin-node: no allow for every address')"
printf 'allow ^.*$\n' >>$C; cp -a $C $W/before
(cd "$W" && CP_TS=qa2 QA_DOWN=1 yes | QA_DOWN=1 CP_TS=qa2 bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "files put back when munin-node does not start" 1 "$(cmp -s $C $W/before && echo 1)"
# The rules alone: comments behind a value, the last allow line, the README's server.
. "$REPO/lib/common.sh" >/dev/null 2>&1; set +u; MUNIN_ALLOW=(); lines() { munin_node_conf_stream "$1" | grep -E '^(cidr_)?allow ' | paste -sd'|'; }
P='cidr_allow 10.0.0.0/8|cidr_allow 172.16.0.0/12|cidr_allow 192.168.0.0/16'; ME='allow ^127\.0\.0\.1$|allow ^::1$'
printf 'host *\nallow ^.*$ # the graphs\n' >"$W/m"; eq "the only allow line went: munin-node would answer everybody" "$ME|$P" "$(lines "$W/m")"
printf 'host *\n' >"$W/m"; eq "no allow line at all" "$ME|$P" "$(lines "$W/m")"
munin_node_conf_stream "$W/m" >"$W/m1"; eq "added once" "" "$(diff "$W/m1" <(munin_node_conf_stream "$W/m1"))"
printf 'allow ^127\\.0\\.0\\.1$\nallow ^10\\.47\\.0\\.5$\nallow .*\n' >"$W/m"; eq "a server that is named: nothing is added" 'allow ^127\.0\.0\.1$|allow ^10\.47\.0\.5$' "$(lines "$W/m")"
MUNIN_ALLOW=(10.47.0.9); eq "MUNIN_ALLOW: its server, no other" 'allow ^127\.0\.0\.1$|allow ^10\.47\.0\.9$' "$(lines "$W/m")"
MUNIN_ALLOW=(munin.example.org 10.47.0.9); munin_allow_valid munin-node >/dev/null 2>&1; eq "a name is not used" 10.47.0.9 "${MUNIN_ALLOW[*]}"; MUNIN_ALLOW=()
printf '[*] # all\nuser root # needed\n[cpu]\nuser root\n[*]\nuser 0\n' >"$W/m"; eq "[*] user root with comments, or as a number" "user root" "$(munin_plugin_conf_stream "$W/m" | grep '^user')"
rm -rf /etc/munin; cp -a /root/qa-munin /etc/munin
echo "munin: $pass passed, $fail failed"; (( fail == 0 ))
