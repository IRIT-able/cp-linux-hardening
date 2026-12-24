#!/usr/bin/env bash
# collectd: collectd_conf_stream (lib/common.sh) sets Forward false, with COLLECTD_SERVERS comments out a Server
# outside that it does not name (line and block forms; without it they are listed), keeps private and multicast ones,
# reads option names in any case, raises SecurityLevel None in a Listen block (to COLLECTD_SECURITY_LEVEL, or Sign
# when the block has an AuthFile), closes SocketPerms to others and comments out an Exec of a listed program. As root
# with collectd installed, 50-services.sh edits real drop-ins, collectd -t accepts them, the AuthFile loses read
# access for others, and Debian's stock files stay byte for byte.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null
T=$(mktemp)
cat >"$T" <<'CONF'
LoadPlugin network
<Plugin network>
	<Listen "0.0.0.0" "25826">
		SecurityLevel None
		AuthFile "/etc/collectd/site.passwd"
	</Listen>
	Server "stats.qa.example" "25826"
	<Server "mirror.qa.example" "25826">
		SecurityLevel Sign
	</Server>
	Server "10.20.0.5" "25826"
	Forward true
</Plugin>
<Plugin unixsock>
	SocketFile "/run/collectd-unixsock"
	SocketPerms "0666"
</Plugin>
<Plugin exec>
	Exec "nobody" "/usr/local/lib/qa/probe"
	Exec "nobody" "/usr/lib/collectd/ok-probe"
</Plugin>
CONF
out=$(collectd_conf_stream "$T" "/usr/local/lib/qa/probe" "" "")
eq "COLLECTD_SERVERS empty: outside servers stay" 0 "$(grep -c 'server outside' <<<"$out")"
eq "... and are listed" 2 "$(collectd_outside_servers "" "$T" | grep -cE 'stats.qa.example|mirror.qa.example')"
out=$(collectd_conf_stream "$T" "/usr/local/lib/qa/probe" "10.20.0.5" "")
act() { grep -v '^[[:space:]]*#' <<<"$1"; }
eq "Forward false" 1 "$(act "$out" | grep -cE '^[[:space:]]*Forward false$')"
eq "outside Server line commented" 0 "$(act "$out" | grep -c 'stats.qa.example')"
eq "outside Server block commented (3 lines)" 3 "$(grep -cE '^# disabled by cp scripts.*(mirror.qa.example|SecurityLevel Sign|</Server>)' <<<"$out")"
eq "private Server kept" 1 "$(act "$out" | grep -c '10.20.0.5')"
eq "Listen None raised to Sign (AuthFile set)" 1 "$(act "$out" | grep -cE '^[[:space:]]*SecurityLevel Sign$')"
eq "COLLECTD_SECURITY_LEVEL wins" 1 "$(collectd_conf_stream "$T" "" "" Encrypt | grep -cE '^[[:space:]]*SecurityLevel Encrypt$')"
eq "SocketPerms closed" 1 "$(act "$out" | grep -cE 'SocketPerms "0660"')"
eq "listed Exec commented" 0 "$(act "$out" | grep -c 'qa/probe')"
eq "other Exec kept" 1 "$(act "$out" | grep -c 'ok-probe')"
eq "COLLECTD_SERVERS keeps a named outside server" 1 "$(collectd_conf_stream "$T" "" "stats.qa.example" "" | act "$(cat)" | grep -c 'stats.qa.example')"
eq "exec programs listed" "/usr/local/lib/qa/probe /usr/lib/collectd/ok-probe " "$(collectd_exec_programs "$T" | tr '\n' ' ')"
cat >"$T" <<'CONF'
<plugin "Network">
	forward on
	server "239.192.74.66" "25826"
	Server "ff18::efc0:4a42" "25826"
	SERVER "2001:db8:bad::1" "25826"
	<Listen "0.0.0.0" "25826">
		SecurityLevel None
	</Listen>
</Plugin>
<Plugin "unixsock">
	socketperms 0777
</Plugin>
CONF
out=$(collectd_conf_stream "$T" "" "10.20.0.5" "Sign")
eq "forward on, any case" 1 "$(grep -cE '^[[:space:]]*forward false$' <<<"$out")"
eq "multicast servers stay" 2 "$(act "$out" | grep -cE '239.192.74.66|ff18::')"
eq "a public IPv6 server is outside" 0 "$(act "$out" | grep -c '2001:db8:bad')"
eq "socketperms, any case, no quotes" 1 "$(grep -cE '^[[:space:]]*socketperms "0660"$' <<<"$out")"
eq "no level without an AuthFile (collectd would close the port)" 1 "$(grep -cE '^[[:space:]]*SecurityLevel None$' <<<"$out")"
eq "... the block is listed" 1 "$(collectd_open_listens "$T" | grep -c 'Listen "0.0.0.0"')"
cat >"$T" <<'CONF'
<Plugin network>
	Server "239.192.74.66" "25826"
	<Listen "0.0.0.0" "25826">
		SecurityLevel None
	</Listen>
</Plugin>
CONF
eq "collectd's own multicast example and an open Listen block stay as they are" "" "$(diff <(collectd_conf_stream "$T" "" "" "Sign") "$T")"
rm -f "$T"
if (( EUID == 0 )) && [[ -f /etc/collectd/collectd.conf ]] && command -v collectd >/dev/null; then
  D=/etc/collectd/collectd.conf.d
  cp -a /etc/collectd/collectd.conf /root/qa-collectd.conf
  eq "Debian's stock collectd.conf unchanged" 0 "$(cmp -s <(collectd_conf_stream /etc/collectd/collectd.conf "" "" "") /etc/collectd/collectd.conf; echo $?)"
  printf 'qa: Secret123\n' >/etc/collectd/qa.passwd; chmod 644 /etc/collectd/qa.passwd
  printf 'LoadPlugin network\nLoadPlugin unixsock\n<Plugin network>\n\t<Listen "127.0.0.1" "25826">\n\t\tSecurityLevel None\n\t\tAuthFile "/etc/collectd/qa.passwd"\n\t</Listen>\n\tForward true\n</Plugin>\n<Plugin unixsock>\n\tSocketFile "/run/qa-collectd-sock"\n\tSocketPerms "0666"\n</Plugin>\n' >$D/10-qa.conf
  printf '<Plugin network>\n\tServer "collect.qa.example" "25826"\n</Plugin>\n' >$D/60-qa-mirror.conf
  mkdir -p /usr/local/lib/qa; printf '#!/bin/sh\nsleep 1\n' >/usr/local/lib/qa/probe; chmod 755 /usr/local/lib/qa/probe
  mkdir -p /opt/CyberPatriot; cp /usr/local/lib/qa/probe /opt/CyberPatriot/qa-probe
  printf 'LoadPlugin exec\n<Plugin exec>\n\tExec "nobody" "/usr/local/lib/qa/probe"\n\tExec "nobody" "/opt/CyberPatriot/qa-probe"\n</Plugin>\n' >$D/50-qa-probe.conf
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; printf 'FORENSICS_DONE="yes"\nCOLLECTD_SECURITY_LEVEL="Encrypt"\nCOLLECTD_SERVERS=(10.20.0.5)\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | timeout 900 bash ./50-services.sh --apply >"$W/out50" 2>&1)
  eq "collectd -t accepts the result" 0 "$(collectd -t -C /etc/collectd/collectd.conf >/dev/null 2>&1; echo $?)"
  eq "real drop-in: Encrypt, Forward false, 0660" 3 "$(grep -cE '^[[:space:]]*(SecurityLevel Encrypt|Forward false|SocketPerms "0660")$' $D/10-qa.conf)"
  eq "real drop-in: outside Server off" 0 "$(grep -v '^[[:space:]]*#' $D/60-qa-mirror.conf | grep -c Server)"
  eq "real drop-in: Exec of a program from no package off" 0 "$(grep -v '^[[:space:]]*#' $D/50-qa-probe.conf | grep -c 'qa/probe')"
  eq "real drop-in: a program of the scoring engine stays" 1 "$(grep -cE '^[[:space:]]*Exec "nobody" "/opt/CyberPatriot/qa-probe"' $D/50-qa-probe.conf)"
  eq "AuthFile not readable by others" 0 "$(( 8#$(stat -c %a /etc/collectd/qa.passwd) & 8#007 ))"
  eq "stock collectd.conf untouched" 0 "$(cmp -s /etc/collectd/collectd.conf /root/qa-collectd.conf; echo $?)"
  # The real collectd: the socket of a file with other spellings, and a listener without an AuthFile that must stay open.
  printf 'LoadPlugin network\nLoadPlugin unixsock\n<Plugin network>\n\t<Listen "127.0.0.1" "25826">\n\t\tSecurityLevel None\n\t</Listen>\n\tForward yes\n</Plugin>\n<Plugin "unixsock">\n\tSocketFile "/run/qa-collectd-sock"\n\tsocketperms "0777"\n</Plugin>\n' >$D/10-qa.conf
  (cd "$W" && yes | timeout 900 bash ./50-services.sh --apply >"$W/out50b" 2>&1)
  (timeout 7 collectd -f >/dev/null 2>&1 &); m=""; for _ in 1 2 3 4 5; do m=$(stat -c %a /run/qa-collectd-sock 2>/dev/null) && break; sleep 1; done; sleep 1
  eq "the real socket is closed to others" 660 "$m"
  eq "the real listener is still there" 1 "$(ss -Hlun 2>/dev/null | grep -c '127.0.0.1:25826')"
  rm -f $D/10-qa.conf $D/60-qa-mirror.conf $D/50-qa-probe.conf /etc/collectd/qa.passwd; rm -rf /usr/local/lib/qa /opt/CyberPatriot
fi
echo "collectd: $pass passed, $fail failed"; (( fail == 0 ))
