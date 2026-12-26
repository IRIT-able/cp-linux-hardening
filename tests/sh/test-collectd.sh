#!/usr/bin/env bash
# collectd_network of lib/apps/logging-metrics.sh sets Forward false, with COLLECTD_SERVERS comments out a Server outside that
# it does not name (line and block forms; without it they are listed), keeps private and multicast ones, reads option names in
# any case, raises SecurityLevel None in a Listen block with an AuthFile (to COLLECTD_SECURITY_LEVEL, or Sign).
# tests/sh/test-app-logging-metrics.sh runs the whole hardener with the real collectd.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null; . "$REPO/lib/apps.sh"; . "$REPO/lib/apps/logging-metrics.sh"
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
out=$(collectd_network "$T" "" "")
eq "COLLECTD_SERVERS empty: outside servers stay" 0 "$(grep -c 'server outside' <<<"$out")"
eq "... and are listed" 2 "$(collectd_outside "" "$T" | grep -cE 'stats.qa.example|mirror.qa.example')"
out=$(collectd_network "$T" "10.20.0.5" "")
act() { grep -v '^[[:space:]]*#' <<<"$1"; }
eq "COLLECTD_FORWARD=yes keeps a relay" 1 "$(collectd_network "$T" "" "" yes | grep -cE '^[[:space:]]*Forward true$')"
eq "Forward false" 1 "$(act "$out" | grep -cE '^[[:space:]]*Forward false$')"
eq "outside Server line commented" 0 "$(act "$out" | grep -c 'stats.qa.example')"
eq "outside Server block commented (3 lines)" 3 "$(grep -cE '^# disabled by cp scripts.*(mirror.qa.example|SecurityLevel Sign|</Server>)' <<<"$out")"
eq "private Server kept" 1 "$(act "$out" | grep -c '10.20.0.5')"
eq "Listen None raised to Sign (AuthFile set)" 1 "$(act "$out" | grep -cE '^[[:space:]]*SecurityLevel Sign$')"
eq "COLLECTD_SECURITY_LEVEL wins" 1 "$(collectd_network "$T" "" Encrypt | grep -cE '^[[:space:]]*SecurityLevel Encrypt$')"
eq "COLLECTD_SERVERS keeps a named outside server" 1 "$(collectd_network "$T" "stats.qa.example" "" | act "$(cat)" | grep -c 'stats.qa.example')"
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
out=$(collectd_network "$T" "10.20.0.5" "Sign")
eq "forward on, any case" 1 "$(grep -cE '^[[:space:]]*forward false$' <<<"$out")"
eq "multicast servers stay" 2 "$(act "$out" | grep -cE '239.192.74.66|ff18::')"
eq "a public IPv6 server is outside" 0 "$(act "$out" | grep -c '2001:db8:bad')"
eq "no level without an AuthFile (collectd would close the port)" 1 "$(grep -cE '^[[:space:]]*SecurityLevel None$' <<<"$out")"
cat >"$T" <<'CONF'
<Plugin network>
	Server "239.192.74.66" "25826"
	<Listen "0.0.0.0" "25826">
		SecurityLevel None
	</Listen>
</Plugin>
CONF
eq "collectd's own multicast example and an open Listen block stay as they are" "" "$(diff <(collectd_network "$T" "" "Sign") "$T")"
rm -f "$T"
echo "collectd: $pass passed, $fail failed"; (( fail == 0 ))
