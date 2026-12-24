#!/usr/bin/env bash
# torrc_stream (lib/common.sh), used by 50-services.sh and freebsd/110-apps-desktop.sh: Tor's unsafe settings back to
# its defaults, no HTTP tunnel port, no control port without a password, no foreign bridge, SocksPolicy from
# TOR_SOCKS_ALLOW. Offline; with tor installed, tor --verify-config must accept the result.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^torrc_stream() {/,/^}/p' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
printf '%s\n' '# qa torrc' 'SocksPort 0.0.0.0:9050' 'SocksPolicy accept *' 'SafeSocks 0' 'SafeLogging 0' 'ConnectionPadding 0' \
  'DisableDebuggerAttachment 0' 'HTTPTunnelPort 0.0.0.0:8119' 'ControlPort 9051' 'UseBridges 1' 'Bridge 192.0.2.77:443' \
  'Log notice file /var/log/tor/notices.log' >"$T/torrc"
TOR_SOCKS_ALLOW=(10.44.0.0/16)
act() { torrc_stream "$1" | grep -Ev '^[[:space:]]*(#|$)'; }
eq "SocksPort kept" 1 "$(act "$T/torrc" | grep -cx 'SocksPort 0.0.0.0:9050')"
eq "SocksPolicy accept * off, README network accepted, rest rejected" "SocksPolicy accept 10.44.0.0/16|SocksPolicy reject *" "$(act "$T/torrc" | grep '^SocksPolicy' | paste -sd'|')"
eq "SafeSocks 1" 1 "$(act "$T/torrc" | grep -cx 'SafeSocks 1')"
eq "SafeLogging 0, ConnectionPadding 0, DisableDebuggerAttachment 0 off" 0 "$(act "$T/torrc" | grep -cE '^(SafeLogging|ConnectionPadding|DisableDebuggerAttachment) 0')"
eq "HTTP tunnel port off" 0 "$(act "$T/torrc" | grep -c HTTPTunnelPort)"
eq "control port with no password off" 0 "$(act "$T/torrc" | grep -c ControlPort)"
eq "bridge lines off" 0 "$(act "$T/torrc" | grep -cE '^(Bridge|UseBridges)')"
eq "log line kept" 1 "$(act "$T/torrc" | grep -c '^Log notice')"
torrc_stream "$T/torrc" >"$T/h"; eq "an already hardened file is unchanged" 1 "$(cmp -s <(torrc_stream "$T/h") "$T/h" && echo 1)"
printf '%s\n' 'SocksPort 9050' 'ControlPort 9051' 'CookieAuthentication 1' 'UseBridges 1' 'Bridge 192.0.2.8:443' >"$T/t2"
eq "local control port with cookie auth kept" 1 "$(act "$T/t2" | grep -cx 'ControlPort 9051')"
eq "TOR_BRIDGES=yes keeps bridges" 2 "$(TOR_BRIDGES=yes torrc_stream "$T/t2" | grep -cE '^(Bridge|UseBridges)')"
eq "a local SocksPort gets no policy" 0 "$(act "$T/t2" | grep -c SocksPolicy)"
if command -v tor >/dev/null; then
  torrc_stream "$T/torrc" >"$T/v"; eq "tor --verify-config accepts the result" 0 "$(tor --verify-config -f "$T/v" >/dev/null 2>&1; echo $?)"
fi
echo "tor: $pass passed, $fail failed"; (( fail == 0 ))
