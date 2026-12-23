#!/usr/bin/env bash
# Offline: ssh_client_stream (LocalCommand, PermitLocalCommand, ProxyCommand from no package) and apt_pref_stream
# (negative Pin-Priority stanzas, APT_PIN_KEEP) of lib/common.sh.  Run: bash tests/sh/test-client-streams.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^ssh_client_stream\(\) \{/ {on=1} on {print} on && /^}$/ {exit}' "$REPO/lib/common.sh")"
eval "$(awk '/^apt_pref_stream\(\) \{/ {on=1} on {print} on && /^}$/ {exit}' "$REPO/lib/common.sh")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/opt"; printf '#!/bin/sh\n' >"$T/opt/hop"; chmod +x "$T/opt/hop"
is_pkg_file() { [[ $1 == /usr/bin/* ]]; }
cat >"$T/sc" <<C
Host *
    PermitLocalCommand yes
    LocalCommand /var/tmp/.beacon %h
Host jump
    ProxyCommand /usr/bin/nc %h %p
Host lab
    ProxyCommand $T/opt/hop %h %p
# LocalCommand in a comment stays
C
out=$(ssh_client_stream "$T/sc")
eq "PermitLocalCommand no" 1 "$(grep -c '^    PermitLocalCommand no$' <<<"$out")"
eq "LocalCommand commented" 1 "$(grep -c '^# disabled by cp scripts (runs a program on every connection):     LocalCommand' <<<"$out")"
eq "packaged ProxyCommand kept" 1 "$(grep -c '^    ProxyCommand /usr/bin/nc' <<<"$out")"
eq "ProxyCommand from no package commented" 1 "$(grep -c "^# disabled by cp scripts (program from no package):     ProxyCommand $T/opt/hop" <<<"$out")"
eq "comment kept" 1 "$(grep -c '^# LocalCommand in a comment stays$' <<<"$out")"
eq "line count kept" "$(wc -l <"$T/sc")" "$(wc -l <<<"$out")"
printf '#!/bin/sh\n' >"$T/opt/.radio-check"; chmod +x "$T/opt/.radio-check"
cat >"$T/mx" <<C
Host build
    User ci
Match exec "$T/opt/.radio-check %h"
    ForwardAgent yes
    StrictHostKeyChecking no
Match exec "/usr/bin/test -f /etc/qa-vpn" host *.lan
    User lanuser
Host final
    Port 2222
C
out=$(ssh_client_stream "$T/mx")
eq "Match exec of a program from no package commented" 1 "$(grep -c "^# disabled by cp scripts (Match exec runs $T/opt/.radio-check (from no package)): Match exec" <<<"$out")"
eq "its block commented too" 2 "$(grep -cE '^# disabled by cp scripts \(Match exec runs .*\):     (ForwardAgent|StrictHostKeyChecking)' <<<"$out")"
eq "Match exec of a packaged program kept" 1 "$(grep -c '^Match exec "/usr/bin/test -f /etc/qa-vpn" host \*.lan$' <<<"$out")"
eq "its block kept" 1 "$(grep -c '^    User lanuser$' <<<"$out")"
eq "the next Host block after a commented one is kept" 1 "$(grep -c '^    Port 2222$' <<<"$out")"
eq "blocks before it kept" 1 "$(grep -c '^    User ci$' <<<"$out")"
cat >"$T/pref" <<'P'
Package: openssl libssl3 sudo
Pin: release *
Pin-Priority: -1

Package: firefox*
Pin: release o=Ubuntu
Pin-Priority: 1001

Package: snapd
Pin: release a=*
Pin-Priority: -10
P
out=$(apt_pref_stream "$T/pref" "")
eq "negative pin on security packages commented" 3 "$(grep -c '^# disabled by cp scripts (blocks updates): ' <<<"$(sed -n 1,3p <<<"$out")")"
eq "positive pin kept" "Pin-Priority: 1001" "$(sed -n 7p <<<"$out")"
eq "second negative pin commented too" 1 "$(grep -c '^# disabled by cp scripts (blocks updates): Pin-Priority: -10$' <<<"$out")"
out=$(apt_pref_stream "$T/pref" "snapd")
eq "README's own pin kept (APT_PIN_KEEP)" "Pin-Priority: -10" "$(tail -1 <<<"$out")"
eq "other negative pin still commented" 1 "$(grep -c '^# disabled by cp scripts (blocks updates): Pin-Priority: -1$' <<<"$out")"
echo "client-streams: $pass passed, $fail failed"; (( fail == 0 ))
