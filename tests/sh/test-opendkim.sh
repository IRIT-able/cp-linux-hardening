#!/usr/bin/env bash
# opendkim_stream (lib/common.sh) on opendkim.conf(5); with opendkim installed, opendkim -n must accept the result.
# Run: bash tests/sh/test-opendkim.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(sed -n '/^opendkim_stream() {/,/^}$/p' "$REPO/lib/common.sh")"
cat >"$T/od.conf" <<'C'
# Log to syslog
Syslog			yes
UserID root
UMask 002
Socket inet:12345
InternalHosts 0.0.0.0/0
SignatureAlgorithm rsa-sha1
MinimumKeyBits 512
RequireSafeKeys false
SoftwareHeader yes
Canonicalization	relaxed/simple
C
out=$(opendkim_stream "$T/od.conf" opendkim "")
v() { awk -v k="$1" 'tolower($1)==tolower(k) { print $2 }' <<<"$out"; }
eq "UserID root -> opendkim" opendkim "$(v UserID)"
eq "UMask 002 -> 007" 007 "$(v UMask)"
eq "rsa-sha1 -> rsa-sha256" rsa-sha256 "$(v SignatureAlgorithm)"
eq "MinimumKeyBits 512 -> 1024" 1024 "$(v MinimumKeyBits)"
eq "RequireSafeKeys false -> true" true "$(v RequireSafeKeys)"
eq "SoftwareHeader yes -> no" no "$(v SoftwareHeader)"
eq "InternalHosts every address left without the README's network" 0.0.0.0/0 "$(v InternalHosts)"
eq "Socket and comments kept" "inet:12345|# Log to syslog" "$(v Socket)|$(head -1 <<<"$out")"
out=$(opendkim_stream "$T/od.conf" opendkim "10.8.0.0/16")
eq "InternalHosts set to the README's network" 10.8.0.0/16 "$(v InternalHosts)"
printf 'UMask 027\nUMask 0007\nUMask 077\nMinimumKeyBits 2048\nUserID opendkim:opendkim\n' >"$T/ok.conf"
eq "safe values left as they are" "" "$(diff <(opendkim_stream "$T/ok.conf" opendkim "") "$T/ok.conf")"
if command -v opendkim >/dev/null && id opendkim >/dev/null 2>&1; then
  out=$(opendkim_stream "$T/od.conf" opendkim "10.8.0.0/16"); printf '%s\n' "$out" >"$T/new.conf"
  opendkim -n -x "$T/new.conf" >"$T/n.out" 2>&1; eq "real opendkim -n accepts the result" 0 "$?"
  eq "stock /etc/opendkim.conf is left as it is" "" "$(diff <(opendkim_stream /etc/opendkim.conf opendkim "") /etc/opendkim.conf)"
else echo "SKIP real opendkim (not installed)"; fi
echo "opendkim: $pass passed, $fail failed"; (( fail == 0 ))
