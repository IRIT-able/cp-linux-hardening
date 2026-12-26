#!/usr/bin/env bash
# opendkim_stream (lib/common.sh) on opendkim.conf(5); with opendkim installed, opendkim -n must accept the result.
# Run: bash tests/sh/test-opendkim.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
. "$REPO/lib/common.sh" >/dev/null 2>&1; set +u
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
eq "asked to, UMask stays" "002 opendkim" "$(out=$(opendkim_stream "$T/od.conf" opendkim "" 1); echo "$(v UMask) $(v UserID)")"
if (( EUID == 0 )) && [[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 ]]; then
  id opendkim >/dev/null 2>&1 || useradd -r -U opendkim; id postfix >/dev/null 2>&1 || useradd -r -U postfix; gpasswd -d postfix opendkim >/dev/null 2>&1
  mkdir -p "$T/etc/postfix"; echo 'smtpd_milters = unix:/run/opendkim/opendkim.sock' >"$T/etc/postfix/main.cf"
  eq "Postfix comes in by everybody's rights" 0 "$(milter_by_others opendkim "$T/etc"; echo $?)"
  usermod -aG opendkim postfix; eq "... not as a member of the group" 1 "$(milter_by_others opendkim "$T/etc"; echo $?)"; gpasswd -d postfix opendkim >/dev/null 2>&1
  echo 'smtpd_milters = inet:localhost:12345' >"$T/etc/postfix/main.cf"; eq "... nor over a port" 1 "$(milter_by_others opendkim "$T/etc"; echo $?)"
  if command -v opendkim >/dev/null; then
    W=$(mktemp -d); cp -r "$REPO/." "$W/"; { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(opendkim postfix)\n'; } >"$W/config.conf"; mkdir -p "$W/stub" "$W/state" /etc/postfix; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod 755 "$W/stub/systemctl"
    cp -a /etc/opendkim.conf "$T/stock"; touch /etc/postfix/main.cf; cp -a /etc/postfix/main.cf "$T/main"; echo 'smtpd_milters = unix:/run/opendkim/opendkim.sock' >>/etc/postfix/main.cf
    printf 'UMask 000\nUserID root\nSocket local:/run/opendkim/opendkim.sock\n' >/etc/opendkim.conf
    sec() { (cd "$W" && yes | PATH=$W/stub:$PATH CP_STATE_DIR=$W/state CP_TS=$1 bash ./50-services.sh --apply >"$W/out" 2>&1); awk '{ printf "%s ", $2 }' /etc/opendkim.conf; }
    eq "Postfix still reaches the socket, and it is said" "000 opendkim local:/run/opendkim/opendkim.sock 1" "$(sec qa)$(grep -c 'usermod -aG opendkim postfix' "$W/out")"
    usermod -aG opendkim postfix; eq "in the group: UMask 007" "007 opendkim local:/run/opendkim/opendkim.sock " "$(sec qa2)"; gpasswd -d postfix opendkim >/dev/null 2>&1
    cp -a "$T/stock" /etc/opendkim.conf; cp -a "$T/main" /etc/postfix/main.cf
  fi
fi
if command -v opendkim >/dev/null && id opendkim >/dev/null 2>&1; then
  out=$(opendkim_stream "$T/od.conf" opendkim "10.8.0.0/16"); printf '%s\n' "$out" >"$T/new.conf"
  opendkim -n -x "$T/new.conf" >"$T/n.out" 2>&1; eq "real opendkim -n accepts the result" 0 "$?"
  eq "stock /etc/opendkim.conf is left as it is" "" "$(diff <(opendkim_stream /etc/opendkim.conf opendkim "") /etc/opendkim.conf)"
else echo "SKIP real opendkim (not installed)"; fi
echo "opendkim: $pass passed, $fail failed"; (( fail == 0 ))
