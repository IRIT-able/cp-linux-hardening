#!/usr/bin/env bash
# 50-services.sh: chrony hardening (chrony_stream) with chronyd -p checking the result, the key file's mode, and the
# config file's mode. Runs as root in a container with chrony installed.
if (( EUID != 0 )); then echo "chrony: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
command -v chronyd >/dev/null || { echo "chrony: chrony not installed - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
has() { grep -cE "^$2\$" "$1"; }
mkdir -p /etc/chrony/conf.d /etc/chrony/sources.d
C=/etc/chrony/conf.d/qa-site.conf; X=/etc/chrony/sources.d/qa-extra.sources
printf '%s\n' 'server 192.0.2.40 iburst prefer' 'allow all' 'cmdallow 198.51.100.0/24' 'bindcmdaddress 0.0.0.0' \
  'user root' 'local stratum 2' 'logdir /var/log/chrony' >$C; chmod 666 $C
printf 'server time.qa-unknown.example iburst\npool 3.debian.pool.ntp.org iburst\n' >$X
had_keys=0; [[ -f /etc/chrony/chrony.keys ]] && { had_keys=1; cp -a /etc/chrony/chrony.keys /etc/chrony/chrony.keys.qa; }
printf '1 SHA256 HEX:00112233\n' >/etc/chrony/chrony.keys; chmod 644 /etc/chrony/chrony.keys
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(chrony)\nCHRONY_ALLOW=("192.0.2.0/25")\nCHRONY_SERVERS=("192.0.2.40" "192.0.2.41")\n' >>"$W/config.conf"
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
(cd "$W" && yes | bash ./50-services.sh --apply >"$W/out" 2>&1)
su=_chrony; id _chrony >/dev/null 2>&1 || su=chrony
eq "user is the service account" 1 "$(has $C "user $su")"
eq "allow all replaced by the README network" 1 "$(has $C 'allow 192.0.2.0/25')"
eq "no allow all left" 0 "$(has $C 'allow all')"
eq "outside cmdallow gone" 0 "$(has $C 'cmdallow 198.51.100.0/24')"
eq "bindcmdaddress 0.0.0.0 gone" 0 "$(has $C 'bindcmdaddress 0.0.0.0')"
eq "local line gone" 0 "$(has $C 'local stratum 2')"
eq "named server kept" 1 "$(has $C 'server 192.0.2.40 iburst prefer')"
eq "the README's server that no file had is added" 1 "$(cat /etc/chrony/chrony.conf | grep -c '^server 192.0.2.41 iburst$')"
eq "unnamed server gone" 0 "$(has $X 'server time.qa-unknown.example iburst')"
eq "pool.ntp.org kept" 1 "$(has $X 'pool 3.debian.pool.ntp.org iburst')"
eq "logdir kept" 1 "$(has $C 'logdir /var/log/chrony')"
eq "chronyd -p accepts the result" 0 "$(chronyd -p >/dev/null 2>&1; echo $?)"
eq "config not writable by others" 644 "$(stat -c %a $C)"
eq "keys file not readable by others" 640 "$(stat -c %a /etc/chrony/chrony.keys)"
# A second run changes nothing.
CP_TS=qa2; (cd "$W" && yes | bash ./50-services.sh --apply >"$W/out2" 2>&1)
eq "second run finds nothing to change" 1 "$(grep -c 'chrony: own account' "$W/out2")"
eq "and does not add it twice" 1 "$(grep -c '^server 192.0.2.41' /etc/chrony/chrony.conf)"; sed -i '/192.0.2.41/d' /etc/chrony/chrony.conf
# Capitals, the short forms of "every address", and lines that switch the records or the check of the servers off.
. "$REPO/lib/common.sh" >/dev/null 2>&1; set +u; CHRONY_SERVERS=(192.0.2.40)
printf '%s\n' 'Allow 0/0' 'ALLOW all' 'allow ::/0' 'allow 192.0.2.128/25' 'User root' 'CmdAllow all' 'Local stratum 3' 'Server time.qa-unknown.example' 'noclientlog' 'authselectmode ignore' >"$W/c"
eq "the program reads such a file" 0 "$(chronyd -p -f "$W/c" >/dev/null 2>&1; echo $?)"
CHRONY_ALLOW=(192.0.2.0/25); chrony_stream "$W/c" $su >"$W/c1"
eq "capitals and short forms: the README's network, once" "allow 192.0.2.0/25|allow 192.0.2.128/25|user $su" "$(grep -v '^#' "$W/c1" | paste -sd'|')"
eq "... and a second pass changes nothing" "" "$(diff "$W/c1" <(chrony_stream "$W/c1" $su))"
printf 'allow all\n' >"$W/c"; for a in all 0.0.0.0/0 0/0 ::/0; do CHRONY_ALLOW=($a); eq "a README that lets everyone ask ($a): no new copies" "allow all" "$(chrony_stream "$W/c" $su)"; done
rm -f $C $X; if (( had_keys )); then mv /etc/chrony/chrony.keys.qa /etc/chrony/chrony.keys; else rm -f /etc/chrony/chrony.keys; fi
echo "chrony: $pass passed, $fail failed"; (( fail == 0 ))
