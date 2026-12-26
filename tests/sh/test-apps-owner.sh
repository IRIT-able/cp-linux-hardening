#!/usr/bin/env bash
# One owner for each program: 50-services.sh and 110-apps-desktop.sh (lib/apps) run one after the other, twice, on the real
# settings files of dnsdist, collectd, apcupsd and tinc. The options of the README have their effect once, the second round
# changes nothing, and neither module takes back what the other one did.
if (( EUID != 0 )) || [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "apps-owner: only as root in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd); pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL %s: want %q got %q\n' "$1" "$2" "$3"; fi; }
{ apt-get update -qq; for p in dnsdist collectd-core apcupsd tinc iproute2 procps; do DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $p; done; } >/dev/null 2>&1 </dev/null
for c in dnsdist collectd apcupsd tincd; do PATH=$PATH:/usr/sbin:/sbin command -v $c >/dev/null || { echo "SKIP $c could not be installed"; exit 0; }; done
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
FORENSICS_DONE="yes"
REQUIRED_SERVICES=(dnsdist collectd apcupsd tinc)
DNSDIST_ALLOW_FROM="0.0.0.0/0 ::/0"
DNSDIST_WEB_FROM="192.0.2.0/24"
DNSDIST_KEEP_SPOOF="yes"
COLLECTD_SERVERS=(stats.example.test)
COLLECTD_SECURITY_LEVEL="Encrypt"
LOGGING_PROGRAMS_KEEP=(/usr/local/bin/room-probe)
APCUPSD_NISIP="0.0.0.0"
APCUPSD_BATTERYLEVEL="20"
TINC_NODES=(hub office)
C
export CP_STATE_DIR="$W/state" CP_TS=qa CP_ASSUME_YES=1 APP_SETTLE=0 APP_WAIT=3; mkdir -p "$CP_STATE_DIR" "$W/stub"
printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH:/usr/sbin:/sbin"
D=/etc/dnsdist/dnsdist.conf C=/etc/collectd/collectd.conf A=/etc/apcupsd/apcupsd.conf T=/etc/tinc/shop; mkdir -p $T/hosts /etc/collectd
cat >$D <<'X'
setLocal("127.0.0.1:5400")
newServer("192.0.2.9")
setACL({"0.0.0.0/0", "::/0"})
webserver("0.0.0.0:8083")
setWebserverConfig({password="Quarz-Fichte-2291", apiKey="kJ72hsLq09sPzzA81", acl="0.0.0.0/0"})
addAction("intranet.example.", SpoofAction("203.0.113.9"))
addAction(AllRule(), TeeAction("198.51.100.66:53"))
X
cat >$C <<'X'
FQDNLookup false
LoadPlugin network
LoadPlugin exec
<Plugin network>
  <Listen "127.0.0.1" "25826">
    SecurityLevel None
    AuthFile "/etc/collectd/senders"
  </Listen>
  Server "stats.example.test" "25826"
  Server "198.51.100.7" "25826"
  Forward true
</Plugin>
<Plugin exec>
  Exec "nobody" "/usr/local/bin/room-probe"
  Exec "nobody" "/usr/local/bin/other-probe"
</Plugin>
X
printf 'qa: Truhe-Wolke-88\n' >/etc/collectd/senders
for p in room-probe other-probe; do printf '#!/bin/sh\nsleep 1\n' >/usr/local/bin/$p; chmod 755 /usr/local/bin/$p; done
sed -i -E 's/^NISIP .*/NISIP 127.0.0.1/; s/^BATTERYLEVEL .*/BATTERYLEVEL 1/; s/^MINUTES .*/MINUTES 0/' $A
printf 'Name = hub\nKeyExpire = 90000\nStrictSubnets = no\n' >$T/tinc.conf; printf 'Subnet = 10.9.0.0/24\nCipher = none\nDigest = md5\nMACLength = 0\n' >$T/hosts/hub
printf 'Subnet = 10.9.1.0/24\n' >$T/hosts/office; printf 'Subnet = 10.9.2.0/24\n' >$T/hosts/visitor
state() { md5sum $D $C $A $T/tinc.conf $T/hosts/* /etc/collectd/senders; stat -c '%n %a %U:%G' $D $C $A $T/tinc.conf $T/hosts/*; }
round() { local m; for m in 50-services 110-apps-desktop; do (cd "$W" && timeout 900 bash ./$m.sh "$1" >"$W/$m.$2" 2>&1 </dev/null); done; }
round --apply 1; a=$(state); sleep 1.1; round --apply 2; eq "a second round changes no file" "" "$(diff <(echo "$a") <(state))"
round --audit 3; eq "... and wants nothing more" "" "$(grep -hiE 'WOULD CHANGE.*(dnsdist|collectd|apcupsd|tinc)|\[ERROR\]' "$W"/{50-services,110-apps-desktop}.3 | grep -v 'start required service' | head -4)"
eq "the first round had no error with them" "" "$(grep -hF '[ERROR]' "$W"/{50-services,110-apps-desktop}.1 | grep -iE 'dnsdist|collectd|apcupsd|tinc' | head -3)"
eq "dnsdist: everyone may ask, the README's web network, its own answer stays, no copies" "1 1 1 0" "$(grep -c '^setACL({"0.0.0.0/0", "::/0"})' $D) $(grep -c '^setWebserverConfig.*192.0.2.0/24' $D) $(grep -c '^addAction("intranet' $D) $(grep -c '^addAction(AllRule(), TeeAction' $D)"
act() { grep -v '^[[:space:]]*#' $C | grep -cE -- "$1"; }
eq "collectd: the README's server, level and program stay, others go" "1 0 1 1 0 1" "$(act 'Server "stats') $(act 'Server "198') $(act 'SecurityLevel Encrypt') $(act room-probe) $(act other-probe) $(act 'Forward false')"
eq "apcupsd: the README's address and level" "NISIP 0.0.0.0|BATTERYLEVEL 20|MINUTES 5" "$(for k in NISIP BATTERYLEVEL MINUTES; do grep "^$k " $A; done | paste -sd'|')"
eq "tinc: encrypted, checked, only the README's nodes" "aes-256-cbc sha256 4 3600 yes hub office" "$(for k in Cipher Digest MACLength; do sed -n "s/^$k = //p" $T/hosts/hub; done | paste -sd' ') $(sed -n 's/^KeyExpire = //p; s/^StrictSubnets = //p' $T/tinc.conf | paste -sd' ') $(ls $T/hosts | paste -sd' ')"
eq "only module 110 speaks of the settings of dnsdist, collectd and apcupsd" "" "$(grep -iE '\[(REPORT|CHANGED|OK)\].*(dnsdist|collectd|apcupsd)' "$W/50-services.1" | grep -v 'required service' | head -3)"
echo "apps-owner: $pass passed, $fail failed"; (( fail == 0 ))
