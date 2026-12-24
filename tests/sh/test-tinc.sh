#!/usr/bin/env bash
# tinc: tinc_conf_stream sets KeyExpire at most 3600, and an explicit StrictSubnets no to yes only when it is told
# that every node has its host file here; "Key value" without "=" counts too; tinc_host_stream replaces Cipher/Digest
# none and raises MACLength to 4 without touching the key block. As root with tinc installed, tinc_harden (shared by
# Linux and FreeBSD 50-services.sh) fixes a real network folder: tinc.conf, the node's own host file, a readable
# private key, a tinc-up line that starts a program from no package, and with TINC_NODES a host file of another
# node. tincd must then start with the result without a config error. A network behind a node known only through
# another node is still reached (three real tincd), and with "Name = $HOST" this node's own host file stays.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../lib/common.sh
. "$REPO/lib/common.sh" 2>/dev/null
T=$(mktemp)
printf '%s\n' 'Name = hub' 'Mode = router' 'StrictSubnets=no' 'KeyExpire=31536000' >"$T"
eq "StrictSubnets no stays when a node's host file may be missing" 1 "$(tinc_conf_stream "$T" | grep -cx 'StrictSubnets=no')"
out=$(tinc_conf_stream "$T" yes)
eq "StrictSubnets yes" 1 "$(grep -cx 'StrictSubnets = yes' <<<"$out")"
eq "KeyExpire 3600" 1 "$(grep -cx 'KeyExpire = 3600' <<<"$out")"
eq "Name kept" 1 "$(grep -cx 'Name = hub' <<<"$out")"
printf '%s\n' 'Name = hub' >"$T"; eq "StrictSubnets is not added" "" "$(diff <(tinc_conf_stream "$T" yes) "$T")"
printf '%s\n' 'Name hub' 'StrictSubnets yes' 'KeyExpire 600' >"$T"; eq "good values without = unchanged" "" "$(diff <(tinc_conf_stream "$T" yes) "$T")"
printf '%s\n' 'Cipher none' 'Digest none' 'MACLength 16' >"$T"
eq "none without = is seen, a longer MAC kept" 3 "$(tinc_host_stream "$T" | grep -cxE 'Cipher = aes-256-cbc|Digest = sha256|MACLength 16')"
printf 'Name = $HOST\n' >"$T"; eq 'Name = $HOST' x_y_9 "$(hostname() { echo x.y-9; }; tinc_name "$T")"
printf 'Name = $NODE\n' >"$T"; eq "another variable is unknown" "" "$(tinc_name "$T")"
printf '%s\n' 'Name = hub' 'StrictSubnets = yes' 'KeyExpire = 600' >"$T"; eq "good tinc.conf unchanged" 0 "$(cmp -s <(tinc_conf_stream "$T") "$T"; echo $?)"
printf '%s\n' 'Port = 655' 'Cipher = none' 'Digest = none' 'MACLength = 0' 'Subnet = 10.9.0.0/16' '-----BEGIN RSA PUBLIC KEY-----' 'Cipher = none' '-----END RSA PUBLIC KEY-----' >"$T"
out=$(tinc_host_stream "$T")
eq "Cipher, Digest, MACLength fixed" 3 "$(grep -cxE 'Cipher = aes-256-cbc|Digest = sha256|MACLength = 4' <<<"$out")"
eq "key block untouched" 1 "$(sed -n '/BEGIN/,/END/p' <<<"$out" | grep -cx 'Cipher = none')"
eq "Port and Subnet kept" 2 "$(grep -cxE 'Port = 655|Subnet = 10.9.0.0/16' <<<"$out")"
rm -f "$T"
if (( EUID == 0 )) && command -v tincd >/dev/null; then
  D=/etc/tinc/qanet; mkdir -p $D/hosts
  printf 'Name = hub\nMode = router\nStrictSubnets = no\nKeyExpire = 31536000\n' >$D/tinc.conf
  yes '' | tincd -n qanet -K2048 >/dev/null 2>&1
  { printf 'Port = 655\nCipher = none\nDigest = none\nMACLength = 0\nSubnet = 10.9.0.0/16\n'; cat $D/hosts/hub; } >$D/hosts/hub.new; mv $D/hosts/hub.new $D/hosts/hub
  chmod 644 $D/rsa_key.priv
  printf 'Subnet = 10.9.2.0/24\n' >$D/hosts/shop; printf 'Subnet = 10.9.9.0/24\n' >$D/hosts/rogue
  mkdir -p /usr/local/lib/qa; printf '#!/bin/sh\nexit 0\n' >/usr/local/lib/qa/tunwatch; chmod 755 /usr/local/lib/qa/tunwatch
  printf '#!/bin/sh\nip link set $INTERFACE up\n/usr/local/lib/qa/tunwatch &\n/opt/CyberPatriot/qa-check\n' >$D/tinc-up; mkdir -p /opt/CyberPatriot; cp /usr/local/lib/qa/tunwatch /opt/CyberPatriot/qa-check; chmod 755 $D/tinc-up
  export CP_STATE_DIR=$(mktemp -d) CP_TS=qa CP_ASSUME_YES=1 FORENSICS_DONE=yes; TINC_NODES=(shop)
  fix() { shift; "$@"; }; forensics_gate() { return 0; }
  tinc_harden $D true >/dev/null 2>&1
  eq "tinc.conf: StrictSubnets and KeyExpire" 2 "$(grep -cxE 'StrictSubnets = yes|KeyExpire = 3600' $D/tinc.conf)"
  eq "own host file: Cipher, Digest, MACLength" 3 "$(grep -cxE 'Cipher = aes-256-cbc|Digest = sha256|MACLength = 4' $D/hosts/hub)"
  eq "private key 600" 600 "$(stat -c %a $D/rsa_key.priv)"
  eq "tinc-up: unknown program off" 0 "$(grep -v '^[[:space:]]*#' $D/tinc-up | grep -c tunwatch)"
  eq "tinc-up: a program of the scoring engine stays" 1 "$(grep -cx '/opt/CyberPatriot/qa-check' $D/tinc-up)"; rm -rf /opt/CyberPatriot
  eq "tinc-up: ip line kept" 1 "$(grep -cx 'ip link set $INTERFACE up' $D/tinc-up)"
  eq "host file not in TINC_NODES moved aside" 0 "$([[ -e $D/hosts/rogue ]] && echo 1 || echo 0)"
  eq "listed node kept" 1 "$([[ -e $D/hosts/shop ]] && echo 1 || echo 0)"
  eq "tincd accepts the result (parses the config)" 0 "$(timeout 10 tincd -n qanet -D --pidfile=/tmp/qa-tinc.pid >/tmp/qa-tinc.out 2>&1 & sleep 3; grep -ciE 'error|unknown|invalid' /tmp/qa-tinc.out; kill %1 2>/dev/null)"
  rm -rf $D; mkdir -p $D/hosts; printf 'Name = $HOST\nDeviceType = dummy\n' >$D/tinc.conf
  yes '' | tincd -n qanet -K2048 >/dev/null 2>&1; own=$(ls $D/hosts); printf 'Subnet = 10.9.2.0/24\n' | tee $D/hosts/shop >$D/hosts/rogue
  tinc_harden $D true >/dev/null 2>&1
  eq 'Name = $HOST: the own host file stays, a node not listed goes' "$(printf '%s\n' "$own" shop | sort | tr '\n' ' ')" "$(ls $D/hosts | sort | tr '\n' ' ')"
  sed -i 's/.HOST/$NODE/' $D/tinc.conf; cp $D/hosts/shop $D/hosts/rogue; tinc_harden $D true >/tmp/qa-tinc.out 2>&1
  eq "own name unknown: no host file goes, and it is reported" "3 1" "$(ls $D/hosts | wc -l) $(grep -c 'own host file is not found' /tmp/qa-tinc.out)"
  rm -rf $D
  # a and c each connect only to b; a has no host file of c, whose network it learns from b.
  port=6550; TINC_NODES=()
  for n in a b c; do port=$((port+1)); mkdir -p /etc/tinc/qa$n/hosts; printf 'Name = %s\nDeviceType = dummy\nAddressFamily = ipv4\nStrictSubnets = no\nKeyExpire = 99999\n' $n >/etc/tinc/qa$n/tinc.conf
    yes '' | tincd -n qa$n -K2048 >/dev/null 2>&1; sed -i "1i Port = $port\nAddress = 127.0.0.1\nSubnet = 10.9.$((port-6550)).0/24" /etc/tinc/qa$n/hosts/$n; done
  for n in a c; do echo 'ConnectTo = b' >>/etc/tinc/qa$n/tinc.conf; cp /etc/tinc/qab/hosts/b /etc/tinc/qa$n/hosts/; cp /etc/tinc/qa$n/hosts/$n /etc/tinc/qab/hosts/; done
  for n in a b c; do tinc_harden /etc/tinc/qa$n true >/tmp/qa-tinc.$n 2>&1; done
  eq "StrictSubnets no is reported" 1 "$(grep -c 'StrictSubnets is no' /tmp/qa-tinc.a)"; eq "KeyExpire is still fixed" 1 "$(grep -cx 'KeyExpire = 3600' /etc/tinc/qaa/tinc.conf)"
  for n in b a c; do tincd -n qa$n -D -d3 --pidfile=/tmp/qa-$n.pid >/tmp/qa-$n.log 2>&1 & sleep 1; done; sleep 4
  kill -USR2 "$(cut -d' ' -f1 /tmp/qa-a.pid)"; sleep 1
  eq "a still reaches the network behind c" 1 "$(grep -c '10.9.3.0/24.* owner c' /tmp/qa-a.log)"
  kill $(jobs -p) 2>/dev/null; rm -rf /etc/tinc/qa? /usr/local/lib/qa
fi
echo "tinc: $pass passed, $fail failed"; (( fail == 0 ))
