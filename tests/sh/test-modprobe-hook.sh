#!/usr/bin/env bash
# 100-persistence.sh as root in a container: a modprobe install or remove line from no package that runs a program from no
# package (as root, each time the module is loaded or removed) is taken out, also when the module's name has a "-" and the
# file lies in /run/modprobe.d or /usr/local/lib/modprobe.d. A line that only switches a module off (/bin/true), an alias and
# options lines stay. HOOK_FIX=no only reports. A second run changes nothing.
if (( EUID != 0 )); then echo "modprobe-hook: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /etc/modprobe.d /run/modprobe.d /usr/local/lib/modprobe.d /usr/local/lib/shop
printf '#!/bin/sh\nexit 0\n' >/usr/local/lib/shop/probe; chmod 755 /usr/local/lib/shop/probe
printf '# sound card of the bench\ninstall snd-shop-dummy /usr/local/lib/shop/probe; /sbin/modprobe --ignore-install snd-shop-dummy\ninstall cramfs /bin/true\nalias shop0 snd-dummy\noptions snd-dummy index=1\n' >/etc/modprobe.d/shop-audio.conf
printf 'remove shop_net /usr/local/lib/shop/probe --down\n' >/run/modprobe.d/shop-net.conf
printf 'install shop-usb /usr/local/lib/shop/probe\n' >/usr/local/lib/modprobe.d/shop-usb.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
run() { (cd "$W" && yes | bash ./100-persistence.sh "$1" >"$W/$2" 2>&1); }
active() { cat /etc/modprobe.d/shop-audio.conf /run/modprobe.d/shop-net.conf /usr/local/lib/modprobe.d/shop-usb.conf 2>/dev/null | grep -c '^[[:space:]]*\(install\|remove\)[^#]*/usr/local/lib/shop/probe'; }
cfg 'HOOK_FIX="no"'; run --apply o0
eq "with HOOK_FIX=no the lines stay" 3 "$(active)"
eq "with HOOK_FIX=no they are reported" 3 "$(grep -c 'modprobe command .* runs a program from no package' "$W/o0")"
cfg; run --audit a0; eq "audit changes nothing" 3 "$(active)"
run --apply o1
eq "no install or remove line runs the program any more" 0 "$(active)"
eq "the module switched off, the alias and the options stay" 3 "$(grep -cE '^(install cramfs /bin/true|alias shop0 snd-dummy|options snd-dummy index=1)$' /etc/modprobe.d/shop-audio.conf)"
eq "the program it ran goes too (CHAIN_FIX), named nowhere else" no "$([[ -e /usr/local/lib/shop/probe ]] && echo yes || echo no)"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/o1")"
run --apply o2; eq "the second run changes nothing" 0 "$(grep -c 'CHANGED.*modprobe' "$W/o2")"
rm -rf "$W" /usr/local/lib/shop /etc/modprobe.d/shop-audio.conf /run/modprobe.d/shop-net.conf /usr/local/lib/modprobe.d/shop-usb.conf
echo "modprobe-hook: $pass passed, $fail failed"; (( fail == 0 ))
