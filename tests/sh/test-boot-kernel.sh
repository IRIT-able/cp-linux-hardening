#!/usr/bin/env bash
# 90-sysctl.sh: GRUB options that switch protections off, core dumps, modules nobody needs, vm.mmap_min_addr and the IPv6
# defaults. Runs as root in a container (tests/run-tests.sh): it writes under /etc.
if (( EUID != 0 )); then echo "boot-kernel: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; echo 'MODULES_OFF=(cramfs usb-storage dccp tipc)' >>"$W/config.conf"
mkdir -p "$W/fake" /etc/default/grub.d /etc/security/limits.d /etc/modprobe.d
printf '#!/bin/sh\necho ran >>%s/grub.log\n' "$W" >"$W/fake/update-grub"; chmod 755 "$W/fake/update-grub"
cat >/etc/default/grub <<'E'
GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash nomodeset"   # screen
GRUB_CMDLINE_LINUX="mitigations=off console=ttyS0 apparmor=0 nokaslr audit=0 audit_backlog_limit=8192"
# GRUB_CMDLINE_LINUX="nokaslr"
E
printf "GRUB_CMDLINE_LINUX_DEFAULT='\$GRUB_CMDLINE_LINUX_DEFAULT nosmap'\n" >/etc/default/grub.d/99-qa.cfg
printf '* soft core unlimited\n* soft nofile 4096\n@qa hard core 0\n' >/etc/security/limits.d/qa.conf
printf 'install cramfs /bin/true\n' >/etc/modprobe.d/qa.conf
printf 'tipc 1 2 - Live 0x0\n' >"$W/modules"; printf 'BOOT_IMAGE=/vmlinuz ro nokaslr quiet\n' >"$W/cmdline"
printf 'vm.mmap_min_addr = 0\nnet.ipv6.conf.default.accept_redirects = 1\n' >>/etc/sysctl.conf
run() { (cd "$W" && CP_MODULES="$W/modules" CP_CMDLINE="$W/cmdline" PATH="$W/fake:$PATH" bash ./90-sysctl.sh "$1" >"$W/$2" 2>&1); }
state() { md5sum /etc/default/grub /etc/default/grub.d/* /etc/security/limits.d/* /etc/modprobe.d/* /etc/sysctl.conf; }
state >"$W/s"; run --audit audit; eq "audit changes nothing" "" "$(state | diff "$W/s" -)"
run --apply out
eq "weak options out, others kept" 'GRUB_CMDLINE_LINUX="console=ttyS0 audit_backlog_limit=8192"' "$(grep '^GRUB_CMDLINE_LINUX=' /etc/default/grub)"
eq "good line untouched" 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash nomodeset"   # screen' "$(grep '^GRUB_CMDLINE_LINUX_DEFAULT' /etc/default/grub)"
eq "drop-in" "GRUB_CMDLINE_LINUX_DEFAULT='\$GRUB_CMDLINE_LINUX_DEFAULT'" "$(cat /etc/default/grub.d/99-qa.cfg)"
eq "update-grub ran once" 1 "$(grep -c ran "$W/grub.log")"
eq "running option reported" 1 "$(grep -c 'REPORT.*running kernel was started with: nokaslr' "$W/out")"
eq "core dumps off" 1 "$(grep -c '^\* hard core 0' /etc/security/limits.d/60-cp-core.conf)"; eq "weak core line off" 0 "$(grep -c '^\* soft core' /etc/security/limits.d/qa.conf)"
eq "other limits kept" 2 "$(grep -cE '^(\* soft nofile|@qa hard core 0)' /etc/security/limits.d/qa.conf)"
M=/etc/modprobe.d/cp-modules-off.conf
eq "module off" 1 "$(grep -c '^install dccp /bin/false' $M)"; eq "already off elsewhere: not repeated" 0 "$(grep -c cramfs $M)"
eq "a loaded module is left" 0 "$(grep -c tipc $M)"; eq "module the config adds" 1 "$(grep -c '^install usb-storage ' $M)"
last() { grep -E "^[[:space:]]*$1[[:space:]]*=" /etc/sysctl.conf | tail -1 | cut -d= -f2 | tr -d ' '; }
eq "mmap_min_addr" yes "$( (( $(last vm.mmap_min_addr) >= 32768 )) && echo yes)"
[[ -e /proc/sys/net/ipv6 ]] && eq "IPv6 redirects for new interfaces" 0 "$(last net.ipv6.conf.default.accept_redirects)"
state >"$W/s"; run --apply out2; eq "second run changes no file" "" "$(state | diff "$W/s" -)"
(( fail )) && grep -hE 'CHANGED|ERROR' "$W/out" | head -40
rm -f /etc/default/grub.d/99-qa.cfg /etc/security/limits.d/qa.conf /etc/modprobe.d/qa.conf
echo "boot-kernel: $pass passed, $fail failed"; (( fail == 0 ))
