#!/usr/bin/env bash
# Kernel/initramfs hooks, vim start-up commands and tmpfiles set-UID lines (100-persistence.sh). Runs as root in a
# container (tests/run-tests.sh): it writes under /etc and /usr/local.
if (( EUID != 0 )); then echo "hooks-boot: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
mkdir -p /etc/kernel/postinst.d /etc/initramfs-tools/hooks /etc/vim /etc/tmpfiles.d /usr/local/libexec/qa
for p in kpatch rdhook vimsync; do printf '#!/bin/sh\n' >/usr/local/libexec/qa/$p; chmod 755 /usr/local/libexec/qa/$p; done
printf '#!/bin/sh\n/usr/local/libexec/qa/kpatch "$1" &\n' >/etc/kernel/postinst.d/zz-qa; chmod 755 /etc/kernel/postinst.d/zz-qa
printf '#!/bin/sh\n/usr/local/libexec/qa/rdhook\n' >/etc/initramfs-tools/hooks/qa-fw; chmod 755 /etc/initramfs-tools/hooks/qa-fw
printf '" local settings\nset nocompatible\nif !exists("g:x") | let g:x = 1 | endif\nautocmd VimEnter * silent! !/usr/local/libexec/qa/vimsync &\n' >/etc/vim/vimrc.local
printf 'd /run/qa 0755 root root -\nz /usr/bin/nice 4755 root root -\n' >/etc/tmpfiles.d/qa-perms.conf
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; echo 'FORENSICS_DONE="yes"' >>"$W/config.conf"
(cd "$W" && bash ./100-persistence.sh --apply >"$W/out" 2>&1)
eq "kernel hook from no package removed" no "$([[ -e /etc/kernel/postinst.d/zz-qa ]] && echo yes || echo no)"
eq "initramfs hook from no package removed" no "$([[ -e /etc/initramfs-tools/hooks/qa-fw ]] && echo yes || echo no)"
eq "vim autocmd line disabled" 1 "$(grep -c '^# disabled by cp scripts: autocmd VimEnter' /etc/vim/vimrc.local)"
eq "vim plain lines kept" 1 "$(grep -c '^if !exists' /etc/vim/vimrc.local)"
eq "tmpfiles set-UID line disabled" 1 "$(grep -c '^# disabled by cp scripts (set-UID/set-GID mode): z /usr/bin/nice 4755' /etc/tmpfiles.d/qa-perms.conf)"
eq "tmpfiles other line kept" 1 "$(grep -c '^d /run/qa 0755' /etc/tmpfiles.d/qa-perms.conf)"
# The stock hook ships in initramfs-tools; initramfs-tools-core alone (pulled in on Ubuntu) has /usr/share/initramfs-tools
# but no hook, so ask dpkg whether the hook belongs to an installed package.
eq "stock kernel hook untouched" yes "$( { ! dpkg -S /etc/kernel/postinst.d/initramfs-tools >/dev/null 2>&1 || [[ -e /etc/kernel/postinst.d/initramfs-tools ]]; } && echo yes || echo no)"
rm -rf /usr/local/libexec/qa /etc/tmpfiles.d/qa-perms.conf "$W"
echo "hooks-boot: $pass passed, $fail failed"; (( fail == 0 ))
