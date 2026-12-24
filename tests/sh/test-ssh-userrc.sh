#!/usr/bin/env bash
# 30-ssh.sh: PermitUserRC and ExposeAuthInfo end up "no" and PrintLastLog "yes" in effect, also when a drop-in in sshd_config.d sets
# ExposeAuthInfo yes, and the real sshd accepts the result. FreeBSD's 30-ssh.sh asks for the same two settings.
# Runs as root in a container with openssh-server installed (systemctl is a stub); without sshd only the FreeBSD
# lines are checked.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eq "FreeBSD asks for PermitUserRC no" 1 "$(grep -c '^  want PermitUserRC no ' "$REPO/freebsd/30-ssh.sh")"
eq "FreeBSD asks for ExposeAuthInfo no" 1 "$(grep -c '^  want ExposeAuthInfo no ' "$REPO/freebsd/30-ssh.sh")"
eq "FreeBSD asks for PrintLastLog yes" 1 "$(grep -c '^  want PrintLastLog yes ' "$REPO/freebsd/30-ssh.sh")"
if (( EUID == 0 )) && [[ -x /usr/sbin/sshd ]]; then
  C=/etc/ssh/sshd_config; cp -a $C /root/qa-rc; mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1
  mkdir -p /etc/ssh/sshd_config.d; printf 'ExposeAuthInfo yes\n' >/etc/ssh/sshd_config.d/30-site.conf
  printf 'PermitUserRC yes\nPrintLastLog no\n' >>$C
  eq "planted values in effect before" "permituserrc yes exposeauthinfo yes " \
     "$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="permituserrc" || $1=="exposeauthinfo"' | sort -r | tr '\n' ' ')"
  W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
  printf 'FORENSICS_DONE="yes"\nREQUIRED_SERVICES=(ssh)\n' >>"$W/config.conf"
  export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
  mkdir -p "$W/stub"; printf '#!/bin/sh\nexit 0\n' >"$W/stub/systemctl"; chmod +x "$W/stub/systemctl"; export PATH="$W/stub:$PATH"
  (cd "$W" && yes | bash ./30-ssh.sh --apply >"$W/out" 2>&1)
  eq "sshd accepts the result" 0 "$(/usr/sbin/sshd -t >/dev/null 2>&1; echo $?)"
  eq "PermitUserRC in effect" no "$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="permituserrc" {print $2}')"
  eq "ExposeAuthInfo in effect" no "$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="exposeauthinfo" {print $2}')"
  eq "PrintLastLog in effect" yes "$(/usr/sbin/sshd -T 2>/dev/null | awk '$1=="printlastlog" {print $2}')"
  eq "the drop-in no longer says yes" 0 "$(grep -ciE '^[[:space:]]*ExposeAuthInfo[[:space:]]+yes' /etc/ssh/sshd_config.d/30-site.conf)"
  cp -a /root/qa-rc $C; rm -f /etc/ssh/sshd_config.d/30-site.conf
fi
echo "ssh-userrc: $pass passed, $fail failed"; (( fail == 0 ))
