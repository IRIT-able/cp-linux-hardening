#!/usr/bin/env bash
# freebsd/tests/test-ssh-akc.sh - the "AuthorizedKeysCommand" section of freebsd/30-ssh.sh, run against a real sshd
# (sshd -T / sshd -t on a test sshd_config). Skips when no sshd is installed.
# Usage: bash freebsd/tests/test-ssh-akc.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
[[ -x $SSHD ]] || { echo "ssh-akc: sshd not installed, skipped"; exit 0; }
[[ -d /run/sshd || $(uname) != Linux ]] || mkdir -p /run/sshd 2>/dev/null || { echo "ssh-akc: no /run/sshd and not root, skipped"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
for t in rsa ecdsa ed25519; do ssh-keygen -q -t $t -N '' -f "$T/host_$t" </dev/null; done
CP_STATE_DIR=$T/state; export CP_STATE_DIR
. "$HERE/../lib/common.sh"; . "$HERE/../lib/pam.sh"
eval "$(sed -n '/^ssh_edit() {/,/^}/p' "$HERE/../30-ssh.sh")"
SECTION=$(sed -n '/^section "AuthorizedKeysCommand"/,/^# AcceptEnv: names/p' "$HERE/../30-ssh.sh")
run() { # $1 sshd_config contents; $2 is_pkg_file answer (0 packaged, 1 not)
  CFG=$T/etc/sshd_config; CP_BACKUP=$T/backup; rm -rf "$T/etc" "$T/backup"; mkdir -p "$T/etc" "$T/backup"
  printf '%s\n' "HostKey $T/host_rsa" "HostKey $T/host_ecdsa" "HostKey $T/host_ed25519" "$1" >"$CFG"
  PKG=$2 RELOAD=0 OUT=""
  effective() { "$SSHD" -T -f "$CFG" -C user=root,host=x,addr=127.0.0.1 2>/dev/null | awk -v k="${1,,}" '$1==k {print $2; exit}'; }
  effective_all() { effective "$1"; }; SSHF=("$CFG")
  is_pkg_file() { return "$PKG"; }; pkg_owner() { echo testpkg; }
  backup_file() { mkdir -p "$CP_BACKUP$(dirname "$1")"; cp -p "$1" "$CP_BACKUP$1"; }
  ok() { OUT+="ok:$1;"; }; report() { OUT+="report:$1;"; }; is_apply() { return 0; }
  fix() { local d=$1; shift; "$@" && OUT+="fixed:$d;"; }; section() { :; }
  eval "$SECTION"
}
printf '#!/bin/sh\n' >"$T/keyfetch"; chmod 755 "$T/keyfetch"
run "AuthorizedKeysCommand $T/keyfetch %u
AuthorizedKeysCommandUser root" 1
eq "a helper from no package is turned off" none "$(effective authorizedkeyscommand)"
eq "its user line is commented out too" 1 "$(grep -c '^# disabled by cp scripts: AuthorizedKeysCommandUser root' "$CFG")"
eq "sshd still accepts the file" 0 "$("$SSHD" -t -f "$CFG" >/dev/null 2>&1; echo $?)"
eq "sshd is reloaded" 1 "$RELOAD"
run "AuthorizedKeysCommand $T/keyfetch %u
AuthorizedKeysCommandUser nobody" 0
eq "a packaged helper is kept" "$T/keyfetch" "$(effective authorizedkeyscommand)"
eq "and reported ok" 1 "$([[ $OUT == ok:* ]] && echo 1)"
run "PasswordAuthentication yes" 1
eq "no helper: nothing changed" 0 "$RELOAD"
SSH_EXTRA=no run "AuthorizedKeysCommand $T/keyfetch %u
AuthorizedKeysCommandUser root" 1
eq "SSH_EXTRA=no only reports" "$T/keyfetch" "$(effective authorizedkeyscommand)"
unset SSH_EXTRA
echo "ssh-akc: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
