#!/usr/bin/env bash
# 10-users.sh: system accounts with a login shell. A required service's account loses it, unless SYSTEM_SHELL_KEEP
# names it or its home has SSH keys (then it is only reported). Runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "system-shell: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for u in qasvc qakeyed gitea; do useradd -r -m -d "/var/lib/$u" -s /bin/sh "$u"; done
mkdir -p /var/lib/qakeyed/.ssh; echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIQ== deploy@ci' >/var/lib/qakeyed/.ssh/authorized_keys
mkdir -p /var/lib/qasvc/.ssh; printf '# no keys\n\n' >/var/lib/qasvc/.ssh/authorized_keys
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"
cat >>"$W/config.conf" <<'C'
FORENSICS_DONE="yes"
CURRENT_USER="root"
REQUIRED_SERVICES=(qasvc qakeyed gitea)
C
(cd "$W" && yes n | bash ./10-users.sh --apply >"$W/out" 2>&1)
sh_of() { getent passwd "$1" | cut -d: -f7; }
eq "required service account loses its shell" /usr/sbin/nologin "$(sh_of qasvc)"
eq "account with SSH keys keeps its shell" /bin/sh "$(sh_of qakeyed)"
eq "account with SSH keys is reported" 1 "$(grep -c 'qakeyed.*login shell /bin/sh kept' "$W/out")"
eq "SYSTEM_SHELL_KEEP account keeps its shell" /bin/sh "$(sh_of gitea)"
for u in qasvc qakeyed gitea; do userdel -r "$u" 2>/dev/null; done
echo "system-shell: $pass passed, $fail failed"; (( fail == 0 ))
