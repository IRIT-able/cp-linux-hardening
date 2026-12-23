#!/usr/bin/env bash
# Offline: sshd_may_use_port decides whether the firewall keeps the stock port 22 rule. A stub sshd stands in.
# Run: bash tests/sh/test-firewall-ssh.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"
cat > "$T/bin/sshd" <<'S'
#!/bin/sh
[ "$1" = -T ] || exit 1
[ -n "$FAKE_FAIL" ] && exit 255
for p in $FAKE_PORTS; do echo "port $p"; done
echo "permitrootlogin no"
S
chmod +x "$T/bin/sshd"
PATH="$T/bin:$PATH"; export CP_STATE_DIR="$T/st"
. "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
t() { local name=$1 want=$2; shift 2; if "$@"; then got=yes; else got=no; fi
  if [[ $got == "$want" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $name: want $want got $got"; fi; }
FAKE_PORTS="22"        t "listens on 22"            yes sshd_may_use_port 22
FAKE_PORTS="2222"      t "moved to 2222"            no  sshd_may_use_port 22
FAKE_PORTS="2222"      t "2222 itself"              yes sshd_may_use_port 2222
FAKE_PORTS="22 2222"   t "both ports"               yes sshd_may_use_port 22
FAKE_PORTS="122"       t "122 is not 22"            no  sshd_may_use_port 22
FAKE_FAIL=1            t "sshd -T fails: keep 22"   yes sshd_may_use_port 22
export FAKE_PORTS FAKE_FAIL
echo "$pass passed, $fail failed"; (( fail == 0 ))
