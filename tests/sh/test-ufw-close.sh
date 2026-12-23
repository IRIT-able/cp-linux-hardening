#!/usr/bin/env bash
# Offline: UFW_CLOSE in 40-firewall.sh (a port a required service would open stays closed; its rule is deleted).
# Run: bash tests/sh/test-ufw-close.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# The module runs only as root, so this test runs as root in a container (tests/run-tests.sh).
if (( EUID != 0 )); then echo "ufw-close: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# stub ufw: rules in $T/rules ("ufw allow X" per line); every call is logged
cat >"$T/ufw" <<'U'
#!/usr/bin/env bash
echo "$*" >>"$UFWLOG"
case "$1 $2" in
  "show added") cat "$UFWRULES" ;;
  "allow "*) echo "ufw allow $2" >>"$UFWRULES" ;;
  "--force delete") grep -vxF "ufw allow $4" "$UFWRULES" >"$UFWRULES.n"; mv "$UFWRULES.n" "$UFWRULES" ;;
  "status "*|"status") echo "Status: active"; echo "Default: deny (incoming), allow (outgoing)" ;;
esac
U
chmod +x "$T/ufw"; for c in sshd systemctl; do printf '#!/bin/sh\nexit 0\n' >"$T/$c"; chmod +x "$T/$c"; done
export UFWLOG=$T/log UFWRULES=$T/rules PATH="$T:$PATH"
run() { # UFW_CLOSE value, then the rules present
  local close=$1; shift; printf 'ufw allow %s\n' "$@" >"$T/rules"; : >"$T/log"
  mkdir -p "$T/w"; cp -r "$REPO/." "$T/w/" 2>/dev/null
  cat >"$T/w/config.conf" <<C
REQUIRED_SERVICES=(smbd ssh)
UFW_ALLOW=()
UFW_CLOSE=($close)
UFW_PRUNE="yes"
C
  (cd "$T/w" && bash ./40-firewall.sh --apply >/dev/null 2>&1)
}
run '"139/tcp"' 22/tcp 139/tcp 445/tcp 5900/tcp
eq "139 deleted" "no" "$(grep -qx 'ufw allow 139/tcp' "$T/rules" && echo yes || echo no)"
eq "445 kept" "yes" "$(grep -qx 'ufw allow 445/tcp' "$T/rules" && echo yes || echo no)"
eq "22 kept" "yes" "$(grep -qx 'ufw allow 22/tcp' "$T/rules" && echo yes || echo no)"
eq "unneeded 5900 deleted" "no" "$(grep -qx 'ufw allow 5900/tcp' "$T/rules" && echo yes || echo no)"
eq "139 never re-added" "0" "$(grep -c '^allow 139' "$T/log")"
run '"139"' 22/tcp 139 445/tcp
eq "bare 139 matches 139/tcp form" "no" "$(grep -qx 'ufw allow 139' "$T/rules" && echo yes || echo no)"
run '' 22/tcp 139/tcp 445/tcp
eq "without UFW_CLOSE 139 stays" "yes" "$(grep -qx 'ufw allow 139/tcp' "$T/rules" && echo yes || echo no)"
echo "ufw-close: $pass passed, $fail failed"; (( fail == 0 ))
