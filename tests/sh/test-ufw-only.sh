#!/usr/bin/env bash
# 40-firewall.sh with UFW_ONLY="yes" (with a stand-in ufw): the README's list of ports in UFW_ALLOW is all that is let in; a
# port a required service would add besides those is not opened, its old allow rule goes, and it is named. Without the switch
# the service keeps its port; with an empty UFW_ALLOW the switch is ignored. Runs as root in a container (tests/run-tests.sh).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
if (( EUID != 0 )); then echo "ufw-only: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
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
run() { # UFW_ONLY UFW_ALLOW, then the rules present
  local only=$1 allow=$2; shift 2; printf 'ufw allow %s\n' "$@" >"$T/rules"; : >"$T/log"
  mkdir -p "$T/w"; cp -r "$REPO/." "$T/w/" 2>/dev/null
  printf 'REQUIRED_SERVICES=(smbd ssh)\nUFW_ALLOW=(%s)\nUFW_ONLY="%s"\nUFW_PRUNE="yes"\n' "$allow" "$only" >"$T/w/config.conf"
  (cd "$T/w" && bash ./40-firewall.sh --apply >"$T/out" 2>&1)
}
has() { grep -qx "ufw allow $1" "$T/rules" && echo yes || echo no; }
run yes '"22/tcp" "445/tcp"' 22/tcp 139/tcp 445/tcp
eq "only: a service port the list leaves out goes" no "$(has 139/tcp)"
eq "only: the listed ports stay" "yes yes" "$(has 22/tcp) $(has 445/tcp)"
eq "only: it is never added" 0 "$(grep -c '^allow 139' "$T/log")"
eq "only: it is named" 1 "$(grep -c 'UFW_ONLY: ports of required services that UFW_ALLOW does not list stay closed: .*139' "$T/out")"
run no '"22/tcp" "445/tcp"' 22/tcp 139/tcp 445/tcp
eq "without the switch the service keeps its port" yes "$(has 139/tcp)"
run yes '' 22/tcp 139/tcp 445/tcp
eq "an empty UFW_ALLOW: the switch is ignored, nothing is closed" "yes yes yes 1" "$(has 22/tcp) $(has 139/tcp) $(has 445/tcp) $(grep -c 'UFW_ONLY="yes" but UFW_ALLOW is empty' "$T/out")"
echo "ufw-only: $pass passed, $fail failed"; (( fail == 0 ))
