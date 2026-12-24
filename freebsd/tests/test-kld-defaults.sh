#!/usr/bin/env bash
# The default KLD_REMOVE list and full-audit's module flags cover the tunnel drivers (GRE, gif, WireGuard) along with tap and
# bridge: a planted tunnel to an outside host needs one of them, and a plain server needs none.
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd); pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for m in if_gre if_gif if_wg; do
  eq "$m in the default KLD_REMOVE" 1 "$(grep -c "^KLD_REMOVE=(.* $m " "$REPO/freebsd/lib/common.sh")"
  eq "$m in the example config" 1 "$(grep -c "^KLD_REMOVE=(.* $m " "$REPO/freebsd/config.conf.example")"
  eq "$m flagged by full-audit (loaded, loader.conf, kld_list)" 3 "$(grep -c "|$m|" "$REPO/freebsd/full-audit.sh")"
done
eq "lib and example lists agree" "$(grep '^KLD_REMOVE=' "$REPO/freebsd/lib/common.sh")" "$(grep '^KLD_REMOVE=' "$REPO/freebsd/config.conf.example" | sed 's/[[:space:]]*#.*//')"
echo "kld-defaults: $pass passed, $fail failed"; (( fail == 0 ))
