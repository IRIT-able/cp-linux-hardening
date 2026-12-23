#!/usr/bin/env bash
# tftpd-hpa options (110-apps-desktop.sh, TFTP_HARDEN / TFTP_UPLOADS). Offline. Run: bash tests/sh/test-tftpd.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
eval "$(awk '/^  tf_opts_new\(\) \{/ {on=1} on {print} on && /^  }$/ {exit}' "$REPO/110-apps-desktop.sh")"
declare -F tf_opts_new >/dev/null || { echo "FAIL tf_opts_new not found"; exit 1; }
TFTP_UPLOADS=no
eq "uploads and permissive dropped" "--secure -v" "$(tf_opts_new '--secure --create --permissive -v')"
eq "secure added when missing" "--secure --ipv4" "$(tf_opts_new '--ipv4')"
eq "bundled short flags cleaned" "-sv" "$(tf_opts_new '-scvp')"
eq "short -s kept, -c dropped" "-s -l" "$(tf_opts_new '-s -c -l')"
eq "empty options get --secure" "--secure" "$(tf_opts_new '')"
TFTP_UPLOADS=yes
eq "TFTP_UPLOADS=yes keeps --create" "--secure --create" "$(tf_opts_new '--secure --create')"
echo "tftpd: $pass passed, $fail failed"; (( fail == 0 ))
