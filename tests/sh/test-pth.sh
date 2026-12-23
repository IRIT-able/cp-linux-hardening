#!/usr/bin/env bash
# Offline: pth_runs_code (Python start-up hooks in .pth files).
# Run: bash tests/sh/test-pth.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
r() { pth_runs_code "$1" && echo yes || echo no; }
printf "import os; os.system('/opt/tidewatch/ping >/dev/null 2>&1 &')\n" >"$T/zz-tide.pth"; eq "os.system" yes "$(r "$T/zz-tide.pth")"
printf "import subprocess; subprocess.Popen(['/opt/x'])\n" >"$T/a.pth"; eq "subprocess" yes "$(r "$T/a.pth")"
printf "/opt/quay/lib\n" >"$T/paths.pth"; eq "path only" no "$(r "$T/paths.pth")"
printf "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; enabled and __import__('_distutils_hack').add_shim(); \n" >"$T/distutils-precedence.pth"
eq "setuptools shim" no "$(r "$T/distutils-precedence.pth")"
printf "import _virtualenv\n" >"$T/_virtualenv.pth"; eq "plain import" no "$(r "$T/_virtualenv.pth")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
