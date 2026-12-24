#!/usr/bin/env bash
# Offline: secure_path_bad finds the PATH directories others could write to. Run: bash tests/sh/test-secure-path.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CP_STATE_DIR="$T/st"; . "$REPO/lib/common.sh"; set +eu
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
stock=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
eq "stock list is safe" "" "$(secure_path_bad "$stock")"
eq "temp dir first" "/var/tmp/.tools" "$(secure_path_bad "/var/tmp/.tools:$stock")"
eq "home dir" "/home/bob/bin" "$(secure_path_bad "/home/bob/bin:/usr/bin")"
eq "relative entry" "bin ." "$(secure_path_bad "bin:.:/usr/bin")"
mkdir "$T/ww"; chmod 777 "$T/ww"
eq "world-writable dir (not root's either)" "$T/ww" "$(secure_path_bad "$T/ww:/usr/bin")"
eq "missing dir elsewhere is ignored" "" "$(secure_path_bad "/opt/does-not-exist-$$:/usr/bin")"
eq "hidden folder in a service's home, missing or root's" "/var/lib/quill/.bin" "$(secure_path_bad "/var/lib/quill/.bin:$stock")"
eq "snap and /opt folders stay allowed" "" "$(secure_path_bad "$stock:/snap/bin:/opt/does-not-exist-$$/bin")"
echo "$pass passed, $fail failed"; (( fail == 0 ))
