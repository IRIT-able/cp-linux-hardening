#!/usr/bin/env bash
# 100-persistence.sh as root in a container: every site-packages and dist-packages folder is searched for Python start-up
# files that no package installed: a .pth file with an import line (it need not call a program: the module it imports
# runs), sitecustomize and usercustomize. Those are moved away. A .pth file of a pip package (named in its RECORD), a .pth
# file of paths and virtualenv's own start-up file of an environment stay. PY_HOOK_FIX=no only reports. A second run changes nothing.
if (( EUID != 0 )); then echo "py-hooks: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
id alice >/dev/null 2>&1 || useradd -m -s /bin/bash alice
L=/usr/local/lib/python3.99/dist-packages; U=/home/alice/.local/lib/python3.99/site-packages; V=/srv/shop/venv/lib/python3.99/site-packages
mkdir -p "$L/shoplib-1.0.dist-info" "$U" "$V"
printf 'import shopwatch\n' >"$L/zz-shop.pth"; printf 'import os\n' >"$L/shopwatch.py"
printf 'import os\n' >"$L/sitecustomize.py"; printf 'import os\n' >"$U/usercustomize.py"; chown -R alice "$U"
printf "import sys, types, os;has_mfs = sys.version_info > (3, 5)\n" >"$L/shoplib-nspkg.pth"
printf 'shoplib/__init__.py,sha256=x,1\nshoplib-nspkg.pth,sha256=y,2\n' >"$L/shoplib-1.0.dist-info/RECORD"
printf '/srv/shop/lib\n' >"$L/shop-paths.pth"
printf 'home = /usr/bin\n' >/srv/shop/venv/pyvenv.cfg; printf 'import _virtualenv\n' >"$V/_virtualenv.pth"; printf '"""virtualenv patches"""\n' >"$V/_virtualenv.py"
W=$(mktemp -d); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
export CP_STATE_DIR="$W/state" CP_TS=qa; mkdir -p "$CP_STATE_DIR"
there() { local f n=""; for f in "$L/zz-shop.pth" "$L/sitecustomize.py" "$U/usercustomize.py" "$L/shoplib-nspkg.pth" "$L/shop-paths.pth" "$V/_virtualenv.pth"; do [[ -f $f ]] && n+=1 || n+=0; done; echo "$n"; }
run() { (cd "$W" && yes | bash ./100-persistence.sh "$1" >"$W/$2" 2>&1); }
cfg 'PY_HOOK_FIX="no"'; run --apply o0
eq "with the option off everything stays" 111111 "$(there)"
eq "with the option off the three are reported" 3 "$(grep -c 'Python start-up file from no package' "$W/o0")"
cfg; run --audit a0
eq "audit changes nothing" 111111 "$(there)"
eq "audit names the three" 3 "$(grep 'WOULD CHANGE' "$W/a0" | grep -c "remove $L/zz-shop.pth\|remove $L/sitecustomize.py\|remove $U/usercustomize.py")"
run --apply o1
eq "the import .pth, sitecustomize and usercustomize go; pip's, paths and virtualenv's stay" 000111 "$(there)"
eq "the module the .pth imported stays (only the start-up line goes)" yes "$([[ -f $L/shopwatch.py ]] && echo yes)"
eq "a copy is in the backup folder" 1 "$(find "$CP_STATE_DIR" -path "*$L/zz-shop.pth" 2>/dev/null | wc -l | sed 's/^[1-9][0-9]*$/1/')"
eq "no step failed" 0 "$(grep -c 'FAILED' "$W/o1")"
run --apply o2; eq "the second run changes nothing" 0 "$(grep -c 'CHANGED.*Python start-up' "$W/o2")"
rm -rf "$W" /usr/local/lib/python3.99 /home/alice/.local /srv/shop
echo "py-hooks: $pass passed, $fail failed"; (( fail == 0 ))
