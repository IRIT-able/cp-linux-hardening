#!/usr/bin/env bash
# Offline: pth_runs_code (Python start-up hooks in .pth files) and the stock setuptools shapes py_start_hooks leaves.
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
# py_start_hooks with the stock setuptools shapes in no RECORD: they stay; one with more on its line is named.
S="$T/site"; mkdir -p "$S"; py_site_dirs() { echo "$S"; }; is_pkg_file() { return 1; }; py_pip_owned() { return 1; }
printf '%s\n' 'import sys; sys.__plen = len(sys.path)' './shopkit-1.2-py3.10.egg' "import sys; new = sys.path[sys.__plen:]; del sys.path[sys.__plen:]; p = getattr(sys, '__egginsert', 0); sys.path[p:p] = new; sys.__egginsert = p + len(new)" >"$S/easy-install.pth"
printf '%s\n' "import sys, types, os;has_mfs = sys.version_info > (3, 5);p = os.path.join('/srv/shop/src', *('acme',));importlib = has_mfs and __import__('importlib.util');has_mfs and __import__('importlib.machinery');m = has_mfs and sys.modules.setdefault('acme', importlib.util.module_from_spec(importlib.machinery.PathFinder.find_spec('acme', [os.path.dirname(p)])));m = m or sys.modules.setdefault('acme', types.ModuleType('acme'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)" >"$S/acme.tools-1.0-nspkg.pth"
h() { py_start_hooks | cut -f1 | sed "s|$S/||" | sort | tr '\n' ' '; }
eq "stock easy-install.pth and nspkg.pth stay" "" "$(h)"
printf '%s\n' "import sys, types, os;p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('acme',));ie = os.path.exists(os.path.join(p,'__init__.py'));m = not ie and sys.modules.setdefault('acme', types.ModuleType('acme'));mp = (m or []) and m.__dict__.setdefault('__path__',[]);(p not in mp) and mp.append(p)" >"$S/acme-1.0-nspkg.pth"
eq "the older nspkg shape stays too" "" "$(h)"
printf '%s\n' 'import sys; sys.__plen = len(sys.path)' "import os; os.system('/opt/x &')" >"$S/easy-install.pth"
eq "easy-install.pth with another import line is named" "easy-install.pth " "$(h)"
printf '%s\n' 'import sys; sys.__plen = len(sys.path)' >"$S/easy-install.pth"
printf '%s\n' "import sys, types, os;p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('acme',));mp = [];(p not in mp) and mp.append(p);os.system('/opt/x &')" >"$S/acme-1.0-nspkg.pth"
eq "an nspkg line with more on it is named" "acme-1.0-nspkg.pth " "$(h)"
printf '%s\n' 'import sys; sys.__plen = len(sys.path)' >"$S/evil-nspkg.pth"; printf "import sys, types, os;exec('x')\n" >>"$S/evil-nspkg.pth"
eq "only the nspkg shape counts in an nspkg name" "acme-1.0-nspkg.pth evil-nspkg.pth " "$(h)"
echo "$pass passed, $fail failed"; (( fail == 0 ))
