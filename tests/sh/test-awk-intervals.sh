#!/usr/bin/env bash
# No awk program in the scripts uses a regex count such as [0-7]{3}: Debian 12's mawk (1.3.4 20200120) does not
# support them, so the pattern silently never matches there. Write the class out ([0-7][0-7][0-7]) instead.
# Then, where that mawk is installed, the UMask rule of opendkim_stream is run with it.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0; fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
hits=$(cd "$REPO" && python3 -I - <<'PY'
import re, subprocess
files = [f for f in subprocess.run(["git", "ls-files", "*.sh"], capture_output=True, text=True).stdout.split()
         if not f.startswith(("tests/", "windows/"))] if subprocess.run(["git", "rev-parse"], capture_output=True).returncode == 0 \
        else __import__("glob").glob("**/*.sh", recursive=True)
body = re.compile(r"(?:^|[\s;|(&])(?:g|m|n)?awk\b[^'\n]*'([^']*)'", re.S)
count = re.compile(r"[\])a-zA-Z0-9.*]\{[0-9]+(,[0-9]*)?\}")
for f in files:
    if f.startswith(("tests/", "windows/")): continue
    t = open(f, encoding="utf-8", errors="replace").read()
    for m in body.finditer(t):
        for c in count.finditer(m.group(1)):
            line = t.count("\n", 0, m.start(1) + c.start()) + 1
            print(f"{f}:{line}: {c.group(0)}")
PY
)
eq "no regex count in an awk program" "" "$hits"
if command -v mawk >/dev/null && mawk -W version 2>&1 | grep -q 20200120; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
  mkdir "$T/bin"; ln -s "$(command -v mawk)" "$T/bin/awk"
  printf 'UserID root\nUMask 000\nSocket inet:8891\n' >"$T/od.conf"
  out=$(PATH="$T/bin:$PATH" bash -c 'source "$1/lib/common.sh" >/dev/null 2>&1; opendkim_stream "$2" opendkim ""' _ "$REPO" "$T/od.conf")
  eq "mawk 20200120: UMask 000 becomes 007" 1 "$(grep -cx 'UMask 007' <<<"$out")"
else echo "SKIP mawk 20200120 run (not installed)"; fi
echo "awk-intervals: $pass passed, $fail failed"; (( fail == 0 ))
