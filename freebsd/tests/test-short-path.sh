#!/usr/bin/env bash
# The entry scripts a student starts by hand must start with a short PATH too. On FreeBSD bash, sudo and python3 are in
# /usr/local/bin, which PATH=/usr/bin:/bin lacks; "#!/usr/bin/env bash" then fails before any line of the script runs.
# Here the scripts run with a PATH that holds none of them; they must reach their own first check (not root, or not
# FreeBSD) instead of dying in the kernel's #! line with "No such file or directory" (exit 127).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; REPO="$(cd "$HERE/../.." && pwd)"
pass=0; fail=0
ok() { echo "PASS  $1"; pass=$((pass + 1)); }
no() { echo "FAIL  $1"; fail=$((fail + 1)); }
run_short() { # script args... : run it as a user would type ./script, with a PATH that has no bash or python3
  env -i HOME=/nonexistent PATH=/nonexistent CP_ALLOW_NON_FREEBSD=0 "$@" 2>&1; echo "rc=$?"
}
# The checks need a normal user (as root the scripts would really run). In a root container, run again as nobody.
if (( EUID == 0 )); then
  if command -v setpriv >/dev/null && setpriv --reuid=65534 --regid=65534 --clear-groups test -r "$REPO/freebsd/run-all.sh" 2>/dev/null
  then exec setpriv --reuid=65534 --regid=65534 --clear-groups bash "$HERE/test-short-path.sh"; fi
  echo "SKIP  test-short-path.sh: running as root and cannot switch to nobody"; exit 0
fi
for s in freebsd/run-all.sh freebsd/full-audit.sh; do
  out=$(cd "$REPO" && run_short "./$s" --audit)
  if [[ $out == *"rc=127"* || $out == *"No such file"* ]]; then no "$s starts with a short PATH: $out"
  elif [[ $out == *"Run as root"* || $out == *"FreeBSD"* ]]; then ok "$s starts with a short PATH and reaches its own checks"
  else no "$s with a short PATH: unexpected output: $out"; fi
  [[ $(head -1 "$REPO/$s") == '#!/bin/sh' ]] && ok "$s starts with #!/bin/sh" || no "$s: first line is not #!/bin/sh"
done
if PATH=$PATH:/usr/local/bin:/usr/bin:/bin command -v python3 >/dev/null; then
  out=$(cd "$REPO" && run_short ./forensics-answer.py)
  if [[ $out == *"rc=127"* || $out == *"No such file"* ]]; then no "forensics-answer.py starts with a short PATH: $out"
  elif [[ $out == *root* ]]; then ok "forensics-answer.py starts with a short PATH and reaches its root check"
  else no "forensics-answer.py with a short PATH: unexpected output: $out"; fi
  # The sh line must stay harmless to Python: compiling and running it with python3 directly gives the same root check.
  out=$(cd "$REPO" && python3 -I -B ./forensics-answer.py 2>&1); [[ $out == *root* ]] && ok "python3 forensics-answer.py still runs" || no "python3 forensics-answer.py: $out"
else echo "SKIP  forensics-answer.py: no python3 on this machine"; fi
# Started from bash (bash ./run-all.sh), the sh lines must not start a second bash.
out=$(cd "$REPO" && env -i PATH=/usr/bin:/bin bash -c 'exec() { echo "EXEC $*"; }; . ./freebsd/run-all.sh --audit' 2>&1)
[[ $out != *EXEC* ]] && ok "under bash the preamble does not exec again" || no "under bash the preamble execs again: $out"
echo; echo "short-path: $pass passed, $fail failed"; (( fail == 0 ))
