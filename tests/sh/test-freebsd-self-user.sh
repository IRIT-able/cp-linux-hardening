#!/usr/bin/env bash
# freebsd/10-users.sh and freebsd/run-all.sh on a stand-in FreeBSD (freebsd/tests/standin.bash) with CURRENT_USER left at
# the example's name: an administrator who started the scripts with sudo stands in for it; from a root shell without
# sudo or doas, --apply stops at the start and --audit goes on and says why.
if (( EUID != 0 )); then echo "freebsd-self-user: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "freebsd-self-user: only in a container"; exit 0; fi
command -v visudo >/dev/null || { echo "SKIP freebsd-self-user: no visudo"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /root/qa.XXXXXX)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
# shellcheck source=../../freebsd/tests/standin.bash
. "$REPO/freebsd/tests/standin.bash"
bsd_standin; H=$(bsd_hash plain-17)
has() { grep -q "^$1:" /etc/master.passwd && echo there || echo gone; }
said() { grep -c -- "$1" "$W/out"; }
# as bsd_run, with SUDO_USER as the caller gives it
run_as() { local who=$1; shift; rm -rf "$W/state"; mkdir -p "$W/state"
  ( cd "$W/r/freebsd" && env -u SUDO_USER ${who:+SUDO_USER=$who} CP_STATE_DIR="$W/state" CP_ALLOW_NON_FREEBSD=1 CP_ASSUME_YES=1 CP_TS=t timeout 120 bash "$@" <<<"APPLY" >"$W/out" 2>&1 )
  local rc=$?; sed 's/\x1b\[[0-9;]*m//g' -i "$W/out"; return $rc; }
accounts() { bsd_accounts "anna:$H:1001:1001::0:0:Anna:/home/anna:/bin/sh" "bert:$H:1002:1002::0:0:Bert:/home/bert:/bin/sh" "qamole:$H:1010:1010::0:0:Mole:/home/qamole:/bin/sh"; }
conf() { bsd_config 'AUTHORIZED_ADMINS=(anna)' 'AUTHORIZED_USERS=(bert)' "CURRENT_USER=\"$1\"" 'REQUIRED_SERVICES=(sshd)'; }

# the example's own name (no such account here), started with sudo by the administrator anna
accounts; conf wren
run_as anna ./10-users.sh --apply
eq "placeholder + admin caller: the intruder goes" gone "$(has qamole)"
eq "... anna stays" there "$(has anna)"
eq "... and the line names anna, at the start and in the summary" 2 "$(said "the scripts go on with anna")"
eq "... no refusal of all user changes" 0 "$(said "no user changes will be made")"

# the same from a root shell without sudo: run-all.sh --apply stops with status 3 before anything
accounts; conf wren
run_as "" ./run-all.sh --apply 10; rc=$?
eq "root shell: --apply stops with status 3" 3 "$rc"
eq "... the intruder is still there" there "$(has qamole)"
eq "... it names the name and why" 1 "$(said "'wren' names no account on this machine")"
eq "... and that SUDO_USER is not set" 1 "$(said "SUDO_USER is not set")"
eq "... the example's value is reported" 1 "$(said "still the example's")"
run_as "" ./run-all.sh --audit 10; rc=$?
eq "root shell, --audit: goes on" 0 "$rc"
eq "... and flags it" 1 "$(said "'wren' names no account on this machine")"

# the right value: nothing new
accounts; conf anna
run_as anna ./run-all.sh --audit 10
eq "right value: no stand-in line" 0 "$(said "the scripts go on with")"
eq "... no example line" 0 "$(said "still the example's")"

(( fail )) && [[ -n ${QA_SHOW:-} ]] && cat "$W/out"
echo "freebsd-self-user: $pass passed, $fail failed"; (( fail == 0 ))
