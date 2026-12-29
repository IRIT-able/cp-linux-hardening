#!/usr/bin/env bash
# The player's own account (lib/self-user.sh): a CURRENT_USER left at the example's name, empty, or naming no
# administrator made 10-users.sh refuse every account change for the whole run. The account that started the scripts
# stands in when it is an administrator of the README; when it is not, run-all.sh --apply stops at the start and says
# why. Part 1 runs anywhere; part 2 needs root and runs in a container (tests/run-tests.sh).
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
has() { if grep -qF -- "$1" <<<"$2"; then echo yes; else echo no; fi; }

# ---------- part 1: the choice itself, with made-up accounts ----------
(
  # shellcheck source=../../lib/self-user.sh
  . "$REPO/lib/self-user.sh"
  id() { case $1 in tamsin|bob|root) return 0 ;; *) return 1 ;; esac; }
  AUTHORIZED_ADMINS=(tamsin perry); AUTHORIZED_USERS=(bob); GROUP_ADD=(); NEW_USERS=()
  pick() { self_pick "$1" "$2"; printf '%s|%s|%s' "$SELF_USER" "${SELF_NOTE:+note}" "${SELF_BAD:+bad}"; }
  eq "placeholder, good INVOKER: INVOKER stands in" "tamsin|note|" "$(pick perry tamsin)"
  self_pick perry tamsin; eq "... and the line says why" yes "$(has "'perry' names no account on this machine" "$SELF_NOTE")"
  eq "placeholder, INVOKER not an admin: stop" "perry||bad" "$(pick perry bob)"
  self_pick perry bob; eq "... naming both" yes "$(has "(bob) 'bob' is not in AUTHORIZED_ADMINS" "$SELF_BAD")"
  eq "empty CURRENT_USER, good INVOKER" "tamsin|note|" "$(pick "" tamsin)"
  self_pick "" tamsin; eq "... the line says it was empty" yes "$(has "CURRENT_USER is empty" "$SELF_NOTE")"
  eq "right value: nothing changes" "tamsin||" "$(pick tamsin bob)"
  eq "right value, root shell: nothing changes" "tamsin||" "$(pick tamsin root)"
  eq "placeholder in a root shell without SUDO_USER: stop" "perry||bad" "$(pick perry root)"
  self_pick perry root; eq "... and the root shell is named" yes "$(has "SUDO_USER is not set" "$SELF_BAD")"
  eq "CURRENT_USER an ordinary user, good INVOKER" "tamsin|note|" "$(pick bob tamsin)"
  eq "CURRENT_USER root, good INVOKER" "tamsin|note|" "$(pick root tamsin)"
  AUTHORIZED_ADMINS=(); eq "no lists at all: not judged here" "perry||" "$(pick perry bob)"
  # the example's names
  ex=$(mktemp); printf '%s\n' 'AUTHORIZED_ADMINS=(perry carlos)' 'AUTHORIZED_USERS=(jaimie mariya)' 'CURRENT_USER="perry"' 'GROUP_ADD=("mariya:pioneers")' >"$ex"
  CURRENT_USER=perry; AUTHORIZED_ADMINS=(tamsin perry); AUTHORIZED_USERS=(bob jaimie newcomer); GROUP_ADD=("mariya:crew"); NEW_USERS=()
  eq "example names left, no account here" "perry jaimie mariya" "$(self_example_left "$ex" | paste -sd' ' -)"
  NEW_USERS=("jaimie:standard"); eq "a new account of the README is not the example's" "perry mariya" "$(self_example_left "$ex" | paste -sd' ' -)"
  CURRENT_USER=tamsin; AUTHORIZED_ADMINS=(tamsin); AUTHORIZED_USERS=(bob); GROUP_ADD=()
  eq "a filled-in config: nothing" "" "$(self_example_left "$ex")"
  eq "no example file: nothing" "" "$(self_example_left /nonexistent)"
  rm -f "$ex"
  echo "P $pass $fail"
) >"${TMPDIR:-/tmp}/self-user.$$" 2>&1
r=$(tail -1 "${TMPDIR:-/tmp}/self-user.$$"); grep -v '^P ' "${TMPDIR:-/tmp}/self-user.$$"; rm -f "${TMPDIR:-/tmp}/self-user.$$"
read -r _ p f <<<"$r"; pass=$((pass + ${p:-0})); fail=$((fail + ${f:-1}))

# ---------- part 2: the real 10-users.sh and run-all.sh ----------
if (( EUID != 0 )) || [[ ${CP_TEST_SANDBOX:-} != 1 ]]; then
  echo "self-user part 2: needs root in a container (CP_TEST_SANDBOX=1) - tests/run-tests.sh runs it there"
  echo "$pass passed, $fail failed"; (( fail == 0 )); exit
fi
P='Str0ng-Harbor-41!'
for u in qaboss qaann qaintr; do useradd -m -s /bin/bash $u; echo "$u:$P" | chpasswd; done
getent group sudo >/dev/null && usermod -aG sudo qaboss
W=$(mktemp -d); cp -r "$REPO/." "$W/"; export CP_STATE_DIR="$W/state"; mkdir "$CP_STATE_DIR"
conf() { cp "$REPO/config.conf.example" "$W/config.conf"
  printf '%s\n' 'AUTHORIZED_ADMINS=(qaboss); AUTHORIZED_USERS=(qaann); GROUP_ADD=(); SET_PASSWORDS=(); FORCE_PW_CHANGE=(); NEW_USERS=()' \
    'FORENSICS_DONE="yes"; REQUIRED_SERVICES=()' "CURRENT_USER=\"$1\"" >>"$W/config.conf"; chmod 600 "$W/config.conf"; }

# a: the placeholder, started by sudo from an administrator: the account steps go on, with that account as the player's
conf perry
out=$(cd "$W" && SUDO_USER=qaboss CP_ASSUME_YES=1 CP_TS=a bash ./10-users.sh --apply 2>&1 </dev/null)
eq "placeholder + admin INVOKER: the intruder goes" no "$(id qaintr >/dev/null 2>&1 && echo yes || echo no)"
eq "... the player's account stays" yes "$(id qaboss >/dev/null 2>&1 && echo yes || echo no)"
eq "... qaboss keeps sudo" yes "$(id -nG qaboss | tr ' ' '\n' | grep -qx sudo && echo yes || echo no)"
eq "... and the red line names the stand-in" yes "$(has "the scripts go on with qaboss" "$out")"
eq "... at the start and again in the summary" 2 "$(grep -c "the scripts go on with qaboss" <<<"$out")"
eq "... no 'no user changes' refusal" no "$(has "no user changes will be made" "$out")"
useradd -m -s /bin/bash qaintr; echo "qaintr:$P" | chpasswd

# b: the placeholder in a root shell without sudo: run-all.sh --apply stops before anything, with its own status
conf perry
out=$(cd "$W" && env -u SUDO_USER CP_ASSUME_YES=1 CP_TS=b bash ./run-all.sh --apply 10 2>&1 <<<"APPLY"); rc=$?
eq "bad INVOKER: --apply stops with status 3" 3 "$rc"
eq "... before the APPLY question" no "$(has "Type APPLY" "$out")"
eq "... the intruder is still there" yes "$(id qaintr >/dev/null 2>&1 && echo yes || echo no)"
eq "... and it says which name, in which list" yes "$(has "'perry' names no account on this machine" "$out")"
eq "... the example's name is reported" yes "$(has "still the example's" "$out")"

# c: the same with --audit goes on and flags it
out=$(cd "$W" && env -u SUDO_USER CP_TS=c bash ./run-all.sh --audit 10 2>&1 </dev/null); rc=$?
eq "bad INVOKER, --audit: goes on" 0 "$rc"
eq "... and flags it" yes "$(has "'perry' names no account on this machine" "$out")"
eq "... 10-users.sh ran" yes "$(has "summary for 10-users.sh" "$out")"

# d: run-all.sh with the placeholder and a good INVOKER: said at the start and in the final lines, the run goes on
conf perry
out=$(cd "$W" && SUDO_USER=qaboss CP_TS=d bash ./run-all.sh --apply 10 2>&1 <<<"APPLY"); rc=$?
eq "good INVOKER under run-all: goes on" 0 "$rc"
eq "... the intruder goes" no "$(id qaintr >/dev/null 2>&1 && echo yes || echo no)"
eq "... the line is said at the start and at the end (and once by 10-users.sh)" 3 "$(grep -c "the scripts go on with qaboss" <<<"$out")"
useradd -m -s /bin/bash qaintr; echo "qaintr:$P" | chpasswd

# e: the right value: nothing new is said and nothing stops
conf qaboss
out=$(cd "$W" && SUDO_USER=qaboss CP_TS=e bash ./run-all.sh --audit 10 2>&1 </dev/null); rc=$?
eq "right value: status 0" 0 "$rc"
eq "... no stand-in line" no "$(has "the scripts go on with" "$out")"
eq "... no example line" no "$(has "still the example's" "$out")"
out=$(cd "$W" && env -u SUDO_USER CP_TS=f bash ./run-all.sh --audit 10 2>&1 </dev/null)
eq "right value from a root shell: no stop line" no "$(has "SUDO_USER is not set" "$out")"

echo "$pass passed, $fail failed"; (( fail == 0 ))
