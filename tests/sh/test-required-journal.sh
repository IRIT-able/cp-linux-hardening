#!/usr/bin/env bash
# Offline: the required-services step of 50-services.sh (helpers in lib/common.sh) prints a unit's last journal lines when the unit was not
# running before the step and again when it still does not start (systemctl and journalctl are stubs).
#   Run: bash tests/sh/test-required-journal.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
run() { # state-of-qadaemon -> output of the step
  QA_STATE=$1 bash -c '
    svc_key() { echo "$1"; }
    info() { echo "INFO $*"; }; ok() { echo "OK $*"; }; report() { echo "REPORT $*"; }; section() { :; }
    fix() { local m=$1; shift; echo "FIX $m"; "$@"; }; is_apply() { return 0; }; CP_LOG=/dev/null
    systemctl() {
      case "$1 $2" in
        "cat qadaemon.service") return 0 ;;
        "is-active qadaemon") echo "$QA_STATE"; [[ $QA_STATE == active ]] ;;
        "is-active --quiet") [[ $QA_STATE == active ]] ;;
        "is-enabled qadaemon") echo enabled ;;
        "enable qadaemon"|"reset-failed qadaemon") return 0 ;;
        "start qadaemon") [[ $QA_STATE == failed ]] && return 1; QA_STATE=active; return 0 ;;
        *) return 1 ;;
      esac
    }
    journalctl() { printf "2026-02-01T10:00:00 host qadaemon[42]: Failed to open socket: Permission denied\n2026-02-01T10:00:00 host systemd[1]: qadaemon.service: Failed\n"; }
    REQUIRED_SERVICES=(qadaemon)
    eval "$(sed -n "/^unit_exists() {/,/^resolve_unit() {/p" "$1" | sed "\$d")"
    eval "$(sed -n "/^resolve_unit() {/,/^}/p" "$1")"
    eval "$(sed -n "/^svc_up() {/,/^# A required service that is not running/p" "$1")"
    eval "$(sed -n "/^unit_journal() {/,/^}/p" "$1")"
    eval "$(sed -n "/^# ---------- required services ----------/,/^# ---------- software the README/p" "$0" | sed "\$d")"
  ' "$REPO/50-services.sh" "$REPO/lib/common.sh"
}
out=$(run active)
eq "running service: no journal" 0 "$(grep -c 'journal lines' <<<"$out")"
out=$(run inactive)
eq "stopped service that starts: journal once, before" 1 "$(grep -c 'last 15 journal lines (it was inactive before this step)' <<<"$out")"
eq "the journal line itself is shown" 1 "$(grep -c '      | .*Failed to open socket' <<<"$out")"
out=$(run failed)
eq "failed service that will not start: journal before and after" 2 "$(grep -c 'last 15 journal lines' <<<"$out")"
eq "after-start notice" 1 "$(grep -c 'still not running after the start' <<<"$out")"
echo "required-journal: $pass passed, $fail failed"; (( fail == 0 ))
