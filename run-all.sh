#!/usr/bin/env bash
# run-all.sh - menu and batch runner for the hardening modules.
#   sudo ./run-all.sh                 interactive menu
#   sudo ./run-all.sh --audit         audit with every module
#   sudo ./run-all.sh --apply         apply with every module (asks for confirmation)
#   sudo ./run-all.sh --audit 10 30   only modules 10 and 30 (10,30 works too)
#   --config FILE                     another config file, with any of these (default: config.conf in this folder)
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export CP_TS="${CP_TS:-$(date +%Y%m%d-%H%M%S)}"   # one log file and one backup folder for the whole run
B=$'\e[1m'; RED=$'\e[31m'; YEL=$'\e[33m'; R=$'\e[0m'; [[ -t 1 ]] || { B=""; RED=""; YEL=""; R=""; }

if (( EUID != 0 )); then echo "Run as root:  sudo $0 $*"; exit 1; fi
export CP_RUNALL=1   # the modules leave the CURRENT_USER line to 10-users.sh and to this runner

mapfile -t MODULES < <(find "$HERE" -maxdepth 1 -name '[0-9]*-*.sh' -printf '%f\n' | sort -n)
describe() {
  case $1 in
    10-*) echo "users, groups, administrators, sudoers report" ;;
    20-*) echo "lockout, null passwords, length/history, ageing, password changes" ;;
    30-*) echo "SSH server settings" ;;
    40-*) echo "UFW firewall" ;;
    50-*) echo "required services, installs, unneeded services" ;;
    60-*) echo "prohibited software" ;;
    70-*) echo "prohibited media files" ;;
    80-*) echo "permissions, world-writable files, SUID report" ;;
    90-*) echo "sysctl kernel settings" ;;
    100-*) echo "backdoors and persistence (mostly report)" ;;
    110-*) echo "display manager, browser, app configs (report)" ;;
    120-*) echo "update settings and installing updates (slow; last)" ;;
  esac
}

# pick_modules WORDS...: PICK = the module numbers in them; status 1 with a message for a word that is none. A mistyped
# one matched no module: nothing ran, and it looked like a finished run.
pick_modules() {
  local w m bad=0; PICK=()
  for w in $(tr ',' ' ' <<<"$*"); do
    for m in "${MODULES[@]}"; do [[ ${m%%-*} == "$w" || $m == "$w" ]] && { PICK+=("${m%%-*}"); continue 2; }; done
    echo "${RED}no module '$w'${R} - the numbers are: $(printf '%s\n' "${MODULES[@]}" | sed 's/-.*//' | tr '\n' ' ')"; bad=1
  done
  return $bad
}
# forensics_done: FORENSICS_DONE as the modules see it - any quotes, any case, the last line counts.
forensics_done() {
  local v; v=$(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?FORENSICS_DONE=//p' "${CP_CONFIG:-$HERE/config.conf}" 2>/dev/null | tail -1 | sed -E "s/[[:space:]]*(#.*)?\r?\$//; s/^[\"']//; s/[\"']\$//")
  [[ ${v,,} == yes ]]
}

# self_gate MODE: is CURRENT_USER the player's account (lib/self-user.sh)? SELF_GATE_NOTE is said again at the end.
# A wrong one made 10-users.sh refuse every account change for a whole hour; --apply now stops at once and says why
# (status 3), unless the account that started the scripts is an administrator of the README and can stand in.
SELF_GATE_NOTE=""
self_gate() {
  local mode=$1 cfg=${CP_CONFIG:-$HERE/config.conf} out line note="" bad="" left=""
  [[ -f $cfg ]] || return 0
  case $(stat -c %U "$cfg" 2>/dev/null || stat -f %Su "$cfg" 2>/dev/null) in root|"${SUDO_USER:-root}"|"${DOAS_USER:-root}") ;; *) return 0 ;; esac   # the modules refuse it
  out=$(LC_ALL=C bash -c 'set +u; . "$2" || exit 0; . "$1" >/dev/null 2>&1; self_pick "$CURRENT_USER" "$3"
    printf "N%s\nB%s\n" "$SELF_NOTE" "$SELF_BAD"; self_example_left "$4" | sed "s/^/E/"' _ "$cfg" "$HERE/lib/self-user.sh" "${SUDO_USER:-$(logname 2>/dev/null || echo root)}" "$HERE/config.conf.example" 2>/dev/null </dev/null)
  while IFS= read -r line; do
    case $line in N?*) note=${line#N} ;; B?*) bad=${line#B} ;; E?*) left+=" ${line#E}" ;; esac
  done <<<"$out"
  [[ -n $left ]] && echo "${YEL}${B}still the example's, not this README's (no such account here):${left} - check the config${R}"
  [[ -n $note ]] && { SELF_GATE_NOTE=$note; echo "${RED}${B}${note}${R}"; }
  if [[ -n $bad ]]; then
    echo "${RED}${B}${bad}${R}"
    [[ $mode == apply ]] && { echo "${RED}${B}nothing was changed: with this the account steps would refuse every change${R}"; return 3; }
  fi
  return 0
}

# config_check: the README against the config (lib/config-check.sh: read-only, a few seconds) at the start of every
# --apply. Nothing stops for it; CHECK_LINE, its result line, is said again at the end.
CHECK_LINE=""
config_check() {
  local cfg=${CP_CONFIG:-$HERE/config.conf} out
  [[ -f $cfg ]] || return 0
  case $(stat -c %U "$cfg" 2>/dev/null || stat -f %Su "$cfg" 2>/dev/null) in root|"${SUDO_USER:-root}"|"${DOAS_USER:-root}") ;; *) return 0 ;; esac   # the modules refuse it
  out=$(timeout 120 bash "$HERE/lib/config-check.sh" --config "$cfg" </dev/null 2>&1)
  printf '%s\n' "$out"
  CHECK_LINE=$(printf '%s\n' "$out" | sed 's/\x1b\[[0-9;]*m//g' | grep '^config check:' | tail -1)
}
say_check() {
  [[ -n $CHECK_LINE ]] || return 0
  if [[ $CHECK_LINE == *" 0 README sentences not covered, 0 problems" ]]; then echo "${B}${CHECK_LINE}${R}"; else echo "${RED}${B}${CHECK_LINE} - see the start of the run (or run lib/config-check.sh)${R}"; fi
}

run_modules() { # mode, module numbers... (none = all)
  local mode=$1 m num; shift
  pick_modules "$@" || { echo "nothing was run"; return 2; }
  set -- "${PICK[@]}"
  CHECK_LINE=""; [[ $mode == apply ]] && config_check
  self_gate "$mode" || return
  local fwa="${CP_STATE_DIR:-/root}/cp-state/firewall-again"; rm -f "$fwa"
  if [[ $mode == apply ]]; then
    cat <<EOF
${RED}${B}
  APPLY MODE - this changes the system.
   1. Is there a VM snapshot (practice) or have you read the audit output (competition)?
   2. Is config.conf filled in from THIS round's README?
   3. Open a second terminal now and run:  sudo -i     Leave it open until login and sudo are tested.
${R}
EOF
    forensics_done ||
      echo "${YEL}  FORENSICS_DONE is not \"yes\": users, media, packages and listeners will NOT be removed this run.${R}"
    local a; read -r -p "  Type APPLY to continue: " a
    [[ $a == APPLY ]] || { echo "  cancelled"; return 1; }
  fi
  for m in "${MODULES[@]}"; do
    num=${m%%-*}
    if (( $# )) && ! printf '%s\n' "$@" | grep -qx "$num"; then continue; fi
    # A module that dies (an unbound variable under set -u, say) skips the rest of its fixes: put an [ERROR] in
    # the log too, so a log read after the run (and the practice host's error count) shows it.
    bash "$HERE/$m" "--$mode" || {
      rc=$?
      echo "${RED}module $m exited with an error (status $rc)${R}"
      [[ -w ${CP_LOG:-/root/cp-log-$CP_TS.txt} ]] && printf '%s [RUN-ALL] [ERROR] module %s exited with status %s: its later steps did not run\n' "$(date +%T)" "$m" "$rc" >>"${CP_LOG:-/root/cp-log-$CP_TS.txt}"
    }
  done
  # A program in 110-apps-desktop.sh closed a port that 40-firewall.sh had let in for it: the firewall looks again.
  if [[ -s $fwa ]] && { (( ! $# )) || printf '%s\n' "$@" | grep -qx 40; }; then
    m=$(cd "$HERE" && ls 40-*.sh 2>/dev/null | head -1)
    echo "${B}ports closed by 110-apps-desktop.sh ($(awk '{ print $NF }' "$fwa" | sort -u | paste -sd' ' -)): $m runs again${R}"
    [[ -n $m ]] && bash "$HERE/$m" "--$mode" </dev/null
    rm -f "$fwa"
  fi
  # After every module (not for a chosen few): a required service still down gets one more start.
  (( $# )) || bash "$HERE/lib/required-last.sh" "--$mode" || true
  echo
  echo "${B}Log: /root/cp-log-$CP_TS.txt${R}"
  [[ -d /root/cp-backup/$CP_TS ]] && echo "${B}Backups: /root/cp-backup/$CP_TS${R}"
  [[ -s ${CP_STATE_DIR:-/root}/cp-state/generated-passwords.txt ]] && echo "${B}Passwords this run or an earlier one made (hand them out): ${CP_STATE_DIR:-/root}/cp-state/generated-passwords.txt${R}"
  [[ -n $SELF_GATE_NOTE ]] && echo "${RED}${B}${SELF_GATE_NOTE}${R}"
  say_check
  echo "Findings marked REPORT need a person:  grep REPORT /root/cp-log-$CP_TS.txt"
  if [[ -s /root/cp-warn-$CP_TS.txt ]]; then
    echo "${YEL}${B}Check these against the README (a service it needs may be affected):${R}"
    sed 's/^/  /' "/root/cp-warn-$CP_TS.txt"
  fi
}

# ---------- non-interactive ----------
MODE=""; WORDS=()
while (( $# )); do
  case $1 in
    --audit|--apply) [[ -z $MODE || $MODE == "${1#--}" ]] || { echo "--audit or --apply, not both"; exit 2; }; MODE=${1#--} ;;
    --config|--config=*)
      if [[ $1 == --config ]]; then shift; CP_CONFIG=${1:-}; else CP_CONFIG=${1#--config=}; fi
      [[ -f $CP_CONFIG ]] || { echo "${RED}--config: no file '$CP_CONFIG'${R}"; exit 2; }
      CP_CONFIG=$(readlink -f "$CP_CONFIG"); export CP_CONFIG ;;
    -*) sed -n '2,7p' "$0"; exit 2 ;;
    *) WORDS+=("$1") ;;
  esac
  shift
done
if [[ -n $MODE ]]; then run_modules "$MODE" "${WORDS[@]}"; exit; fi
(( ${#WORDS[@]} )) && { sed -n '2,7p' "$0"; exit 2; }

# ---------- menu ----------
while true; do
  echo
  echo "${B}CyberPatriot Linux hardening${R}   config: ${CP_CONFIG:-$HERE/config.conf}$([[ -f ${CP_CONFIG:-$HERE/config.conf} ]] || echo "  ${RED}(MISSING - copy config.conf.example)${R}")"
  for m in "${MODULES[@]}"; do printf '   %-4s %-24s %s\n' "${m%%-*}" "$m" "$(describe "$m")"; done
  cat <<EOF

   1) Audit everything            (changes nothing - start here)
   2) Audit selected modules
   3) Apply everything
   4) Apply selected modules
   5) Forensics helper list
   6) Show findings that need a person (from this session's log)
   7) Config check: the README against the config (changes nothing)
   q) Quit
EOF
  read -r -p "Choice: " c
  case $c in
    1) run_modules audit ;;
    2) read -r -p "Module numbers, space separated (e.g. 10 30 40): " -a sel; (( ${#sel[@]} )) && run_modules audit "${sel[@]}" ;;
    3) run_modules apply ;;
    4) read -r -p "Module numbers, space separated (e.g. 10 30 40): " -a sel; (( ${#sel[@]} )) && run_modules apply "${sel[@]}" ;;
    5) bash "$HERE/forensics-helpers.sh" help ;;
    6) grep -E 'REPORT|ERROR' "/root/cp-log-$CP_TS.txt" 2>/dev/null || echo "nothing logged yet" ;;
    7) read -r -p "README file (empty: look for one on a desktop): " rf; bash "$HERE/lib/config-check.sh" --config "${CP_CONFIG:-$HERE/config.conf}" ${rf:+--readme "$rf"} ;;
    q|Q) exit 0 ;;
  esac
done
