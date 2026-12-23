#!/bin/sh
# FreeBSD keeps bash, sudo and python3 in /usr/local/bin, which a short PATH (PATH=/usr/bin:/bin) lacks: the next
# two lines are plain sh, so the script still starts there, and then go on in bash.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:$PATH; export PATH
{ [ -n "${BASH_VERSION:-}" ] && ! shopt -oq posix; } 2>/dev/null || exec bash "$0" "$@"
# freebsd/run-all.sh - menu and batch runner for the FreeBSD hardening modules.
#   sudo ./run-all.sh                 interactive menu
#   sudo ./run-all.sh --audit         audit with every module
#   sudo ./run-all.sh --apply         apply with every module (asks you to type APPLY; reads it from stdin)
#   sudo ./run-all.sh --audit 10 30   only modules 10 and 30
# CP_ASSUME_YES=1 answers yes to the per-item questions (not to APPLY, and not to the strict ones).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export CP_TS="${CP_TS:-$(date +%Y%m%d-%H%M%S)}"   # one log file and one backup folder for the whole run
B=$'\e[1m'; RED=$'\e[31m'; YEL=$'\e[33m'; R=$'\e[0m'; [[ -t 1 ]] || { B=""; RED=""; YEL=""; R=""; }

if (( EUID != 0 )); then echo "Run as root:  sudo $0 $*"; exit 1; fi
if [[ $(uname -s) != FreeBSD && ${CP_ALLOW_NON_FREEBSD:-0} != 1 ]]; then echo "This is the FreeBSD runner; use ../run-all.sh on Linux."; exit 1; fi

MODULES=()
for f in "$HERE"/[0-9]*-*.sh; do [[ -f $f ]] && MODULES+=("$(basename "$f")"); done
mapfile -t MODULES < <(printf '%s\n' "${MODULES[@]}" | sort -n)
describe() {
  case $1 in
    10-*) echo "users, hidden/UID 0 accounts, wheel, sudoers and doas" ;;
    20-*) echo "login.conf, pam_passwdqc, nullok, expiry, weak passwords" ;;
    30-*) echo "SSH server settings" ;;
    40-*) echo "pf (or ipfw) firewall" ;;
    50-*) echo "required services, installs, rc.conf daemons, syslogd, sendmail, inetd" ;;
    60-*) echo "prohibited packages, games category, hand-installed software" ;;
    70-*) echo "prohibited media files" ;;
    80-*) echo "permissions, world-writable, SUID/SGID, chflags" ;;
    90-*) echo "sysctl, loader.conf and rc.conf security settings" ;;
    100-*) echo "backdoors: cron, rc.d, rc.local, shell rc files, listeners, kernel modules" ;;
    110-*) echo "LightDM, browsers, apache/nginx/php/vsftpd/samba/mysql configs" ;;
    120-*) echo "periodic security reports, freebsd-update, pkg upgrade (slow; last)" ;;
  esac
}

STATE_DIR=${CP_STATE_DIR:-/root}
run_modules() { # mode, module numbers... (none = all)
  local mode=$1 m num; shift
  if [[ $mode == apply ]]; then
    cat <<EOF
${RED}${B}
  APPLY MODE - this changes the system.
   1. Is there a VM snapshot (practice) or have you read the audit output (competition)?
   2. Is freebsd/config.conf filled in from THIS round's README?
   3. Open a second terminal now and run:  sudo -i     Leave it open until login and sudo are tested.
${R}
EOF
    grep -q '^FORENSICS_DONE="yes"' "${CP_CONFIG:-$HERE/config.conf}" 2>/dev/null ||
      echo "${YEL}  FORENSICS_DONE is not \"yes\": users, media, packages and listeners will NOT be removed this run.${R}"
    local a; read -r -p "  Type APPLY to continue: " a
    [[ $a == APPLY ]] || { echo "  cancelled"; return 1; }
  fi
  for m in "${MODULES[@]}"; do
    num=${m%%-*}
    if (( $# )) && ! printf '%s\n' "$@" | grep -qx "$num"; then continue; fi
    bash "$HERE/$m" "--$mode" </dev/null || echo "${RED}module $m exited with an error${R}"
  done
  echo
  echo "${B}Log: $STATE_DIR/cp-log-$CP_TS.txt${R}"
  [[ -d $STATE_DIR/cp-backup/$CP_TS ]] && echo "${B}Backups: $STATE_DIR/cp-backup/$CP_TS${R}"
  [[ -s $STATE_DIR/cp-state/generated-passwords.txt ]] && echo "${B}Generated passwords: $STATE_DIR/cp-state/generated-passwords.txt${R}"
  echo "Findings marked REPORT need a person:  grep REPORT $STATE_DIR/cp-log-$CP_TS.txt"
}

# ---------- non-interactive ----------
if (( $# )); then
  case $1 in
    --audit) shift; run_modules audit "$@"; exit ;;
    --apply) shift; run_modules apply "$@"; exit ;;
    *) sed -n '2,7p' "$0"; exit 2 ;;
  esac
fi

# ---------- menu ----------
while true; do
  echo
  echo "${B}CyberPatriot FreeBSD hardening${R}   config: ${CP_CONFIG:-$HERE/config.conf}$([[ -f ${CP_CONFIG:-$HERE/config.conf} ]] || echo "  ${RED}(MISSING - copy config.conf.example)${R}")"
  for m in "${MODULES[@]}"; do printf '   %-4s %-24s %s\n' "${m%%-*}" "$m" "$(describe "$m")"; done
  cat <<EOF

   1) Audit everything            (changes nothing - start here)
   2) Audit selected modules
   3) Apply everything
   4) Apply selected modules
   5) Full read-only audit         (full-audit.sh; 10-20 minutes)
   6) Show findings that need a person (from this session's log)
   q) Quit
EOF
  read -r -p "Choice: " c
  case $c in
    1) run_modules audit ;;
    2) read -r -p "Module numbers, space separated (e.g. 10 30 40): " -a sel; (( ${#sel[@]} )) && run_modules audit "${sel[@]}" ;;
    3) run_modules apply ;;
    4) read -r -p "Module numbers, space separated (e.g. 10 30 40): " -a sel; (( ${#sel[@]} )) && run_modules apply "${sel[@]}" ;;
    5) bash "$HERE/full-audit.sh" ;;
    6) grep -E 'REPORT|ERROR' "$STATE_DIR/cp-log-$CP_TS.txt" 2>/dev/null || echo "nothing logged yet" ;;
    q|Q) exit 0 ;;
  esac
done
