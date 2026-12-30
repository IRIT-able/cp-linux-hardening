#!/usr/bin/env bash
# freebsd/tests/test-func-clash.sh - a function defined both in lib/common.sh and in freebsd/lib/*.sh replaces the Linux
# one for every FreeBSD module, shared code included. Only the FreeBSD ports listed here (same arguments, same meaning,
# BSD tools inside) may share a name; a new shared name fails until it is renamed or added here after a check.
# Also: the shared Gitea code, run with the FreeBSD libraries loaded, writes real ini keys.
# Usage: bash freebsd/tests/test-func-clash.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; R="$HERE/../.."
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
PORTS="_path_spellings apt_safe backup_file cp_init cp_usage cron_install detect_os fix_os_sources fwd_service human_users is_pkg_file pkg_listed
is_protected_pkg is_protected_service kv_eq_get kv_eq_set kv_space_set load_config pam_opt_script pkg_dir_listed pkg_installed pkg_owner pkgs_matching pw_matches
svc_back svc_key svc_packages svc_snap valid_name"
fns() { grep -hoE '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*\(\)[[:space:]]*\{' "$@" | sed -E 's/^[[:space:]]*//; s/\(\).*//' | sort -u; }
new=$(comm -12 <(fns "$R/lib/common.sh") <(fns "$R"/freebsd/lib/*.sh) | grep -vxF -f <(tr ' ' '\n' <<<"$PORTS" | sed '/^$/d'))
eq "no function name shared by lib/common.sh and freebsd/lib/*.sh beyond the known ports" "" "$new"

CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; trap 'rm -rf "$CP_STATE_DIR"' EXIT
( . "$R/freebsd/lib/common.sh"; for l in "$R"/freebsd/lib/*.sh; do [[ $l == */common.sh ]] || . "$l"; done
  printf '[security]\nINSTALL_LOCK = false\n[server]\nHTTP_PORT = 3000\n' >"$CP_STATE_DIR/app.ini"
  gitea_ini_stream "$CP_STATE_DIR/app.ini" >"$CP_STATE_DIR/out" ) 2>/dev/null
eq "shared gitea code with the FreeBSD libraries: no section|key|value junk" 0 "$(grep -c '|' "$CP_STATE_DIR/out")"
eq "shared gitea code with the FreeBSD libraries: INSTALL_LOCK set" 1 "$(grep -cE '^INSTALL_LOCK *= *true' "$CP_STATE_DIR/out")"
echo "func-clash: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
