#!/usr/bin/env bash
# freebsd/tests/test-config-names.sh - load_config (freebsd/lib/common.sh): user names FreeBSD allows, a name in the wrong case, lists
# written as one string or with commas, and a config saved by a Windows editor or with a bracket that is not closed.
# Offline, on sample files. Usage: bash freebsd/tests/test-config-names.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CP_STATE_DIR=$(mktemp -d); export CP_STATE_DIR; T=$CP_STATE_DIR
trap 'rm -rf "$T"' EXIT
. "$HERE/../lib/common.sh"
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
file_owner() { echo root; }; file_mode() { echo 600; }
MASTER_PASSWD=$T/mp; printf 'root:*:0:0::0:0:x:/root:/bin/sh\nJSmith:*:1001:1001::0:0:x:/home/JSmith:/bin/sh\ndagny:*:1002:1002::0:0:x:/home/dagny:/bin/sh\n2ndshift:*:1003:1003::0:0:x:/home/2ndshift:/bin/sh\n' >"$MASTER_PASSWD"
CP_CONFIG=$T/config.conf
load() { ( MODE=$1; printf '%s\n' "$2" >"$CP_CONFIG"; : >"$CP_LOG"; load_config >"$T/out" 2>&1; echo go ) || true; }
eq "names with a capital or a leading digit" go "$(load apply 'AUTHORIZED_USERS=(dagny JSmith 2ndshift)')"
eq "Dagny for the account dagny stops" "" "$(load apply 'AUTHORIZED_USERS=(Dagny JSmith)')"
eq "jsmith for the account JSmith stops" "" "$(load apply 'AUTHORIZED_USERS=(dagny jsmith)')"
eq "it names the account" 1 "$(grep -c "'JSmith' has" "$T/out")"
eq "a name with no account goes on (10-users.sh reports it)" go "$(load apply 'AUTHORIZED_USERS=(dagny newhire)')"
eq "a comma still stops" "" "$(load apply 'AUTHORIZED_USERS=(dagny, JSmith)')"
eq "correct lists" go "$(load apply 'REQUIRED_SERVICES=(sshd apache24); REQUIRED_PACKAGES=("py3*-scapy")')"
eq "an empty string is an empty list" go "$(load apply 'REQUIRED_SERVICES=""')"
# What must stay is split into its entries (config_tidy, lib/common.sh); a list of what goes is not guessed at.
val() { ( MODE=apply; printf '%s\n' "$2" >"$CP_CONFIG"; : >"$CP_LOG"; load_config >"$T/out" 2>&1; declare -n v=$1; echo "${v[*]/%/;}" ) || true; }
eq "services as one string are two services" "sshd; apache24;" "$(val REQUIRED_SERVICES 'REQUIRED_SERVICES="sshd apache24"')"
eq "services with commas" "sshd; apache24;" "$(val REQUIRED_SERVICES 'REQUIRED_SERVICES=(sshd, apache24,)')"
eq "packages with commas" "nginx; redis;" "$(val INSTALL_PACKAGES 'INSTALL_PACKAGES=(nginx,redis)')"
eq "services to switch off with a comma stop an apply run" "" "$(load apply 'DISABLE_SERVICES=(rwho, ntalk)')"
eq "an audit goes on" go "$(load audit 'DISABLE_SERVICES="rwho ntalk"')"
eq "and says so" 1 "$(grep -c "DISABLE_SERVICES holds 'rwho ntalk'" "$T/out")"
eq "Windows line endings" "sshd; vsftpd;" "$(val REQUIRED_SERVICES $'AUTHORIZED_USERS=(dagny\r\n 2ndshift)\r\nREQUIRED_SERVICES=(sshd vsftpd)\r')"
eq "a byte order mark in front of the first line" "sshd;" "$(val REQUIRED_SERVICES $'\xef\xbb\xbfREQUIRED_SERVICES=(sshd)')"
eq "a bracket that is not closed stops the run" "" "$(load apply $'AUTHORIZED_ADMINS=(dagny\nAUTHORIZED_USERS=(2ndshift)\nREQUIRED_SERVICES=(sshd)')"
eq "a quote that is not closed stops the run" "" "$(load apply $'CURRENT_USER="dagny\nREQUIRED_SERVICES=(sshd)')"
eq "no copy of the config is left" 0 "$(find "${TMPDIR:-/tmp}" -maxdepth 1 -type f -newer "$HERE/test-config-names.sh" -name 'tmp.*' -exec grep -l CP_CONFIG_END {} + 2>/dev/null | wc -l)"

# cp_init: people start at 1000 whatever a planted pw.conf says, and new files can be read by the programs they are for
um() { ( printf '%s\n' "$1" >"$T/pw.conf"; PW_CONF=$T/pw.conf; umask 077; printf 'CURRENT_USER=dagny\n' >"$CP_CONFIG"; chmod 600 "$CP_CONFIG"; export CP_ALLOW_NON_FREEBSD=1
  cp_init TEST --audit >/dev/null 2>&1; echo "$UID_MIN $(umask)" ); }
if (( EUID == 0 )); then
  eq "minuid 500" "1000 0022" "$(um 'minuid = 500')"; eq "minuid=2000" "2000 0022" "$(um 'minuid="2000"')"; eq "no minuid" "1000 0022" "$(um 'home = /home')"
fi

printf '\nconfig-names: %d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
