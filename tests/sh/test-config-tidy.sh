#!/usr/bin/env bash
# load_config: an account with capitals in its name is accepted, one spelled with other capitals in the config is never
# taken for an unauthorized one, a comma in a list of required services does not leave them unprotected, a config saved
# with Windows line endings is read, one with an unclosed bracket stops the run. Creates users: runs as root in a container.
if (( EUID != 0 )); then echo "config-tidy: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for u in boss amy bob JSmith Li mallory; do useradd -m $u; done; groupadd -f sudo; usermod -aG sudo boss
export CP_STATE_DIR="$T/st" CP_TS=qa SUDO_USER=boss; mkdir -p "$CP_STATE_DIR"
conf() { printf '%s\n' "$@" >"$T/config.conf"; chmod 600 "$T/config.conf"; }
# what load_config makes of the config: "status|admins|users|you|services|packages"
load() { bash -c '. "$1/lib/common.sh"; MODE=apply; CP_CONFIG=$2; CP_CAT=USERS; load_config >"$3" 2>&1 || exit 1
  printf "%s|%s|%s|%s|%s\n" "${AUTHORIZED_ADMINS[*]}" "${AUTHORIZED_USERS[*]}" "$CURRENT_USER" "${REQUIRED_SERVICES[*]}" "${REQUIRED_PACKAGES[*]}"' _ "$REPO" "$T/config.conf" "$T/log" 2>/dev/null; }
conf 'AUTHORIZED_ADMINS=(boss)' 'AUTHORIZED_USERS=(amy bob JSmith 2nd.shift)' 'CURRENT_USER=boss' 'REQUIRED_SERVICES=(vsftpd, ssh)' 'REQUIRED_PACKAGES=("firefox, perl" "lib*")'
eq "capitals accepted, commas and blanks separate entries" "boss|amy bob JSmith 2nd.shift|boss|vsftpd ssh|firefox perl lib*" "$(load)"
eq "... and it says so" 1 "$(grep -c 'REQUIRED_SERVICES read as: vsftpd ssh' "$T/log")"
conf 'AUTHORIZED_ADMINS=(Boss)' 'AUTHORIZED_USERS=(amy LI jsmith Newcomer)' 'CURRENT_USER=BOSS' 'NEW_USERS=("Newcomer:user" "AMY:user")' 'REQUIRED_SERVICES=(ssh)' 'REQUIRED_PACKAGES=()'
eq "other capitals: the account that exists" "boss|amy Li JSmith Newcomer|boss|ssh|" "$(load)"
eq "... reported" 1 "$(grep -c 'REPORT.*no account jsmith, but JSmith differs only in capitals' "$T/log")"
useradd -M jsmith; eq "an exact name is not widened to the other spelling" "boss|amy Li jsmith Newcomer|boss|ssh|" "$(load)"; userdel jsmith
for n in '"Mary Smith"' "'(you)'" '"a/b"' '-rf' 1000 "'amy,'"; do conf 'AUTHORIZED_ADMINS=(boss)' "AUTHORIZED_USERS=($n)"; eq "$n stops the run" "" "$(load)"; done
printf 'AUTHORIZED_ADMINS=(boss)\r\nAUTHORIZED_USERS=(amy bob\r\n  JSmith)\r\nCURRENT_USER="boss"\r\nREQUIRED_SERVICES=(ssh)\r\nREQUIRED_PACKAGES=(perl)\r\n' >"$T/config.conf"
eq "Windows line endings" "boss|amy bob JSmith|boss|ssh|perl" "$(load)"; eq "... named" 1 "$(grep -c 'Windows line endings' "$T/log")"
printf '\xef\xbb\xbfAUTHORIZED_ADMINS=(boss)\nAUTHORIZED_USERS=(amy)\nCURRENT_USER=boss\nREQUIRED_SERVICES=(ssh)\n' >"$T/config.conf"
eq "a byte order mark in front of the first line" "boss|amy|boss|ssh|" "$(load)"
conf 'AUTHORIZED_ADMINS=(boss)' 'AUTHORIZED_USERS=(amy)' 'CURRENT_USER=boss' 'NEW_USERS=("Games:user")' 'REQUIRED_SERVICES="ssh, cron"'
eq "a new person is not one of the system's accounts" "boss|amy Games|boss|ssh cron|" "$(load)"
conf 'AUTHORIZED_ADMINS=(boss' 'AUTHORIZED_USERS=(amy)' 'FORENSICS_DONE="yes"'
eq "an unclosed bracket stops the run" "" "$(load)"; eq "... and is named" 1 "$(grep -c 'ERROR.*syntax error' "$T/log")"
conf 'AUTHORIZED_ADMINS=(boss)' 'AUTHORIZED_USERS=(amy' 'FORENSICS_DONE="yes"'; eq "... also in the last list" "" "$(load)"
# The whole module: the person's account stays, the one nobody listed goes.
conf 'AUTHORIZED_ADMINS=(boss)' 'AUTHORIZED_USERS=(amy bob jsmith li)' 'CURRENT_USER=boss' 'FORENSICS_DONE="yes"'
CP_ASSUME_YES=1 bash "$REPO/10-users.sh" --apply --config "$T/config.conf" >"$T/out" 2>&1
eq "accounts after the run" "JSmith Li amy bob boss" "$(awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' /etc/passwd | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//')"
echo "config-tidy: $pass passed, $fail failed"; (( fail == 0 ))
