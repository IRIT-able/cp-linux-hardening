#!/usr/bin/env bash
# cp_init: UID_MIN from /etc/login.defs is used only when it is a number of at least 1000 (the last one counts), so a
# planted low value does not make 10-users.sh delete system accounts. Runs as root in a container.
if (( EUID != 0 )); then echo "uid-min: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
REPO=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
for u in boss amy bob carol dan eve mallory; do useradd -m $u; done; groupadd -f sudo; usermod -aG sudo boss
mkdir -p /srv/qa-daemon; echo data >/srv/qa-daemon/keep; useradd -r -u 612 -d /srv/qa-daemon -s /usr/sbin/nologin qa-daemon
printf 'AUTHORIZED_ADMINS=(boss)\nAUTHORIZED_USERS=(amy bob carol dan eve)\nCURRENT_USER=boss\nFORENSICS_DONE="yes"\n' >"$T/config.conf"
export CP_STATE_DIR="$T/st" CP_TS=qa SUDO_USER=root; mkdir -p "$CP_STATE_DIR"
min() { sed -i '/^UID_MIN/d' /etc/login.defs; printf "$1" >>/etc/login.defs; bash -c '. "$1/lib/common.sh"; cp_init USERS --config "$2" >"$3" 2>&1; echo "$UID_MIN"' _ "$REPO" "$T/config.conf" "$T/log"; }
eq "stock value" 1000 "$(min 'UID_MIN\t\t\t 1000\n')"; eq "nothing to report" 0 "$(grep -c 'sets UID_MIN' "$T/log")"
eq "two lines: the last" 1100 "$(min 'UID_MIN 1000\nUID_MIN 1100\n')"
eq "no number" 1000 "$(min 'UID_MIN low\n')"; eq "no line" 1000 "$(min '')"
eq "a leading zero is no octal number" 1200 "$(min 'UID_MIN 01200\n')"
eq "too low" 1000 "$(min 'UID_MIN 500\n')"; eq "... reported" 1 "$(grep -c 'REPORT.*sets UID_MIN 500' "$T/log")"
CP_ASSUME_YES=1 bash "$REPO/10-users.sh" --apply --config "$T/config.conf" >"$T/out" 2>&1
eq "a system account stays" 1 "$(grep -c '^qa-daemon:' /etc/passwd)"; eq "... with its folder" data "$(cat /srv/qa-daemon/keep 2>/dev/null)"
eq "the unauthorized person goes" 0 "$(grep -c '^mallory:' /etc/passwd)"
echo "uid-min: $pass passed, $fail failed"; (( fail == 0 ))
