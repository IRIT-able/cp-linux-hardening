#!/usr/bin/env bash
# 10-users.sh, SUDO_NOPASSWD_KEEP: a single no-password rule the README allows for one account (name, or name:/command
# prefix) keeps its NOPASSWD while SUDOERS_FIX stays on, so the rest still runs: Defaults !authenticate goes, a rule for
# another non-admin goes, NOPASSWD: ALL is never kept, nor a command outside the prefix; visudo -c takes the result and a
# second run changes nothing. Runs as root in a container with sudo installed.
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
(( EUID == 0 )) && command -v visudo >/dev/null || { echo "sudo-nopasswd-keep: needs root and sudo (container), skipped"; exit 0; }
[[ -f /.dockerenv || -f /run/.containerenv || ${CP_TEST_SANDBOX:-} == 1 || $REPO == /src || $REPO == /cp ]] || { echo "sudo-nopasswd-keep: only in a container"; exit 0; }
for u in qalead nightop alice relayop; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; done
echo 'qalead:Str0ng-Harbor-41!' | chpasswd
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/"
cfg() { { cat "$REPO/config.conf.example"; printf 'FORENSICS_DONE="yes"\nCURRENT_USER="qalead"\nAUTHORIZED_ADMINS=(qalead)\nAUTHORIZED_USERS=(nightop alice relayop)\n'; printf '%s\n' "$@"; } >"$W/config.conf"; }
cp -p /etc/sudoers "$W/sudoers.orig"
F=/etc/sudoers.d/50-depot
setup() {
  cat >"$F" <<'R'
Defaults !authenticate
nightop ALL=(root) NOPASSWD: /usr/bin/systemctl restart cron.service
relayop ALL=(root) NOPASSWD: /usr/bin/systemctl restart cron.service, /usr/bin/vim
alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart cron.service
R
  chmod 440 "$F"
}
run() { (cd "$W" && CP_STATE_DIR=$W/st CP_ASSUME_YES=1 bash ./10-users.sh --apply </dev/null) >"$W/out" 2>&1; }
setup; cfg 'SUDO_NOPASSWD_KEEP=(nightop:/usr/bin/systemctl relayop:/usr/bin/systemctl)'; run
eq "the allowed rule keeps NOPASSWD" 1 "$(grep -c '^nightop ALL=(root) NOPASSWD: /usr/bin/systemctl restart cron.service$' "$F")"
eq "Defaults !authenticate is gone though" 0 "$(grep -c '^Defaults !authenticate' "$F")"
eq "a rule with a command outside the prefix is not kept as it was" 0 "$(grep -c '^relayop ALL=(root) NOPASSWD:' "$F")"
eq "a rule of an account not on the list is not kept as it was" 0 "$(grep -c '^alice ALL=(root) NOPASSWD:' "$F")"
eq "visudo accepts the result" 0 "$(visudo -cqf "$F" >/dev/null 2>&1; echo $?)"
eq "the kept rule is named" 1 "$(grep -c 'no-password rule kept (SUDO_NOPASSWD_KEEP)' "$W/out")"
eq "nightop may restart it without a password" 1 "$(sudo -l -U nightop 2>/dev/null | grep -c 'NOPASSWD: /usr/bin/systemctl restart cron.service')"
cp -p "$F" "$W/before"; run; eq "a second run changes nothing" "" "$(diff "$W/before" "$F")"
# a bare name keeps named commands, never ALL
cat >"$F" <<'R'
nightop ALL=(root) NOPASSWD: /usr/bin/systemctl restart cron.service
nightop ALL=(ALL) NOPASSWD: ALL
R
chmod 440 "$F"; cfg 'SUDO_NOPASSWD_KEEP=(nightop)'; run
eq "a bare name keeps the named command" 1 "$(grep -c '^nightop ALL=(root) NOPASSWD: /usr/bin/systemctl restart cron.service$' "$F")"
eq "NOPASSWD: ALL is never kept" 0 "$(grep -c '^nightop ALL=(ALL) NOPASSWD: ALL' "$F")"
# without the option the rule goes as before
setup; cfg; run
eq "without the option the rule loses its NOPASSWD" 0 "$(grep -c '^nightop ALL=(root) NOPASSWD:' "$F")"
rm -f "$F"; cp -p "$W/sudoers.orig" /etc/sudoers; rm -rf "$W"
echo "sudo-nopasswd-keep: $pass passed, $fail failed"; (( fail == 0 ))
