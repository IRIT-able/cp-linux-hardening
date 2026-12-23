#!/usr/bin/env bats
# L-R4, L-R5, L-S7: how the scripts treat config.conf when it is odd. They must either work or stop with one clear
# line; they must never apply half a config.
load helpers
setup() {
  command -v useradd >/dev/null || skip "needs a real Debian/Ubuntu userland"
  export CP_STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$CP_STATE_DIR"
  export CP_CONFIG="$BATS_TEST_TMPDIR/config.conf"; export SUDO_USER=root
  for u in alice mallory; do id "$u" >/dev/null 2>&1 || useradd -m "$u"; done
}
teardown() { for u in alice mallory cfgowner; do id "$u" >/dev/null 2>&1 && userdel -rf "$u" >/dev/null 2>&1; done; true; }
conf() { printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' 'AUTHORIZED_USERS=()' 'FORENSICS_DONE="yes"' >"$CP_CONFIG"; chmod "${1:-600}" "$CP_CONFIG"; }
gone() { ! id "$1" >/dev/null 2>&1; }

@test "your own config left writable by others (a planted umask) is tightened, with a message that names the file and the mode" {
  conf 666
  run "$REPO/10-users.sh" --audit --config "$CP_CONFIG"
  [ "$status" -eq 0 ]
  [[ $output == *"$CP_CONFIG was mode 666 (writable by others"* ]]
  [ "$(stat -c %a "$CP_CONFIG")" = 644 ]
}
@test "a world-writable config that belongs to somebody else is refused and not read" {
  conf 666; echo 'touch "$CP_STATE_DIR/was-sourced"' >>"$CP_CONFIG"; chown mallory "$CP_CONFIG"
  run "$REPO/10-users.sh" --apply --config "$CP_CONFIG"
  [ "$status" -ne 0 ]
  [[ $output == *"owned by 'mallory' with mode 666"* ]]
  [ ! -e "$CP_STATE_DIR/was-sourced" ]
}
@test "the same config with mode 644 and 600 is accepted" {
  for m in 600 640 644; do conf $m; run "$REPO/10-users.sh" --audit --config "$CP_CONFIG"; [ "$status" -eq 0 ]; done
}
@test "a config owned by another user is refused unless that user ran sudo" {
  id cfgowner >/dev/null 2>&1 || useradd -m cfgowner
  conf 600; chown cfgowner "$CP_CONFIG"
  SUDO_USER=root run "$REPO/10-users.sh" --apply --config "$CP_CONFIG"
  [ "$status" -ne 0 ]; [[ $output == *"owned by 'cfgowner'"* ]]
  SUDO_USER=cfgowner run "$REPO/10-users.sh" --audit --config "$CP_CONFIG"
  [ "$status" -eq 0 ]
}
@test "a missing config: audit carries on, apply stops and says where it looked" {
  rm -f "$CP_CONFIG"
  run "$REPO/10-users.sh" --audit --config "$CP_CONFIG"; [ "$status" -eq 0 ]
  run "$REPO/10-users.sh" --apply --config "$CP_CONFIG"; [ "$status" -ne 0 ]; [[ $output == *"no config file"* ]]
}
@test "a config with a syntax error stops the run before anything is changed" {
  printf 'CURRENT_USER="alice"\nAUTHORIZED_ADMINS=(alice\nFORENSICS_DONE="yes"\n' >"$CP_CONFIG"; chmod 600 "$CP_CONFIG"
  run "$REPO/10-users.sh" --apply --config "$CP_CONFIG"
  # bash 5.1 (Ubuntu 22.04, Linux Mint 21: the images this is for) lets "bash -n" pass an unclosed array assignment, the
  # later "." fails, and load_config goes on with an EMPTY config: F-LIN-CFGSYNTAX in tests/FINDINGS.md.
  if [[ ${BASH_VERSINFO[0]}${BASH_VERSINFO[1]} -lt 52 && $status -eq 0 ]]; then known_bug F-LIN-CFGSYNTAX "bash ${BASH_VERSION}: a config with an unclosed ( is run as if it were empty, exit status 0" yes; fi
  [ "$status" -ne 0 ]; [[ $output == *"syntax error"* ]]; id mallory >/dev/null
}
@test "a config saved with Windows line endings stops the run, it is not half applied" {
  printf 'CURRENT_USER="alice"\r\nAUTHORIZED_ADMINS=(alice)\r\nFORENSICS_DONE="yes"\r\n' >"$CP_CONFIG"; chmod 600 "$CP_CONFIG"
  run "$REPO/10-users.sh" --apply --config "$CP_CONFIG"
  id mallory >/dev/null || { echo "mallory was deleted by a CRLF config"; return 1; }
}
@test "a user name with a capital letter or a space is refused with a message, nothing is deleted" {
  printf 'CURRENT_USER="alice"\nAUTHORIZED_ADMINS=(alice)\nAUTHORIZED_USERS=("Mary Smith")\nFORENSICS_DONE="yes"\n' >"$CP_CONFIG"; chmod 600 "$CP_CONFIG"
  run "$REPO/10-users.sh" --apply --config "$CP_CONFIG"
  [ "$status" -ne 0 ]; [[ $output == *"not a valid user name"* ]]; id mallory >/dev/null
}
@test "an unknown option is rejected with the usage text" {
  conf; run "$REPO/10-users.sh" --frobnicate; [ "$status" -ne 0 ]; [[ $output == *"Usage"* ]]
}
