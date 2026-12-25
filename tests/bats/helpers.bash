# Shared by every .bats file: `load helpers`.
#
# SAFETY: these tests change users, groups and files. They refuse to run anywhere but a container or CI runner.
# Run them with:  docker run --rm -v "$PWD":/cp -w /cp debian:12 tests/run-in-container.sh   (see tests/README.md)
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then
  echo "REFUSING TO RUN: this is not a container or a CI runner (set CP_TEST_SANDBOX=1 only inside a throwaway VM)" >&2
  exit 1
fi

REPO="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
export REPO

# bats before 1.4 (Ubuntu 22.04 has 1.2) gives a test no folder of its own: with the name empty all tests shared /state, and a
# config or backup that one test left behind failed the next.
# This file is read again for every test; a folder made here for the test before is not used again.
[[ -n ${BATS_TEST_TMPDIR:-} && $BATS_TEST_TMPDIR != */cp-bats.* ]] || { BATS_TEST_TMPDIR=$(mktemp -d /tmp/cp-bats.XXXXXX); export BATS_TEST_TMPDIR; }

assert() { "$@" || { echo "assertion failed: $*" >&2; return 1; }; }
refute() { if "$@"; then echo "should have failed: $*" >&2; return 1; fi; return 0; }
eq() { [[ $2 == "$3" ]] || { printf 'FAIL %s\n  want: %q\n  got:  %q\n' "$1" "$2" "$3" >&2; return 1; }; }

# Source lib/common.sh without side effects, logs and backups under the test's own directory.
use_lib() {
  export CP_STATE_DIR="$BATS_TEST_TMPDIR/state"; mkdir -p "$CP_STATE_DIR"
  export CP_CONFIG="$BATS_TEST_TMPDIR/config.conf"
  # shellcheck disable=SC1091
  . "$REPO/lib/common.sh"
  set +u   # the library turns on nounset; bats' own bookkeeping does not expect it
}

# A test that fails because the CODE is wrong on some platform: while it fails it is skipped with the finding id;
# when it starts to pass on a platform listed as affected, the mark is wrong. CP_STRICT=1 makes known bugs plain failures.
# usage: known_bug FINDING "why" <true if this platform is affected>
known_bug() {
  local id=$1 why=$2 affected=$3
  if [[ $affected == yes && ${CP_STRICT:-0} != 1 ]]; then skip "KNOWN $id: $why"; fi
}
