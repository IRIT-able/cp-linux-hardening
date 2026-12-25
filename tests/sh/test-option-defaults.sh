#!/usr/bin/env bash
# Offline: every config option a module reads as ${NAME,,} / ${NAME^^} / ${NAME} (no :- default) must get a default
# in its lib/common.sh; lists read as ${#NAME[@]} or ${NAME[@]} too. The modules run with set -u, so an option missing from an older config.conf would stop the
# module at that line and skip every later section. Run: bash tests/sh/test-option-defaults.sh
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
check() { # "lib[ lib...]" modules... (FreeBSD's lib sources the Linux one, so both count there)
  local libs=$1 lib=${1%% *}; shift
  local defs; defs=$(for l in $libs; do grep -oE '(^|[;[:space:]])[A-Z][A-Z0-9_]{2,}=' "$l"; done | grep -oE '[A-Z][A-Z0-9_]+' | sort -u)
  local opts; opts=$(sed -e 's/\\\$[A-Z]//g' -e 's/\$ENV{//g' "$@" | grep -ohE '\$\{[A-Z][A-Z0-9_]{2,}(,,|\^\^)?\}|\$\{#?[A-Z][A-Z0-9_]{2,}\[[@*]\]|\$[A-Z][A-Z0-9_]{2,}\b' | grep -oE '[A-Z][A-Z0-9_]+' | sort -u)
  local o
  for o in $opts; do
    grep -qx "$o" <<<"$defs" && { pass=$((pass+1)); continue; }
    # set in the module itself before use (a local constant), or an environment/system name: not an option
    grep -qE "(^|;|&&|\|\||\{)[[:space:]]*((local|export|readonly|declare -[a-zA-Z]+)[[:space:]]+)?$o=|\bread\b[^;]*\b$o\b|\bmapfile\b[^;<]*\b$o\b|for $o in|\blocal\b[^;=]*\b$o\b" "$@" && { pass=$((pass+1)); continue; }
    case $o in HOME|PATH|USER|SUDO_USER|EUID|UID|PWD|IFS|BASH_SOURCE|BASH_REMATCH|RANDOM|SECONDS|LINENO|FUNCNAME|PPID|BASHPID|HOSTNAME|TERM|LANG|LC_ALL|REPLY|PIPESTATUS|OPTARG|OPTIND|SHELL|TMPDIR) pass=$((pass+1)); continue ;; esac
    fail=$((fail+1)); echo "FAIL ${lib#$REPO/}: option $o is read without a default"
  done
}
check "$(echo "$REPO"/lib/*.sh)" "$REPO"/[0-9]*.sh
check "$REPO/freebsd/lib/common.sh $(echo "$REPO"/freebsd/lib/*.sh "$REPO"/lib/*.sh)" "$REPO"/freebsd/[0-9]*.sh
echo "$pass passed, $fail failed"; (( fail == 0 ))
