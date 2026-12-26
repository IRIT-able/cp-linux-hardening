#!/usr/bin/env bash
# freebsd/tests/test-awk-regex.sh - FreeBSD's awk, and the regex library behind its bash, refuse an empty alternative:
# "(a|b|)" ends awk with "illegal primary", and the edit it was for never happens. "(a|b)?" says the same everywhere.
# AWK_BIN=original-awk also runs the PHP filters, where this went wrong, with the awk FreeBSD ships.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; R=$HERE/../..
PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"; fi; }
# an escaped character counts as a letter: "(\*|a)" has no empty part
hits=$(cd "$R" && for f in lib/common.sh freebsd/*.sh freebsd/lib/*.sh; do sed 's/\\./x/g' "$f" | grep -nE '[(][^()]*[|][)][$*+?/]|[(][|][A-Za-z0-9_$[^]' | grep -vE '^[0-9]+:[[:space:]]*#' | sed "s|^|$f:|"; done | cut -c1-160)
eq "no empty alternative in a regex" "" "$hits"
# The same for every spelling and every shared file: escaped characters and [bracket expressions] count as a letter, then
# "(|", "|)" and "||" between two parts are looked for. "s|a||" of sed and "||" of awk between two tests are no such place.
hits=$(cd "$R" && for f in lib/*.sh lib/apps/*.sh freebsd/*.sh freebsd/lib/*.sh; do
  sed -E 's/^[[:space:]]*#.*//; s/\\./E/g; s/\[\^?\]?(\[:[a-z]+:\]|[^][])*\]/B/g; s/s[|][^|]*[|][^|]*[|]//g' "$f" |
    grep -nE '[(][|]([^|]|$)|(^|[^|])[|][)]|[^[:space:]|&"][|][|][^[:space:]|&]' | sed "s|^|$f:|"; done | grep -v 'a line with @[|])' | cut -c1-160)
eq "no empty alternative in any library or module" "" "$hits"
if [[ -n ${AWK_BIN:-} ]]; then awk() { command "$AWK_BIN" "$@"; }; echo "awk: $AWK_BIN"; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
eval "$(sed -n '/^php_ini_stream() {/,/^}$/p; /^php_fpm_pool_stream() {/,/^}$/p' "$R/lib/common.sh")"
printf '[www]\nlisten = /var/run/php-fpm.sock\nsecurity.limit_extensions = .php .html\nphp_admin_value[display_errors] = stderr\nphp_admin_value[expose_php] = On\nphp_admin_value[disable_functions] = none\nphp_admin_value[open_basedir] =\nphp_admin_value[disable_classes] = Foo\n' >"$T/www.conf"
eq "a PHP-FPM pool is hardened" "[www]|listen = /var/run/php-fpm.sock|security.limit_extensions = .php|php_admin_value[display_errors] = stderr|; php_admin_value[expose_php] = On|; php_admin_value[disable_functions] = none|; php_admin_value[open_basedir] =|php_admin_value[disable_classes] = Foo|" "$(php_fpm_pool_stream "$T/www.conf" "" 2>&1 | tr '\n' '|')"
printf '\nawk-regex: %d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
