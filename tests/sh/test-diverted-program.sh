#!/usr/bin/env bash
# tests/sh/test-diverted-program.sh - 100-persistence.sh, programs that differ from their package: a file that another package
# diverted (perl-doc's perldoc over perl's) is no replaced program; a really replaced one, also behind a diversion made by
# hand, is. In a throwaway container (it installs a package and replaces programs).
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test replaces programs; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; PASS=0; FAIL=0
eq() { if [[ $2 == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s: want %q got %q\n' "$1" "$2" "$3"; fi; }
W=$(mktemp -d); cp -r "$REPO/." "$W/"; cp "$REPO/config.conf.example" "$W/config.conf"; export CP_STATE_DIR="$W/state"; mkdir -p "$CP_STATE_DIR"
id madeup >/dev/null 2>&1 || useradd -m -s /bin/bash madeup
printf 'CURRENT_USER="madeup"\nAUTHORIZED_ADMINS=(madeup)\n' >>"$W/config.conf"
seen() { bash "$W/100-persistence.sh" --audit --config "$W/config.conf" </dev/null 2>&1 | grep -oE '/[^ ]+ differs from its package [^ ]+' | sort; }
[[ $(dpkg-divert --listpackage /usr/bin/perldoc) == perl-doc ]] || { apt-get -qq update; DEBIAN_FRONTEND=noninteractive apt-get -qq install -y perl-doc; } >/dev/null 2>&1
eq "perl-doc's diversion is there" perl-doc "$(dpkg-divert --listpackage /usr/bin/perldoc)"
eq "a diverted program is not reported" "" "$(seen | grep '^/usr/bin/perldoc')"
cp -p /usr/bin/perldoc "$W/keep"; echo '# planted' >>/usr/bin/perldoc
eq "a changed one at a diverted path is" 1 "$(seen | grep -c '^/usr/bin/perldoc ')"
cp -p "$W/keep" /usr/bin/perldoc; echo '# planted' >>/usr/bin/perldoc.stub
eq "and so is a change to the diverted copy" 1 "$(seen | grep -c '^/usr/bin/perldoc differs from its package perl$')"
dpkg-divert --local --rename --add /usr/bin/last >/dev/null 2>&1; printf '#!/bin/sh\nexit 0\n' >/usr/bin/last; chmod 755 /usr/bin/last
eq "a program behind a diversion made by hand is" 1 "$(seen | grep -c '^/usr/bin/last ')"
# Undone by an apply run: a reinstall alone writes the real program to the diverted name, run after run.
echo 'FORENSICS_DONE="yes"' >>"$W/config.conf"; cp -p "$W/keep" /usr/bin/perldoc; sed -i '/^# planted$/d' /usr/bin/perldoc.stub
CP_ASSUME_YES=1 bash "$W/100-persistence.sh" --apply --config "$W/config.conf" </dev/null >"$W/out" 2>&1
eq "apply brings the real program back and ends the diversion" " 0 0" "$(dpkg-divert --listpackage /usr/bin/last) $(head -c 9 /usr/bin/last | grep -c '#!/bin/sh') $(dpkg -V "$(dpkg -S /usr/bin/last | cut -d: -f1)" 2>/dev/null | grep -c 'bin/last$')"
eq "nothing is left to report" "" "$(seen | grep '^/usr/bin/last ')"
rm -rf "$W"; echo "diverted-program: $PASS passed, $FAIL failed"; (( FAIL == 0 ))
