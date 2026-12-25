#!/usr/bin/env bash
# tests/sh/test-recon-packages.sh - the package sections of recon.sh (R2, R3, R14), in a throwaway container: the
# security repository, edited or missing package files, apt hooks and the apt history.
set -u
if [[ ! -f /.dockerenv && ${CP_TEST_SANDBOX:-} != 1 && ${GITHUB_ACTIONS:-} != true ]]; then echo "REFUSING TO RUN: this test changes apt and package files; not a container or CI runner" >&2; exit 1; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W=$(mktemp -d /tmp/recon-packages.XXXXXX); FAIL=0
has() { if grep -qE -- "$2" <<<"$3"; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       missing: %s\n' "$1" "$2"; fi; }
hasnt() { if grep -qE -- "$2" <<<"$3"; then FAIL=1; printf 'FAIL %s\n       unexpected: %s\n' "$1" "$(grep -E -- "$2" <<<"$3" | head -n 2)"; else echo "ok   $1"; fi; }
part() { sed -n "/^== $1 /,/^== R/p" "$W/log"; }
# Only the packages this test edits are checked against their checksums; every package takes a minute.
mkdir -p "$W/bin"; printf '#!/bin/sh\n[ "$1" = --verify ] && exec /usr/bin/dpkg --verify apt procps $(dpkg -S /etc/crontab | cut -d: -f1)\nexec /usr/bin/dpkg "$@"\n' >"$W/bin/dpkg"; chmod 755 "$W/bin/dpkg"
cp -r "$REPO" "$W/repo"; cd "$W/repo" || exit 1; chmod +x recon.sh
printf '%s\n' 'CURRENT_USER="alice"' 'AUTHORIZED_ADMINS=(alice)' >config.conf; chmod 600 config.conf
recon() { rm -f /root/cp-recon-*; PATH="$W/bin:$PATH" ./recon.sh "$@" >"$W/out" 2>&1 </dev/null; cp "$(ls -t /root/cp-recon-*.txt | head -n 1)" "$W/log"; }
# The part of the script that reads the sources, on its own: many cases, one second each in a full run.
sources() { # -> yes when a security repository is found
  eval "$(sed -n '/^apt_active() {/,/^}/p' recon.sh)"
  local f; for f in "$W"/src/*; do apt_active "$f"; done | grep -qE 'security\.debian\.org|-security' && echo yes || echo no
}
src() { rm -rf "$W/src"; mkdir "$W/src"; cat >"$W/src/$1"; }
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else FAIL=1; printf 'FAIL %s\n       got: %s, want: %s\n' "$1" "$2" "$3"; fi; }

# ---------- R14: which source lines count ----------
src a.list <<<'deb http://security.debian.org/debian-security bookworm-security main'; check "an active line counts" "$(sources)" yes
src a.list <<<'#deb http://security.debian.org/debian-security bookworm-security main'; check "a commented line does not" "$(sources)" no
src a.list <<<'deb-src http://security.debian.org/debian-security bookworm-security main'; check "source packages only do not" "$(sources)" no
src a.list <<<'deb http://deb.debian.org/debian bookworm main # not bookworm-security'; check "a remark after a line does not" "$(sources)" no
src a.list <<<'deb [signed-by=/x.gpg] http://archive.ubuntu.com/ubuntu jammy-security main'; check "a line with options counts" "$(sources)" yes
printf 'Types: deb deb-src\nURIs: http://deb.debian.org/debian-security\nSuites: bookworm-security\nComponents: main\n' | src a.sources; check "a deb822 stanza counts" "$(sources)" yes
printf 'Types: deb\nSuites: bookworm\n\nEnabled: No\nTypes: deb\nSuites: bookworm-security\n' | src a.sources; check "a switched-off stanza does not" "$(sources)" no
printf 'Enabled: no\nTypes: deb\nSuites: bookworm\n\nTypes: deb\nSuites:\n bookworm\n bookworm-security\n' | src a.sources; check "the stanza after a switched-off one counts" "$(sources)" yes

# ---------- a run ----------
rm -f /etc/apt/sources.list.d/*
printf '%s\n' 'deb http://deb.debian.org/debian bookworm main' '#deb http://security.debian.org/debian-security bookworm-security main' >/etc/apt/sources.list
echo 'deb http://security.debian.org/debian-security bookworm-security main' >/etc/apt/sources.list.d/old.list.save
A=/etc/apt/apt.conf.d; rm -f $A/docker-*
echo 'APT::Update::Pre-Invoke {"/usr/bin/made-up-hook";};' >>$A/01autoremove
printf '/* a remark\nAPT::Update::Post-Invoke {"/usr/bin/made-up-remark";};\n*/\nDPkg::Post-Invoke {\n  "rm -f /var/x/*.deb; /usr/bin/made-up-late";\n};\nAcquire::http::Proxy "http://203.0.113.5:3128";\nAPT::Get::AllowUnauthenticated "true";\nAPT::Periodic::Enable "0";\n' >$A/99made-up
rm /usr/bin/watch
mk() { local i; for i in $(seq "$1"); do printf '\nStart-Date: 2026-01-0%s  10:00:00\nCommandline: apt install %s%s\nInstall: %s%s:amd64 (1)\nEnd-Date: 2026-01-0%s\n' "$3" "$2" "$i" "$2" "$i" "$3"; done; }
mkdir -p /var/log/apt; rm -f /var/log/apt/history.log*
mk 30 oldpkg 1 | gzip >/var/log/apt/history.log.2.gz; mk 30 midpkg 2 | gzip >/var/log/apt/history.log.1.gz
{ printf '\nStart-Date: 2026-01-03  09:00:00\nRequested-By: alice (1000)\nRemove: panelpkg:amd64 (1)\nEnd-Date: 2026-01-03\n'; mk 1 newpkg 3; } >/var/log/apt/history.log
recon; r14=$(part R14); r2=$(part R2); hist=$(sed -n '/packages installed or removed after setup/,/^\[\|^$/p' "$W/out")
has "R14 says that no security repository is enabled" 'P1\] no security repository is enabled' "$r14"

has "a hook added to a packaged apt file" 'P1\] apt runs this as root .*Pre-Invoke.*01autoremove.*made-up-hook' "$r14"
has "a hook over several lines in a file from no package" 'P1\] apt runs this as root .*DPkg::Post-Invoke.*99made-up.*made-up-late' "$r14"
hasnt "a hook inside a comment is none" 'made-up-remark' "$(grep REPORT <<<"$r14")"
hasnt "the stock hook of debconf is quiet" 'P1\] .*dpkg-preconfigure' "$r14"
has "a proxy" 'P2\] apt goes through a proxy .*203\.0\.113\.5' "$r14"
has "unsigned packages allowed" 'P1\] apt takes packages without checking them: APT::Get::AllowUnauthenticated' "$r14"
has "the periodic settings are still shown" '99made-up: APT::Periodic::Enable "0"' "$r14"

# ---------- R2 ----------
has "an edited apt.conf.d file" 'P2\] edited apt setting \(apt\): /etc/apt/apt.conf.d/01autoremove' "$r2"
has "a deleted program" 'P1\] packaged program or library is missing \(procps\): /usr/bin/watch' "$r2"

# ---------- R3 ----------
has "the newest apt run is shown" 'apt install newpkg1' "$hist"
check "it is the last line" "$(grep -E 'pkg[0-9]*' <<<"$hist" | tail -n 1 | grep -c newpkg1)" 1
has "a run without a command shows its packages" 'Remove: panelpkg.*Requested-By: alice' "$hist"
hasnt "the oldest are left out on the terminal" 'oldpkg1$' "$hist"
has "and the cut is said" '\.\.\. 22 older entries not shown' "$hist"
has "the log has them all" 'apt install oldpkg1$' "$(part R3)"

# ---------- --deep without a network: the edited files that could not be compared are named and shown ----------
printf '#!/bin/sh\nexit 100\n' >"$W/bin/apt-get"; printf '#!/bin/sh\necho /\n' >"$W/bin/findmnt"; chmod 755 "$W/bin/"*
echo '*/5 * * * * root /usr/local/sbin/made-up-job' >>/etc/crontab
recon --deep; r2=$(part R2)
has "a stock copy that cannot be had is a failure" 'SECTION FAILED: no stock copy of /etc/crontab \(package cron[a-z-]* ' "$r2"
has "the summary names it too" '^ +R2: no stock copy of /etc/crontab' "$(cat "$W/log")"
has "and the file is shown as it is" '^ +\*/5 \* \* \* \* root /usr/local/sbin/made-up-job' "$r2"

rm -rf "$W"
exit $FAIL
