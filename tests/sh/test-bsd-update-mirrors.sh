#!/usr/bin/env bash
# freebsd/120-updates.sh with package mirrors that do not answer, on a stand-in FreeBSD: the 10-second test download of each
# repository host's meta file (fetch -T 10), the second mirror for this run in a temporary copy of the repository files
# (pkg -R; the files under /etc/pkg unchanged), one log line per changed host, FETCH_TIMEOUT=15 and FETCH_RETRY=1 for pkg's
# network calls, and the UPDATE_MAX_MIN limit on the network part only, with a red line for what was not updated.
# fetch and pkg are stand-ins: fetch finds no address for pkg.FreeBSD.org and example.invalid names, never answers for
# 192.0.2.1 and answers for the rest.
# It proves the logic, not FreeBSD itself. Runs as root in a container.
set -u
REPO=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=fake-freebsd.inc
. "$REPO/tests/sh/fake-freebsd.inc"
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/r"; mkdir -p "$W/seen"
cp /sbin/pkg /sbin/pkg.inc
cat >/sbin/fetch <<E
#!/bin/bash
D=$W
E
cat >>/sbin/fetch <<'E'
echo "$*" >>$D/fetch.log
u=${@: -1}; o=""; while (( $# )); do [[ $1 == -o ]] && o=$2; shift; done
h=${u#*://}; h=${h%%/*}
case $h in
  *.invalid|pkg.FreeBSD.org) echo "fetch: $u: No address record" >&2; exit 1 ;;
  192.0.2.1) exec sleep 60 ;;
esac
echo meta >"$o"
E
# pkg: every call one line in pkg.log ("<parent program>|FETCH_TIMEOUT FETCH_RETRY|<arguments>"), with a copy of the mirror
# file of a temporary repository folder; "update" and the downloads (upgrade -F) wait as long as update.wait and dl.wait say.
cat >/sbin/pkg <<E
#!/bin/bash
D=$W
E
cat >>/sbin/pkg <<'E'
echo "$(/usr/bin/ps -o comm= -p $PPID)|${FETCH_TIMEOUT:-} ${FETCH_RETRY:-}|$*" >>$D/pkg.log
[[ $1 == -R ]] && { cp "$2"/99-*.conf $D/seen/ 2>/dev/null; shift 2; }
case "$*" in
  -N) exit 0 ;;
  "config abi") echo FreeBSD:15:amd64 ;;
  "update -q"*) [[ -s $D/update.wait ]] && exec sleep "$(cat $D/update.wait)"; exit 0 ;;
  "upgrade -n") printf 'Installed packages to be UPGRADED:\n\tcurl: 8.10.0 -> 8.11.0\n\nNumber of packages to be upgraded: 1\n' ;;
  "upgrade -F -y") [[ -s $D/dl.wait ]] && exec sleep "$(cat $D/dl.wait)"; exit 0 ;;
  "upgrade -y -U"|"audit -F") exit 0 ;;
  *) exec /sbin/pkg.inc "$@" ;;
esac
exit 0
E
chmod 755 /sbin/fetch /sbin/pkg
mkdir -p /etc/pkg /usr/local/etc/pkg/repos
cat >/etc/pkg/FreeBSD.conf <<'E'
FreeBSD: {
  url: "pkg+https://pkg.FreeBSD.org/${ABI}/quarterly",
  mirror_type: "srv",
  signature_type: "fingerprints",
  fingerprints: "/usr/share/keys/pkg",
  enabled: yes
}
E
cat >/usr/local/etc/pkg/repos/qa.conf <<'E'
gone: { url: "http://192.0.2.1/${ABI}/x", signature_type: "fingerprints", fingerprints: "/usr/share/keys/pkg", enabled: yes }
other: { url: "http://dead.example.invalid/${ABI}/y", signature_type: "fingerprints", fingerprints: "/usr/share/keys/pkg", enabled: yes }
E
SUMS=$(md5sum /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf)
conf() { { printf 'FREEBSD_UPDATE="no"\nPKG_UPGRADE="yes"\nPKG_AUDIT="yes"\nFORENSICS_DONE="yes"\n'
  printf '%s\n' 'UPDATE_SECOND_MIRRORS=("dead.example.invalid=good.example.org")' "UPDATE_MAX_MIN=$1"; } >"$W/r/freebsd/config.conf"; }
run() { # OUT: one apply run; its seconds in $W/OUT.sec
  rm -f "$W/pkg.log" "$W/fetch.log" "$W"/seen/*
  local t0; t0=$(date +%s)
  (cd "$W/r/freebsd" && CP_TS=$1 CP_ASSUME_YES=1 timeout 400 bash ./120-updates.sh --apply </dev/null >"$W/$1" 2>&1)
  echo $(( $(date +%s) - t0 )) >"$W/$1.sec"
}
has() { grep -c -- "$1" "$W/$2"; }
calls() { grep -F -- "$1" "$W/pkg.log" | head -1 | cut -d'|' -f1,2; }

# ---------- the mirrors fail, no limit is reached ----------
conf 3; run out
eq "no shell error" "" "$(grep -E '\.sh: line [0-9]+: ' "$W/out" | head -3)"
eq "the step ends in bounded time (under 60 s)" yes "$( (( $(cat "$W/out.sec") < 60 )) && echo yes || echo no)"
eq "the test download is fetch -T 10 of the meta file, with the ABI filled in" 1 "$(grep -c '^-q -T 10 -o .* https://pkg.FreeBSD.org/FreeBSD:15:amd64/quarterly/meta.conf$' "$W/fetch.log")"
eq "one line for the stock host: reason and the second mirror" 1 "$(has 'mirror pkg.freebsd.org did not answer in 10 s (name lookup failed); using pkgmir.geo.freebsd.org for this run' out)"
eq "... and no other line about it" 1 "$(grep -c 'mirror pkg.freebsd.org ' "$W/out")"
eq "the config's second mirror" 1 "$(has 'mirror dead.example.invalid did not answer in 10 s (name lookup failed); using good.example.org for this run' out)"
eq "a dead address with no second mirror: its repository is left out, and said so" 1 "$(grep -c 'mirror 192.0.2.1 did not answer in 10 s (no answer.*); no second mirror is known.*left out of this run' "$W/out")"
M=$(cat "$W"/seen/99-*.conf 2>/dev/null)
eq "pkg is pointed at the second mirror (no SRV lookup)" 1 "$(grep -c '^"FreeBSD": { url: "https://pkgmir.geo.freebsd.org/${ABI}/quarterly", mirror_type: "none" }$' <<<"$M")"
eq "... the config's one, and the dead repository switched off" "1 1" "$(grep -c '^"other": { url: "http://good.example.org/${ABI}/y"' <<<"$M") $(grep -c '^"gone": { enabled: no }$' <<<"$M")"
eq "pkg update: short timeouts, one retry, under the limit, this run's repositories" "timeout|15 1" "$(calls '-R ')"
eq "the download, then the install from it without the network and outside the limit" "timeout|15 1 bash| " "$(calls 'upgrade -F -y' | head -1) $(grep -F 'upgrade -y -U' "$W/pkg.log" | cut -d'|' -f1,2)"
eq "the download comes before the install" yes "$( (( $(grep -n 'upgrade -F -y' "$W/pkg.log" | cut -d: -f1) < $(grep -n 'upgrade -y -U' "$W/pkg.log" | cut -d: -f1) )) && echo yes)"
eq "pkg audit -F: short timeouts, under the limit" "timeout|15 1" "$(calls '-R '"$(grep -o -- '-R [^ ]*' "$W/pkg.log" | head -1 | cut -d' ' -f2)"' audit -F')"
eq "upgraded" 1 "$(has 'CHANGED.*installed 1 package update' out)"
eq "no red line" 0 "$(has 'NOT UPDATED' out)"
eq "the repository files are unchanged" "$SUMS" "$(md5sum /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf)"

# ---------- pkg update does not finish within the limit ----------
echo 120 >"$W/update.wait"; conf 0.5; run late
eq "the step goes on after the limit" yes "$( (( $(cat "$W/late.sec") < 75 )) && echo yes || echo no)"
eq "a red line names what was not updated" 1 "$(has 'REPORT.*NOT UPDATED: the packages: the package catalogue did not come within UPDATE_MAX_MIN=0.5 minutes' late)"
eq "... in the end-of-run list" 1 "$(grep -c 'NOT UPDATED' /root/cp-warn-late.txt 2>/dev/null)"
eq "no download, no install after it" 0 "$(grep -c 'upgrade -' "$W/pkg.log")"
rm -f "$W/update.wait"

# ---------- the download does not finish within the limit ----------
echo 120 >"$W/dl.wait"; run dl
eq "bounded again" yes "$( (( $(cat "$W/dl.sec") < 75 )) && echo yes || echo no)"
eq "red line: the package updates not installed" 1 "$(has 'REPORT.*NOT UPDATED: 1 package update(s): the downloads did not finish within UPDATE_MAX_MIN=0.5 minutes' dl)"
eq "no install from a half download" 0 "$(grep -c 'upgrade -y -U' "$W/pkg.log")"
eq "the repository files are still unchanged" "$SUMS" "$(md5sum /etc/pkg/*.conf /usr/local/etc/pkg/repos/*.conf)"
rm -f "$W/dl.wait"

(( fail )) && grep -hE 'mirror|NOT UPDATED|ERROR' "$W/out" "$W/late" "$W/dl" | cut -c1-220 | head -30
rm -rf "$W"
echo "bsd-update-mirrors: $pass passed, $fail failed"
(( fail == 0 ))
