#!/usr/bin/env bash
# 120-updates.sh with package mirrors that do not answer: a 10-second test download of each mirror host before apt-get
# update, the second mirror for this run when the first fails (a temporary copy of the sources, the system's own files
# unchanged), one log line per changed host, short apt timeouts, and the UPDATE_MAX_MIN limit on the network part only
# (apt-get update and the downloads), with a red line for what was not updated. Runs as root in a container: it changes
# /etc/hosts and /etc/apt and puts them back. A small web server on this machine is the mirror that answers; 192.0.2.1
# (an address that never answers) and example.invalid names are the dead ones. apt-get and systemctl are stand-ins.
if (( EUID != 0 )); then echo "update-mirrors: needs root - tests/run-tests.sh runs it in a container"; exit 0; fi
if [[ ! -f /.dockerenv && ! -f /run/.containerenv && ${CP_TEST_SANDBOX:-} != 1 ]]; then echo "update-mirrors: only in a container"; exit 0; fi
command -v python3 >/dev/null || { echo "update-mirrors: no python3 for the test web server - skipped"; exit 0; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 fail=0
eq() { if [[ $2 == "$3" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $1: want '$2' got '$3'"; fi; }
W=$(mktemp -d /root/qa.XXXXXX); cp -r "$REPO/." "$W/r"; mkdir -p "$W/fake" "$W/state" "$W/keep" "$W/www" "$W/seen"
cp -a /etc/apt "$W/keep/"; cp /etc/hosts "$W/keep/hosts"

# ---------- the mirrors ----------
. /etc/os-release
if [[ $ID == ubuntu ]]; then MAIN=archive.ubuntu.com; MP=ubuntu; SEC=security.ubuntu.com; SP=ubuntu; else MAIN=deb.debian.org; MP=debian; SEC=security.debian.org; SP=debian-security; fi
C=$VERSION_CODENAME
for d in "$MP/dists/$C" "$SP/dists/$C-security" good/dists/qa; do mkdir -p "$W/www/$d"; echo qa >"$W/www/$d/InRelease"; done
mkdir -p "$W/www/alt/x/dists/qa"; echo qa >"$W/www/alt/x/dists/qa/Release"          # a mirror with Release only
(cd "$W/www" && exec python3 -m http.server 80 --bind 127.0.0.1 >/dev/null 2>&1) & WEB=$!
for _ in $(seq 50); do curl -fs -o /dev/null http://127.0.0.1/good/dists/qa/InRelease && break; sleep 0.2; done
# The official host is dead (an address that never answers); its built-in second mirror is the web server here.
# apt would ask DNS for the official hosts' SRV records and find the real servers: not in this test.
printf '192.0.2.1 %s\n100::1 %s\n127.0.0.1 %s mirrors.edge.kernel.org\n' "$MAIN" "$MAIN" "$SEC" >>/etc/hosts
echo 'Acquire::EnableSrvRecords "false";' >/etc/apt/apt.conf.d/99qa-no-srv
rm -f /etc/apt/sources.list.d/*
cat >/etc/apt/sources.list <<E
deb http://$MAIN/$MP $C main
deb http://$SEC/$SP $C-security main
deb http://dead.example.invalid/x qa main
deb [arch=amd64] http://192.0.2.1/gone qa main
deb http://127.0.0.1/good qa main
E
cat >/etc/apt/sources.list.d/qa.sources <<'E'
Types: deb
URIs: http://dead2.example.invalid/y http://127.0.0.1/good
Suites: qa
Components: main

Types: deb
URIs: http://192.0.2.1/gone2
Suites: qa
Components: main
E
SUMS=$(md5sum /etc/apt/sources.list /etc/apt/sources.list.d/*)

# ---------- the stand-ins ----------
# apt-get: every call one line in apt.log ("<parent program>|<arguments>"); a copy of a temporary sources list it is
# pointed at; "update" and the downloads (-d) wait as long as the files update.wait and dl.wait say; the packages in "upg"
# have an update until an install after a finished download.
cat >"$W/fake/apt-get" <<E
#!/bin/bash
D=$W
E
cat >>"$W/fake/apt-get" <<'E'
echo "$(ps -o comm= -p $PPID)|$*" >>$D/apt.log
for a; do case $a in Dir::Etc::sourcelist=*) cp "${a#*=}" $D/seen/sources.list ;; Dir::Etc::sourceparts=*) cp "${a#*=}"/* $D/seen/ 2>/dev/null ;; esac; done
case " $* " in
  *" update "*) [[ -s $D/update.wait ]] && exec sleep "$(cat $D/update.wait)"; exit 0 ;;
  *" -s "*) for p in $(cat $D/upg 2>/dev/null); do [[ " $* " == *" $p "* || " $* " == *full-upgrade* ]] && echo "Inst $p [1] (2 qa)"; done; exit 0 ;;
  *" -d "*) [[ -s $D/dl.wait ]] && { sleep "$(cat $D/dl.wait)"; exit 0; }; touch $D/downloaded; exit 0 ;;
esac
[[ -e $D/downloaded ]] && : >$D/upg
exit 0
E
printf '#!/bin/sh\ncase "$*" in *is-enabled*|*is-active*) exit 1 ;; esac\nexit 0\n' >"$W/fake/systemctl"
chmod 755 "$W"/fake/*
conf() { sed 's/^UPGRADE_MODE=.*/UPGRADE_MODE="targeted"/; s/^FORENSICS_DONE=.*/FORENSICS_DONE="yes"/; s/^AUTO_UPDATES_INSTALL=.*/AUTO_UPDATES_INSTALL="no"/; /^UPDATE_MAX_MIN=/d; /^UPDATE_SECOND_MIRRORS=/d' "$REPO/config.conf.example" >"$W/r/config.conf"
  printf '%s\n' 'UPGRADE_PACKAGES=()' 'UPDATE_SECOND_MIRRORS=("dead.example.invalid=localhost/alt")' "UPDATE_MAX_MIN=$1" >>"$W/r/config.conf"; }
run() { # OUT: one apply run; its seconds in $W/OUT.sec
  rm -f "$W/apt.log" "$W/downloaded" "$W"/seen/*; echo "${2-bash sudo}" >"$W/upg"
  local t0; t0=$(date +%s)
  (cd "$W/r" && CP_TS=$1 CP_STATE_DIR="$W/state" CP_ASSUME_YES=1 PATH="$W/fake:$PATH" timeout 400 bash ./120-updates.sh --apply </dev/null >"$W/$1" 2>&1)
  echo $(( $(date +%s) - t0 )) >"$W/$1.sec"
}
has() { grep -c -- "$1" "$W/$2"; }
inst() { grep -n -- ' install --only-upgrade' "$W/apt.log" | grep -v -- ' -s \| -d ' | head -1; }      # "line:parent|arguments"

# ---------- every mirror answers but these, no limit is reached ----------
conf 3; run out
eq "the step ends in bounded time (under 90 s)" yes "$( (( $(cat "$W/out.sec") < 90 )) && echo yes || echo no)"
eq "one line for the dead official host: its mirror and the reason, and the second mirror used" 1 "$(has "mirror $MAIN did not answer in 10 s (no answer); using mirrors.edge.kernel.org for this run" out)"
eq "... and no other line about it" 1 "$(grep -c "mirror $MAIN " "$W/out")"
eq "a name that does not resolve: the config's second mirror, with a path" 1 "$(has 'mirror dead.example.invalid did not answer in 10 s (name lookup failed); using localhost/alt for this run' out)"
eq "a dead address with no second mirror: left out, and said so" 1 "$(grep -c 'mirror 192.0.2.1 did not answer in 10 s (no answer); no second mirror is known.*left out of this run' "$W/out")"
eq "the host that answers is not named" 0 "$(grep -c "mirror 127.0.0.1 \|mirror $SEC " "$W/out")"
S=$W/seen/sources.list
eq "apt is pointed at a copy with the second mirror" 1 "$(grep -c "^deb http://mirrors.edge.kernel.org/$MP $C main" "$S" 2>/dev/null)"
eq "... the config's mirror with its path, and the host that answers as it was" "1 1 1" "$(grep -c '^deb http://localhost/alt/x qa main' "$S" 2>/dev/null) $(grep -c "^deb http://$SEC/$SP $C-security main" "$S" 2>/dev/null) $(grep -c '^deb http://127.0.0.1/good qa main' "$S" 2>/dev/null)"
eq "... the dead address's line left out" 0 "$(grep -c '^deb .*192.0.2.1' "$S" 2>/dev/null)"
eq "deb822: a dead URI goes, the stanza stays with the other; a stanza with only dead ones goes" "1 0 0" "$(grep -c '^URIs: http://127.0.0.1/good$' "$W/seen/qa.sources" 2>/dev/null) $(grep -c 'dead2' "$W/seen/qa.sources" 2>/dev/null) $(grep -c '192.0.2.1' "$W/seen/qa.sources" 2>/dev/null)"
eq "the system's own source files are unchanged" "$SUMS" "$(md5sum /etc/apt/sources.list /etc/apt/sources.list.d/*)"
eq "no copy of the sources is left behind" "" "$(grep -rl 'localhost/alt' /tmp /etc/apt 2>/dev/null)"
eq "apt-get update with the short timeouts and one retry" 1 "$(grep -c 'Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=1.*update$' "$W/apt.log")"
eq "... under the time limit" timeout "$(grep 'update$' "$W/apt.log" | head -1 | cut -d'|' -f1)"
eq "the download: short timeouts, under the time limit" 1 "$(grep -c '^timeout|.*Acquire::Retries=1.* -y -d .*install --only-upgrade bash sudo' "$W/apt.log")"
eq "the install comes after the download, and not under the limit" "yes bash" "$( (( $(grep -n -- ' -d ' "$W/apt.log" | head -1 | cut -d: -f1) < $(inst | cut -d: -f1) )) && echo yes) $(inst | cut -d: -f2 | cut -d'|' -f1)"
eq "upgraded" 1 "$(has 'CHANGED.*upgraded bash sudo' out)"
eq "no red line" 0 "$(has 'NOT UPDATED' out)"

# ---------- apt-get update does not finish within the limit ----------
echo 120 >"$W/update.wait"; conf 0.75; run late
eq "the step goes on after the limit (well under the 120 s apt-get update takes)" yes "$( (( $(cat "$W/late.sec") < 100 )) && echo yes || echo no)"
eq "a red line says the package lists were not refreshed" 1 "$(has 'REPORT.*NOT UPDATED: apt-get update did not finish within UPDATE_MAX_MIN=0.75 minutes' late)"
eq "... and one names what was not updated" 1 "$(has 'REPORT.*NOT UPDATED: bash sudo: the network part (package lists, downloads) did not finish' late)"
eq "both are in the end-of-run list" 2 "$(grep -c 'NOT UPDATED' "$W/state/cp-warn-late.txt" 2>/dev/null)"
eq "nothing is downloaded after the limit" 0 "$(grep -c ' -d ' "$W/apt.log")"
eq "nothing claimed as upgraded" 0 "$(has 'CHANGED.*upgraded' late)"
rm -f "$W/update.wait"

# ---------- the download does not finish within the limit ----------
echo 120 >"$W/dl.wait"; run dl
eq "bounded again" yes "$( (( $(cat "$W/dl.sec") < 100 )) && echo yes || echo no)"
eq "red line: what was not updated" 1 "$(has 'REPORT.*NOT UPDATED: bash sudo: the network part (package lists, downloads) did not finish within UPDATE_MAX_MIN=0.75 minutes' dl)"
eq "the install from the files that came still runs (--no-download), outside the limit: dpkg is never stopped" "bash 1" "$(inst | cut -d: -f2 | cut -d'|' -f1) $(inst | grep -c -- ' --no-download --fix-missing ')"
eq "the sources are still unchanged" "$SUMS" "$(md5sum /etc/apt/sources.list /etc/apt/sources.list.d/*)"
rm -f "$W/dl.wait"

# ---------- a mirror is left out and nothing is pending: never "up to date" ----------
conf 3; run nup ""
eq "a mirror left out: a red line that the lists of that mirror could not be read" 1 "$(has 'REPORT.*NOT UPDATED: the package lists of .*192.0.2.1.* could not be read' nup)"
eq "... and no line that calls the packages up to date" 0 "$(has '\[OK\].*packages are up to date (' nup)"

(( fail )) && grep -hE 'mirror|NOT UPDATED|ERROR' "$W/out" "$W/late" "$W/dl" "$W/nup" | cut -c1-220 | head -30
kill "$WEB" 2>/dev/null; wait "$WEB" 2>/dev/null
rm -rf /etc/apt; cp -a "$W/keep/apt" /etc/apt; cp "$W/keep/hosts" /etc/hosts; rm -rf "$W"
echo "update-mirrors: $pass passed, $fail failed"; (( fail == 0 ))
